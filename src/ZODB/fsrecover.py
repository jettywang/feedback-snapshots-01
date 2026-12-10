##############################################################################
#
# Copyright (c) 2001, 2002 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Simple script for repairing damaged FileStorage files.

Usage: %s [-f] [-v level] [-p] [-P seconds] input output

Recover data from a FileStorage data file, skipping over damaged data.  Any
damaged data will be lost.  This could lead to useless output if critical
data is lost.

Options:

    -f
       Overwrite output file even if it exists.

    -v level

       Set the verbosity level:

         0 -- show progress indicator (default)

         1 -- show transaction times and sizes

         2 -- show transaction times and sizes, and show object (record)
              ids, versions, and sizes

    -p

       Copy partial transactions.  If a data record in the middle of a
       transaction is bad, the data up to the bad data are packed.  The
       output record is marked as packed.  If this option is not used,
       transactions with any bad data are skipped.

    -P t

       Pack data to t seconds in the past.  Note that if the "-p" option is
       used, then t should be 0.


Important:  The ZODB package must be importable.  You may need to adjust
            PYTHONPATH accordingly.
"""

import getopt
import hashlib
import os
import sys
import time
from struct import unpack

from ZODB.FileStorage.format import DATA_HDR
from ZODB.FileStorage.format import DATA_HDR_LEN


# Algorithm:
#
#     position to start of input
#     while 1:
#         if end of file:
#             break
#         try:
#             copy_transaction
#          except:
#             scan for transaction
#             continue


try:
    import ZODB
except ImportError:
    if os.path.exists('ZODB'):
        sys.path.append('.')
    elif os.path.exists('FileStorage.py'):
        sys.path.append('..')
    import ZODB

from persistent.TimeStamp import TimeStamp

import ZODB.FileStorage
from ZODB.FileStorage import TransactionRecord
from ZODB.utils import as_text
from ZODB.utils import u64


def die(mess='', show_docstring=False):
    if mess:
        print(mess + '\n', file=sys.stderr)
    if show_docstring:
        print(__doc__ % sys.argv[0], file=sys.stderr)
    sys.exit(1)


class ErrorFound(Exception):
    pass


def error(mess, *args):
    raise ErrorFound(mess % args)


def read_txn_header(f, pos, file_size, outp, ltid):
    # Read the transaction record
    f.seek(pos)
    h = f.read(23)
    if len(h) < 23:
        raise EOFError

    tid, stl, status, ul, dl, el = unpack(">8s8scHHH", h)
    status = as_text(status)
    tl = u64(stl)

    if pos + (tl + 8) > file_size:
        error("bad transaction length at %s", pos)

    if tl < (23 + ul + dl + el):
        error("invalid transaction length, %s, at %s", tl, pos)

    if ltid and tid < ltid:
        error("time-stamp reducation %s < %s, at %s", u64(tid), u64(ltid), pos)

    if status == "c":
        truncate(f, pos, file_size, outp)
        raise EOFError

    if status not in " up":
        error("invalid status, %r, at %s", status, pos)

    tpos = pos
    tend = tpos + tl

    if status == "u":
        # Undone transaction, skip it
        f.seek(tend)
        h = f.read(8)
        if h != stl:
            error("inconsistent transaction length at %s", pos)
        pos = tend + 8
        return pos, None, tid

    pos = tpos + (23 + ul + dl + el)
    user = f.read(ul)
    description = f.read(dl)
    ext = f.read(el)

    result = TransactionRecord(tid, status, user, description, ext, pos, tend,
                               f, tpos)
    pos = tend

    # Read the (intentionally redundant) transaction length
    f.seek(pos)
    h = f.read(8)
    if h != stl:
        error("redundant transaction length check failed at %s", pos)
    pos += 8

    return pos, result, tid


def txn_signature(f, tpos, tend):
    """Return a compact content fingerprint for the transaction at ``tpos``.

    The transaction id alone is not enough to identify a transaction:
    overlapping backups can repeat a transaction id while carrying a
    different set of records, and a copied transaction can keep its data
    while its id is renumbered.  The fingerprint covers the ordered
    (oid, record tid, data length, data digest) tuples of the
    transaction's data records.

    The record payloads are hashed incrementally and never held in
    memory, so recovering large transactions keeps the resident set
    bounded.
    """
    f.seek(tpos)
    h = f.read(23)
    if len(h) < 23:
        raise EOFError
    _, _, status, ul, dl, el = unpack(">8s8scHHH", h)
    status = as_text(status)
    if status == "u":
        return None
    overall = hashlib.sha256()
    pos = tpos + 23 + ul + dl + el
    while pos < tend:
        f.seek(pos)
        raw = f.read(DATA_HDR_LEN)
        if len(raw) < DATA_HDR_LEN:
            raise EOFError
        oid, tid, prev, tloc, vlen, plen = unpack(DATA_HDR, raw)
        overall.update(oid)
        overall.update(tid)
        overall.update(plen.to_bytes(8, 'big'))
        remaining = plen
        while remaining:
            chunk = f.read(min(remaining, 65536))
            if not chunk:
                raise EOFError
            overall.update(chunk)
            remaining -= len(chunk)
        pos += DATA_HDR_LEN + (plen or 8)
    return overall.digest()


def truncate(f, pos, file_size, outp):
    """Copy data from pos to end of f to a .trNNN file."""

    # _trname is global so that the test suite can know the path too (in
    # order to delete the file when the test ends).
    global _trname

    i = 0
    while 1:
        _trname = outp + ".tr%d" % i
        if os.path.exists(_trname):
            i += 1
        else:
            break
    tr = open(_trname, "wb")
    copy(f, tr, file_size - pos)
    f.seek(pos)
    tr.close()


def copy(src, dst, n):
    while n:
        buf = src.read(8096)
        if not buf:
            break
        if len(buf) > n:
            buf = buf[:n]
        dst.write(buf)
        n -= len(buf)


def scan(f, pos):
    """Return a potential transaction location following pos in f.

    This routine scans forward from pos looking for the last data
    record in a transaction.  A period '.' always occurs at the end of
    a pickle, and an 8-byte transaction length follows the last
    pickle.  If a period is followed by a plausible 8-byte transaction
    length, assume that we have found the end of a transaction.

    The caller should try to verify that the returned location is
    actually a transaction header.
    """
    while 1:
        f.seek(pos)
        data = f.read(8096)
        if not data:
            return 0

        s = 0
        while 1:
            l_ = data.find(b".", s)
            if l_ < 0:
                pos += len(data)
                break
            # If we are less than 8 bytes from the end of the
            # string, we need to read more data.
            s = l_ + 1
            if s > len(data) - 8:
                pos += l_
                break
            tl = u64(data[s:s + 8])
            if tl < pos:
                return pos + s + 8


def iprogress(i):
    if i % 2:
        print(".", end=' ')
    else:
        print((i / 2) % 10, end=' ')
    sys.stdout.flush()


def progress(p):
    for i in range(p):
        iprogress(i)


def main():
    try:
        opts, args = getopt.getopt(sys.argv[1:], "fv:pP:")
    except getopt.error as msg:
        die(str(msg), show_docstring=True)

    if len(args) != 2:
        die("two positional arguments required", show_docstring=True)
    inp, outp = args

    force = partial = False
    verbose = 0
    pack = None
    for opt, v in opts:
        if opt == "-v":
            verbose = int(v)
        elif opt == "-p":
            partial = True
        elif opt == "-f":
            force = True
        elif opt == "-P":
            pack = time.time() - float(v)

    recover(inp, outp, verbose, partial, force, pack)


def recover(inp, outp, verbose=0, partial=False, force=False, pack=None):
    print("Recovering", inp, "into", outp)

    if os.path.exists(outp) and not force:
        die("%s exists" % outp)

    f = open(inp, "rb")
    if f.read(4) != ZODB.FileStorage.packed_version:
        die("input is not a file storage")

    f.seek(0, 2)
    file_size = f.tell()

    ofs = ZODB.FileStorage.FileStorage(outp, create=1)
    _ts = None
    ok = 1
    prog1 = 0
    undone = 0
    # Record-set fingerprints of already-copied transactions, keyed by
    # transaction id.  Used to collapse overlapping backups that replay a
    # complete transaction.  Only colliding ids are remembered.
    seen = {}

    pos = 4
    ltid = None
    while pos:
        try:
            npos, txn, tid = read_txn_header(f, pos, file_size, outp, ltid)
        except EOFError:
            break
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as err:
            print("error reading txn header:", err)
            if not verbose:
                progress(prog1)
            pos = scan(f, pos)
            if verbose > 1:
                print("looking for valid txn header at", pos)
            continue
        ltid = tid

        if txn is None:
            undone = undone + npos - pos
            pos = npos
            continue
        else:
            pos = npos

        tid = txn.tid

        # Fingerprint the transaction by its record set.  An overlapping
        # backup can replay an identical transaction; it must appear only
        # once after recovery.  A repeated transaction id carrying a
        # different record set is a distinct transaction and is kept.
        try:
            signature = txn_signature(f, txn._tpos, txn._tend)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:
            signature = None
        if signature is not None and signature in seen.get(tid, ()):
            if verbose:
                print("skip duplicate transaction at", pos)
            # ``pos`` already points at the next transaction header.
            continue

        if _ts is None:
            _ts = TimeStamp(tid)
        else:
            t = TimeStamp(tid)
            if t <= _ts:
                if ok:
                    print(f"Time stamps out of order {_ts}, {t}")
                ok = 0
                _ts = t.laterThan(_ts)
                tid = _ts.raw()
            else:
                _ts = t
                if not ok:
                    print("Time stamps back in order %s" % (t))
                    ok = 1
        if signature is not None:
            seen.setdefault(txn.tid, set()).add(signature)

        ofs.tpc_begin(txn, tid, txn.status)

        if verbose:
            print("begin", pos, _ts, end=' ')
            if verbose > 1:
                print()
            sys.stdout.flush()

        nrec = 0
        try:
            for r in txn:
                if verbose > 1:
                    if r.data is None:
                        l_ = "bp"
                    else:
                        l_ = len(r.data)

                    print("%7d %s" % (u64(r.oid), l_))
                # Attribute each record to the transaction id actually
                # assigned to the transaction header, so that the object
                # history and the transaction header agree even when the
                # original id had to be advanced.
                ofs.restore(r.oid, tid, r.data, '', r.data_txn,
                            txn)
                nrec += 1
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as err:
            if partial and nrec:
                ofs._status = "p"
                ofs.tpc_vote(txn)
                ofs.tpc_finish(txn)
                if verbose:
                    print("partial")
            else:
                ofs.tpc_abort(txn)
            print("error copying transaction:", err)
            if not verbose:
                progress(prog1)
            pos = scan(f, pos)
            if verbose > 1:
                print("looking for valid txn header at", pos)
        else:
            if nrec:
                ofs.tpc_vote(txn)
                ofs.tpc_finish(txn)
                if verbose:
                    print("finish")
                    sys.stdout.flush()
            else:
                # Nothing survived in this transaction (for example the
                # empty remainder of an already-copied overlapping
                # transaction).  Do not commit a phantom empty one.
                ofs.tpc_abort(txn)

        if not verbose:
            prog = pos * 20 / file_size
            while prog > prog1:
                prog1 = prog1 + 1
                iprogress(prog1)

    bad = file_size - undone - ofs._pos

    print("\n%s bytes removed during recovery" % bad)
    if undone:
        print("%s bytes of undone transaction data were skipped" % undone)

    if pack is not None:
        print("Packing ...")
        from ZODB.serialize import referencesf
        ofs.pack(pack, referencesf)

    ofs.close()
    f.close()


if __name__ == "__main__":
    main()
