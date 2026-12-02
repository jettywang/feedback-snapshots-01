"""
<Program Name>
  test_storage_consistency.py

<Purpose>
  Regression tests for the storage backend contract: a successful put()
  ("accepted") and a verified independent read-back ("verified") are two
  separate facts, and a publish receipt must be able to prove them
  separately.

  Some adapters return from put() and immediately serve the new object on
  the same connection, while a second, independent read path still
  observes the old object for a short time. Only a digest check through
  the real storage and hash entry points detects stale or incomplete
  reads; checks based on the write returning or on object length cannot.
"""

import hashlib
import io
import os
import shutil
import tempfile
import unittest
from contextlib import contextmanager

import securesystemslib.hash
import securesystemslib.storage
from securesystemslib.exceptions import StorageError
from securesystemslib.storage import FilesystemBackend, StorageBackendInterface

MANIFEST = "manifest.json"

# Two manifest generations with identical length but different digests.
MANIFEST_V1 = b'{"manifest": "release-manifest", "generation": 1, "state": "old"}'
MANIFEST_V2 = b'{"manifest": "release-manifest", "generation": 2, "state": "new"}'

# Expectations are derived independently from the fixed bytes, not through
# the library under test.
EXPECTED_DIGEST_V1 = hashlib.sha256(MANIFEST_V1).hexdigest()
EXPECTED_DIGEST_V2 = hashlib.sha256(MANIFEST_V2).hexdigest()


class ReadRecord:
    """Evidence of one read: which path read, how many bytes actually
    arrived, whether the stream completed, and the object identity
    observed (only known once the stream finished)."""

    def __init__(self, reader, filepath):
        self.reader = reader
        self.filepath = filepath
        self.bytes_read = 0
        self.complete = False
        self.digest = None


class PublishReceipt:
    """Publish credential in which 'accepted' (the store took the object)
    and 'verified' (an independent read path returned the expected
    digest) are separate facts with separate evidence."""

    def __init__(self):
        self.accepted = False
        self.verified = False
        self.reads = []
        self.pending = []


class _SegmentedStream:
    """Wraps a real stored file object and serves it in fixed-size
    segments, optionally aborting once the read position reaches the
    final 'abort_tail' bytes. Counts the bytes actually delivered."""

    def __init__(self, raw, record, segment_size, abort_tail):
        self._raw = raw
        self._record = record
        self._segment_size = segment_size
        self._abort_tail = abort_tail
        self._size = os.fstat(raw.fileno()).st_size

    def seek(self, offset, whence=os.SEEK_SET):
        return self._raw.seek(offset, whence)

    def read(self, size=-1):
        position = self._raw.tell()
        if self._abort_tail:
            allowed = self._size - self._abort_tail
            if position >= allowed:
                raise StorageError("connection dropped in final segment")
        else:
            allowed = self._size

        if size is None or size < 0:
            # An unbounded read, like on a real file object, returns all
            # remaining bytes at once.
            size = allowed - position
        else:
            # Sized reads are served one segment at a time.
            size = min(size, self._segment_size, allowed - position)

        data = self._raw.read(size)
        self._record.bytes_read += len(data)
        if not data:
            self._record.complete = True
        return data


class _ReadPath(StorageBackendInterface):
    """One read path of an EventuallyConsistentBackend, exposed as its
    own storage backend so that verification goes through the public
    digest API with this path as the storage backend."""

    def __init__(self, parent, directory, name):
        self._parent = parent
        self._directory = directory
        self._name = name

    def _map(self, filepath):
        return os.path.join(self._directory, filepath)

    @contextmanager
    def get(self, filepath):
        record = ReadRecord(self._name, filepath)
        self._parent.read_log.append(record)
        abort_tail = self._parent.consume_abort_request()
        with self._parent.fs.get(self._map(filepath)) as raw:
            yield _SegmentedStream(raw, record, self._parent.segment_size, abort_tail)

    def getsize(self, filepath):
        return self._parent.fs.getsize(self._map(filepath))

    def put(self, fileobj, filepath, restrict=False):
        raise StorageError("read path is read-only")

    def remove(self, filepath):
        raise StorageError("read path is read-only")

    def create_folder(self, filepath):
        raise StorageError("read path is read-only")

    def list_folder(self, filepath):
        raise StorageError("read path is read-only")


class EventuallyConsistentBackend(StorageBackendInterface):
    """Storage test double with separately gated read paths.

    put() stages the object and returns success ("accepted"). The object
    becomes visible on the first-reader path (the same connection) only
    after confirm_first_reader(), and on the independent-reader path only
    after confirm_independent_reader(). All data is moved through the
    real FilesystemBackend; only visibility is gated.
    """

    def __init__(self, staging_dir, primary_dir, replica_dir):
        self.fs = FilesystemBackend()
        for directory in (staging_dir, primary_dir, replica_dir):
            self.fs.create_folder(directory)
        self._staging_dir = staging_dir
        self.segment_size = 8
        self.abort_next_read_tail = 0
        self.read_log = []
        self._staged = []
        self._unreplicated = []
        self.first_reader = _ReadPath(self, primary_dir, "first-reader")
        self.independent_reader = _ReadPath(self, replica_dir, "independent-reader")

    def consume_abort_request(self):
        abort_tail = self.abort_next_read_tail
        self.abort_next_read_tail = 0
        return abort_tail

    def put(self, fileobj, filepath, restrict=False):
        # The store accepts the object, but no reader sees it yet.
        self.fs.put(fileobj, os.path.join(self._staging_dir, filepath), restrict)
        self._staged.append(filepath)

    def confirm_first_reader(self):
        # Publish staged objects to the first-reader (same connection) path.
        for filepath in self._staged:
            with self.fs.get(os.path.join(self._staging_dir, filepath)) as staged:
                self.fs.put(
                    staged, os.path.join(self.first_reader._directory, filepath)
                )
        self._unreplicated.extend(self._staged)
        self._staged.clear()

    def confirm_independent_reader(self):
        # Replicate published objects to the independent read path.
        for filepath in self._unreplicated:
            with self.fs.get(
                os.path.join(self.first_reader._directory, filepath)
            ) as published:
                self.fs.put(
                    published,
                    os.path.join(self.independent_reader._directory, filepath),
                )
        self._unreplicated.clear()

    @contextmanager
    def get(self, filepath):
        # Reads on the writing connection use the first-reader path.
        with self.first_reader.get(filepath) as fileobj:
            yield fileobj

    def getsize(self, filepath):
        return self.first_reader.getsize(filepath)

    def remove(self, filepath):
        self.fs.remove(os.path.join(self.first_reader._directory, filepath))

    def create_folder(self, filepath):
        self.fs.create_folder(os.path.join(self.first_reader._directory, filepath))

    def list_folder(self, filepath):
        return self.fs.list_folder(os.path.join(self.first_reader._directory, filepath))


class LengthOnlyPublisher:
    """Stand-in that treats 'put() returned' or 'read-back length
    matches' as proof of completion. It never checks object identity."""

    def __init__(self):
        self.write_returned = False

    def publish(self, backend, data, filepath):
        backend.put(io.BytesIO(data), filepath)
        self.write_returned = True

    def is_complete(self, reader=None, filepath=None, expected_length=None):
        if reader is None:
            return self.write_returned
        with reader.get(filepath) as fileobj:
            return len(fileobj.read()) == expected_length


class CustomReadOnlyAdapter(StorageBackendInterface):
    """A normal user-defined storage adapter, as found in downstream
    projects: it maps paths onto a root directory of the local
    filesystem and implements the read side of the contract."""

    def __init__(self, root):
        self._root = root
        self._fs = FilesystemBackend()

    def _map(self, filepath):
        return os.path.join(self._root, filepath)

    @contextmanager
    def get(self, filepath):
        with self._fs.get(self._map(filepath)) as fileobj:
            yield fileobj

    def getsize(self, filepath):
        return self._fs.getsize(self._map(filepath))

    def put(self, fileobj, filepath, restrict=False):
        raise StorageError("adapter is read-only")

    def remove(self, filepath):
        raise StorageError("adapter is read-only")

    def create_folder(self, filepath):
        raise StorageError("adapter is read-only")

    def list_folder(self, filepath):
        return self._fs.list_folder(self._map(filepath))


class TestStorageConsistency(unittest.TestCase):
    def setUp(self):
        self.base_dir = tempfile.mkdtemp(dir=os.getcwd())
        self.replica_dir = os.path.join(self.base_dir, "replica")
        self.backend = EventuallyConsistentBackend(
            os.path.join(self.base_dir, "staging"),
            os.path.join(self.base_dir, "primary"),
            self.replica_dir,
        )
        # Generation 1 is the currently published manifest, already
        # visible on both read paths.
        self.backend.put(io.BytesIO(MANIFEST_V1), MANIFEST)
        self.backend.confirm_first_reader()
        self.backend.confirm_independent_reader()
        self.backend.read_log.clear()

    def tearDown(self):
        shutil.rmtree(self.base_dir)

    def _verify(self, read_path, receipt):
        """Digest the manifest through the real storage and hash entry
        points, and attach the observed object identity to the receipt."""
        digest = securesystemslib.hash.digest_filename(
            MANIFEST, storage_backend=read_path
        ).hexdigest()
        record = self.backend.read_log[-1]
        record.digest = digest
        receipt.reads.append(record)
        return digest

    def test_manifest_fixtures(self):
        # The two generations only differ in content, not in length.
        self.assertEqual(len(MANIFEST_V1), len(MANIFEST_V2))
        self.assertNotEqual(MANIFEST_V1, MANIFEST_V2)
        self.assertNotEqual(EXPECTED_DIGEST_V1, EXPECTED_DIGEST_V2)

    def test_accepted_and_independently_verified_are_separate_facts(self):
        receipt = PublishReceipt()
        standin = LengthOnlyPublisher()

        # The stand-in publishes generation 2; put() returning is all it
        # needs to consider the publish complete.
        standin.publish(self.backend, MANIFEST_V2, MANIFEST)
        receipt.accepted = True
        receipt.pending.append(MANIFEST)

        # "Accepted" is proven, "verified" is not, yet the stand-in
        # already reports completion.
        self.assertTrue(receipt.accepted)
        self.assertFalse(receipt.verified)
        self.assertTrue(standin.is_complete())

        # Pause 1: even the same-connection reader still sees the old
        # object. The stand-in's length check passes on it, because both
        # generations have the same length.
        self.assertEqual(
            self._verify(self.backend.first_reader, receipt), EXPECTED_DIGEST_V1
        )
        self.assertTrue(
            standin.is_complete(self.backend.first_reader, MANIFEST, len(MANIFEST_V2))
        )
        # The receipt pins down what the stand-in missed: the read
        # returned the old object, not generation 2.
        record = receipt.reads[-1]
        self.assertTrue(record.complete)
        self.assertEqual(record.bytes_read, len(MANIFEST_V1))
        self.assertEqual(record.digest, EXPECTED_DIGEST_V1)

        # Pause 2: the first reader catches up while the independent
        # reader still serves generation 1.
        self.backend.confirm_first_reader()
        self.assertEqual(
            self._verify(self.backend.first_reader, receipt), EXPECTED_DIGEST_V2
        )
        self.assertEqual(
            self._verify(self.backend.independent_reader, receipt),
            EXPECTED_DIGEST_V1,
        )
        self.assertTrue(
            standin.is_complete(
                self.backend.independent_reader, MANIFEST, len(MANIFEST_V2)
            )
        )
        self.assertFalse(receipt.verified)
        self.assertIn(MANIFEST, receipt.pending)

        # Release the independent read path: only now can the receipt
        # prove both facts.
        self.backend.confirm_independent_reader()
        self.assertEqual(
            self._verify(self.backend.independent_reader, receipt),
            EXPECTED_DIGEST_V2,
        )
        receipt.verified = True
        receipt.pending.remove(MANIFEST)
        self.assertTrue(receipt.accepted and receipt.verified)
        self.assertEqual(receipt.pending, [])

        # A further read after confirmation still returns generation 2,
        # and a normal custom adapter over the same store still verifies
        # it through the digest entry point.
        self.assertEqual(
            self._verify(self.backend.independent_reader, receipt),
            EXPECTED_DIGEST_V2,
        )
        custom_adapter = CustomReadOnlyAdapter(self.replica_dir)
        digest = securesystemslib.hash.digest_filename(
            MANIFEST, storage_backend=custom_adapter
        ).hexdigest()
        self.assertEqual(digest, EXPECTED_DIGEST_V2)

    def test_aborted_final_segment_stays_pending(self):
        receipt = PublishReceipt()
        standin = LengthOnlyPublisher()

        standin.publish(self.backend, MANIFEST_V2, MANIFEST)
        receipt.accepted = True
        self.backend.confirm_first_reader()
        self.backend.confirm_independent_reader()

        # The next independent read drops the connection in its final
        # segment.
        tail = 7
        self.backend.abort_next_read_tail = tail
        with self.assertRaises(StorageError):
            securesystemslib.hash.digest_filename(
                MANIFEST, storage_backend=self.backend.independent_reader
            )

        record = self.backend.read_log[-1]
        receipt.reads.append(record)
        receipt.pending.append((MANIFEST, "incomplete-read"))

        # The evidence shows exactly how much arrived before the abort
        # and that no object identity could be established.
        self.assertFalse(record.complete)
        self.assertEqual(record.bytes_read, len(MANIFEST_V2) - tail)
        self.assertIsNone(record.digest)

        # Judging by the write return alone, the stand-in reports
        # completion although the read-back never finished.
        self.assertTrue(standin.is_complete())
        self.assertFalse(receipt.verified)
        self.assertIn((MANIFEST, "incomplete-read"), receipt.pending)

        # Once the fault clears, the strict read-back confirms
        # generation 2 and the receipt can be completed.
        self.assertEqual(
            self._verify(self.backend.independent_reader, receipt),
            EXPECTED_DIGEST_V2,
        )
        record = receipt.reads[-1]
        self.assertTrue(record.complete)
        self.assertEqual(record.bytes_read, len(MANIFEST_V2))
        receipt.verified = True
        receipt.pending.clear()
        self.assertEqual(receipt.pending, [])


if __name__ == "__main__":
    unittest.main()
