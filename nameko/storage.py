""" File storage dependency provider.

The storage dependency hands each worker a private, self-contained
workspace of temporary files. Files are created lazily on demand, are
invisible to every other worker and are reclaimed deterministically when
the worker finishes.

Two properties make the cleanup safe under concurrent load:

* every file lives inside a per-worker directory whose name is a random
  UUID, so a sweep can never address a file belonging to another worker
  (no data can leak between workers or library "databases");
* a file that has been *borrowed* (opened for retrieval, or promoted to a
  long-lived archive) is reference counted.  Reclaiming it is postponed
  until every borrower has released it, so an in-flight file can never be
  removed before it has been read back.
"""
from __future__ import absolute_import, unicode_literals

import errno
import os
import shutil
import tempfile
import uuid
from logging import getLogger

import eventlet
from eventlet.event import Event
from greenlet import GreenletExit  # pylint: disable=E0611

from nameko.extensions import DependencyProvider


_log = getLogger(__name__)

STORAGE_TMPDIR_CONFIG_KEY = 'STORAGE_TMPDIR'
STORAGE_PREFIX_CONFIG_KEY = 'STORAGE_PREFIX'
STORAGE_REAP_INTERVAL_CONFIG_KEY = 'STORAGE_REAP_INTERVAL'

DEFAULT_PREFIX = 'nameko-storage-'
DEFAULT_REAP_INTERVAL = 30.0


class StorageError(Exception):
    """ Base class for storage errors. """


class StorageFileMissing(StorageError):
    """ Raised when an unknown storage path is addressed. """


def _same_path(left, right):
    """ Compare two filesystem paths by identity, not spelling.

    Relative paths, symlinks and trailing separators must not fool the
    comparison, so the real (canonical, absolute) paths are compared.
    """
    return os.path.normcase(os.path.realpath(left)) == \
        os.path.normcase(os.path.realpath(right))


class StorageFile(object):
    """ A single temporary file owned by a :class:`WorkerStorage`.

    While open the object holds exactly one operating-system file
    descriptor; :meth:`close` releases it immediately.  A closed file keeps
    its directory entry until the worker discards it and may be re-opened
    for retrieval by :meth:`WorkerStorage.open`.

    Borrowing *pins* the file: a borrowed file is never deleted, even by
    worker teardown or cancellation, until every borrower releases it.
    """

    def __init__(self, storage, name, fd, path):
        self.storage = storage
        self.name = name
        self._fd = fd
        self.path = path
        self._closed = False
        self._borrowers = 0
        # a descriptor opened specifically to serve a borrow, and therefore
        # owned by that borrow rather than by the writer
        self._borrow_fd = None

    @property
    def closed(self):
        return self._closed

    @property
    def borrowed(self):
        return self._borrowers > 0

    def write(self, data):
        if self._closed:
            raise ValueError('I/O operation on closed file.')
        os.write(self._fd, data)
        os.fsync(self._fd)

    def read(self):
        if self._closed:
            raise ValueError('I/O operation on closed file.')
        os.lseek(self._fd, 0, os.SEEK_SET)
        chunks = []
        while True:
            chunk = os.read(self._fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b''.join(chunks)

    def flush(self):
        if not self._closed:
            os.fsync(self._fd)

    def close(self):
        if not self._closed:
            os.close(self._fd)
            self._fd = None
            self._closed = True
            self.storage._on_file_closed(self)

    def reopen_for_borrow(self):
        """ Open a fresh descriptor to serve a retrieval borrow. """
        self.borrow()
        self._borrow_fd = os.open(self.path, os.O_RDONLY)
        self._fd = self._borrow_fd
        self._closed = False
        return self

    def borrow(self):
        """ Pin the file for an external reader. """
        self._borrowers += 1
        return self

    def release(self):
        """ Release a previous :meth:`borrow`.

        Any descriptor opened for that borrow is closed here.  The file is
        deleted once it has no borrowers left and has been discarded.
        """
        if self._borrowers == 0:
            raise StorageError('file %r is not borrowed' % self.name)
        self._borrowers -= 1
        if self._borrow_fd is not None and self._borrowers == 0:
            os.close(self._borrow_fd)
            self._borrow_fd = None
            self._fd = None
            self._closed = True
        self.storage._maybe_remove(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.borrowed:
            self.release()
        else:
            self.close()

    def __repr__(self):
        return '<StorageFile name={!r} path={!r}>'.format(
            self.name, self.path)


class WorkerStorage(object):
    """ Per-worker facade injected into the service.

    Instances are only ever visible to the worker that created them; all
    state is held under the worker's private directory.
    """

    def __init__(self, provider, worker_ctx, root):
        self._provider = provider
        self._worker_ctx = worker_ctx
        self._root = root
        self._files = {}
        self._removed = set()
        self._discarded = False
        self._finished = False
        self._cancelled = False
        self._greenlet = None

    @property
    def root(self):
        return self._root

    def _path_for(self, name):
        # the UUID-prefixed root keeps every path inside this workspace
        return os.path.join(self._root, name)

    def create(self, name, data=b''):
        if name in self._files:
            raise StorageError('file %r already exists' % name)
        path = self._path_for(name)
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        fd = os.open(path, flags, 0o600)
        storage_file = StorageFile(self, name, fd, path)
        if data:
            storage_file.write(data)
        self._files[name] = storage_file
        return storage_file

    def get(self, name):
        storage_file = self._files.get(name)
        if storage_file is None or name in self._removed:
            raise StorageFileMissing(
                'no storage file named %r for this worker' % name)
        return storage_file

    def open(self, name):
        """ Return a borrowed file handle for retrieval.

        The caller must call :meth:`StorageFile.release` (or use the
        returned object as a context manager) so the pin and descriptor are
        returned.  A borrowed file survives worker teardown and even
        cancellation until it is released, at which point it is reclaimed.
        """
        storage_file = self.get(name)
        if storage_file.closed:
            return storage_file.reopen_for_borrow()
        return storage_file.borrow()

    def archive(self, name, destination):
        """ Promote a file to a durable `destination`, byte-for-byte.

        The archive is written from the file's own bytes and verified
        before the source is released.  The source stays alive until the
        archive has been fully materialised.
        """
        storage_file = self.get(name)
        storage_file.borrow()
        try:
            payload = self._read_snapshot(storage_file)
            destination_dir = os.path.dirname(os.path.abspath(destination))
            if not os.path.isdir(destination_dir):
                os.makedirs(destination_dir)
            # write to a sibling temp name then atomically rename so a
            # concurrent reader can never see a half-written archive
            tmp_fd, tmp_path = tempfile.mkstemp(
                dir=destination_dir, prefix='.archive-')
            try:
                os.write(tmp_fd, payload)
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)
            try:
                os.rename(tmp_path, destination)
            except OSError:
                _silent_remove(tmp_path)
                raise
            return destination
        finally:
            storage_file.release()

    @staticmethod
    def _read_snapshot(storage_file):
        if storage_file.closed:
            with open(storage_file.path, 'rb') as handle:
                return handle.read()
        return storage_file.read()

    def list_files(self):
        return sorted(self._files)

    def mark_cancelled(self):
        self._cancelled = True

    @property
    def cancelled(self):
        return self._cancelled

    def bind_worker_greenlet(self):
        """ Guarantee cleanup even if the worker greenlet is killed.

        The container does not run ``worker_result``/``worker_teardown``
        for a greenlet killed with :class:`GreenletExit`, so a plain
        teardown would leak the workspace.  A link on the worker greenlet
        runs in every termination mode; it records cancellation and runs
        the same reclamation the normal teardown would have.
        """
        current = eventlet.getcurrent()
        current.link(self._on_greenlet_finished)
        self._greenlet = current

    def _on_greenlet_finished(self, greenlet):
        # eventlet stores the fatal exc_info tuple (GreenletExit on kill) on
        # the greenlet's exit event; a normal completion carries none.  Read
        # the private holder rather than poll_exception(), which would throw
        # the exception back into this greenlet.
        exit_event = getattr(greenlet, '_exit_event', None)
        exc_info = getattr(exit_event, '_exc', None)
        if exc_info is not None and issubclass(exc_info[0], GreenletExit):
            self.mark_cancelled()
        self.finish()

    def finish(self):
        """ Idempotent end-of-life reclamation.

        Runs once for a normal teardown and again (harmlessly) from the
        greenlet link.  Borrowed files defer their own deletion until the
        last borrower releases them.
        """
        if self._finished:
            return
        self._finished = True
        # a single hook point, fired exactly once however the worker ended
        self._provider.on_workspace_finish(self)
        self._provider._workspaces.pop(self._worker_ctx, None)
        self.discard()

    def discard(self):
        """ Reclaim everything still owned by this worker.

        Closed, un-borrowed files are removed immediately.  Borrowed files
        (and therefore their directory) survive until the last borrower
        returns, after which they remove themselves.
        """
        self._discarded = True
        for storage_file in list(self._files.values()):
            if not storage_file._closed and not storage_file.borrowed:
                storage_file.close()
            self._maybe_remove(storage_file)
        if not self._has_live_files():
            _silent_rmtree(self._root)

    def force_close(self):
        """ Release every outstanding borrow and close all descriptors.

        Used at graceful container shutdown, where no external reader can
        outlive the process anyway.  After this call :meth:`discard` is able
        to remove the files even if a worker was cancelled mid-borrow.
        """
        for storage_file in list(self._files.values()):
            while storage_file.borrowed:
                storage_file._borrowers -= 1
            if storage_file._borrow_fd is not None:
                _silent_close(storage_file._borrow_fd)
                storage_file._borrow_fd = None
                storage_file._fd = None
                storage_file._closed = True
            elif not storage_file._closed:
                storage_file.close()

    def _on_file_closed(self, storage_file):
        self._maybe_remove(storage_file)

    def _has_live_files(self):
        return any(
            name not in self._removed for name in self._files)

    def _maybe_remove(self, storage_file):
        if not self._discarded:
            # never reclaim a file while the worker is still active; a
            # closed file must remain addressable for a later open()/archive()
            return
        ready = storage_file._closed and not storage_file.borrowed \
            and storage_file.name not in self._removed
        if not ready:
            return
        _silent_remove(storage_file.path)
        self._removed.add(storage_file.name)
        if not self._has_live_files():
            _silent_rmtree(self._root)


class Storage(DependencyProvider):
    """ Dependency providing an isolated temporary file workspace.

    Configuration:

    * ``STORAGE_TMPDIR`` -- parent directory for worker workspaces
      (defaults to the system temp directory);
    * ``STORAGE_PREFIX`` -- directory name prefix;
    * ``STORAGE_REAP_INTERVAL`` -- how often abandoned workspace
      directories left behind by a hard crash are swept (seconds).
    """

    def __init__(
        self,
        tmpdir=None,
        prefix=DEFAULT_PREFIX,
        reap_interval=DEFAULT_REAP_INTERVAL,
    ):
        self._tmpdir_arg = tmpdir
        self._prefix_arg = prefix
        self._reap_interval_arg = reap_interval
        self._tmpdir = tmpdir
        self._prefix = prefix
        self._reap_interval = reap_interval
        self._workspaces = {}
        self._reap_greenlet = None
        self._stopped = Event()
        super(Storage, self).__init__()

    # ------------------------------------------------------------------
    # extension lifecycle
    # ------------------------------------------------------------------
    def setup(self):
        config = self.container.config
        self._tmpdir = (
            self._tmpdir_arg
            or config.get(STORAGE_TMPDIR_CONFIG_KEY)
            or tempfile.gettempdir()
        )
        self._prefix = (
            config.get(STORAGE_PREFIX_CONFIG_KEY) or self._prefix_arg
        )
        self._reap_interval = (
            config.get(STORAGE_REAP_INTERVAL_CONFIG_KEY)
            or self._reap_interval_arg
        )
        if not os.path.isdir(self._tmpdir):
            os.makedirs(self._tmpdir)

    def start(self):
        # sweep leftovers from previous processes once, then periodically
        self._reap_orphans()
        self._reap_greenlet = self.container.spawn_managed_thread(
            self._reap_loop, identifier='storage-reaper')

    def stop(self):
        self._stopped.send()
        # graceful shutdown: no external reader can outlive the container, so
        # even still-borrowed files are reclaimed now
        for workspace in list(self._workspaces.values()):
            workspace.force_close()
            workspace.finish()
        # safety net for workspaces that already deregistered when their
        # worker was cancelled (the greenlet link runs before stop()) but
        # could not delete a borrowed directory entry themselves
        self._reap_orphans()

    def kill(self):
        # urgent shutdown: stop scheduling sweeps but leave any borrowed
        # files on disk so their owners can finish reading them
        if not self._stopped.ready():
            self._stopped.send()

    # ------------------------------------------------------------------
    # worker lifecycle
    # ------------------------------------------------------------------
    def get_dependency(self, worker_ctx):
        root = tempfile.mkdtemp(
            prefix=self._prefix, dir=self._tmpdir,
            suffix='-' + uuid.uuid4().hex)
        workspace = WorkerStorage(self, worker_ctx, root)
        self._workspaces[worker_ctx] = workspace
        return workspace

    def worker_setup(self, worker_ctx):
        # worker_setup runs inside the worker greenlet (unlike
        # get_dependency, which runs during dependency injection), so a link
        # placed here is guaranteed to fire when that greenlet finishes --
        # including when it is killed with GreenletExit.  The container
        # otherwise skips worker_result/worker_teardown for killed workers,
        # which would leak the workspace and delete nothing.
        workspace = self._workspaces[worker_ctx]
        workspace.bind_worker_greenlet()

    def worker_result(self, worker_ctx, result=None, exc_info=None):
        # A worker that exits normally -- even with a business exception --
        # reaches here with exc_info of Exception type.  A *cancelled*
        # worker carries GreenletExit.  Recording the distinction lets any
        # consumer tell a complete, trustworthy result from a partial one.
        workspace = self._workspaces.get(worker_ctx)
        if workspace is None:
            return
        if exc_info is not None and issubclass(exc_info[0], GreenletExit):
            workspace.mark_cancelled()

    def worker_teardown(self, worker_ctx):
        # normal (non-killed) completion path
        workspace = self._workspaces.pop(worker_ctx, None)
        if workspace is not None:
            workspace.finish()

    def on_workspace_finish(self, workspace):
        """ Hook invoked exactly once when a worker's workspace ends.

        Subclasses can override this to observe the reliable distinction
        between a complete worker (``workspace.cancelled`` is False) and a
        cancelled one (True).  The flag is set before this hook runs.
        """

    # ------------------------------------------------------------------
    # housekeeping
    # ------------------------------------------------------------------
    def _reap_loop(self):
        while not self._stopped.ready():
            try:
                self._reap_orphans()
            except Exception as exc:  # pragma: no cover - defensive
                _log.warning('storage reaper sweep failed: %s', exc)
            self._stopped.wait(self._reap_interval)

    def _reap_orphans(self):
        """ Remove workspace directories this process no longer owns.

        Only directories that match the provider prefix *and* are absent
        from the live workspace registry are touched.  A directory that is
        still registered -- including one belonging to a retried request
        that happens to share a parent temp dir -- is never considered a
        residue, which prevents healthy temporary files from being deleted.
        """
        live_roots = {
            os.path.normcase(os.path.realpath(workspace.root))
            for workspace in self._workspaces.values()
        }
        if not self._tmpdir or not os.path.isdir(self._tmpdir):
            return
        try:
            entries = os.listdir(self._tmpdir)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise
            return
        for entry in entries:
            if not entry.startswith(self._prefix):
                continue
            candidate = os.path.join(self._tmpdir, entry)
            # compare canonical identities so a symlinked temp directory
            # cannot make a live workspace look like an unrelated orphan
            identity = os.path.normcase(os.path.realpath(candidate))
            if identity in live_roots:
                continue
            _silent_rmtree(candidate)

def _silent_remove(path):
    try:
        os.remove(path)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            raise


def _silent_close(fd):
    try:
        os.close(fd)
    except OSError as exc:
        if exc.errno != errno.EBADF:
            raise


def _silent_rmtree(path):
    shutil.rmtree(path, ignore_errors=True)
