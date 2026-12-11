import asyncio
import contextlib
import errno
import multiprocessing
import os
import socket
import stat
import sys
import time
from collections.abc import Callable, Sequence
from functools import wraps
from pathlib import Path
from typing import Any, NamedTuple

from .._futures import _future_watcher_wrapper, _new_cbscheduler
from .._granian import ASGIWorker, RSGIWorker, WorkerSignal
from .._imports import dotenv
from .._internal import load_env
from .._types import SSLCtx
from ..asgi import LifespanProtocol, _callback_wrapper as _asgi_call_wrap
from ..errors import ConfigurationError, FatalError
from ..net import UnixSocketSpec
from ..rsgi import _callback_wrapper as _rsgi_call_wrap, _callbacks_from_target as _rsgi_cbs_from_target
from .common import (
    _PY_312,
    _PYV,
    AbstractServer,
    AbstractWorker,
    HTTP1Settings,
    HTTP2Settings,
    HTTPModes,
    Interfaces,
    LogLevels,
    SSLProtocols,
    TaskImpl,
    logger,
)


class ListenerGeneration(NamedTuple):
    generation: int
    path: str | None
    inode: int | None


class AsyncWorker(AbstractWorker):
    def __init__(self, parent, idx, target, args, sig, generation=0, socket_holder=None):
        self._sig = sig
        self._loop = asyncio.get_event_loop()
        self._task = None
        self._wtask = None
        self.generation = generation
        self.socket_holder = socket_holder
        self.private_path = None
        self._ready = asyncio.Event()
        self.discarded = False
        self.retiring = False
        super().__init__(parent, idx, target, args)

    @staticmethod
    def wrap_target(target):
        @wraps(target)
        def wrapped(worker_id, sig, callback, sock, *args, ready_event=None, **kwargs):
            loop = asyncio.get_event_loop()
            return target(worker_id, sig, callback, sock, loop, *args, ready_event=ready_event, **kwargs)

        return wrapped

    def _spawn(self, target, args):
        self._task = self._loop.create_task(target(*args, ready_event=self._ready))
        self._alive = True

    def _id(self):
        return id(self._task)

    async def _watcher(self):
        try:
            await self._task
        except BaseException:
            pass
        if self.interrupt_by_parent or self.discarded or self.retiring or self.parent._is_reload_candidate(self):
            # A discarded candidate or a draining old generation must never tear down
            # the service that is currently advertised.
            self._ready.clear()
            return
        logger.error(f'Unexpected exit from worker-{self.idx + 1}')
        self.parent.interrupt_children.append(self.idx)
        self.parent.main_loop_interrupt.set()

    def _watch(self):
        self._wtask = self._loop.create_task(self._watcher())

    def start(self):
        logger.info(f'Spawning worker-{self.idx + 1} with {self._idl}: {self._id()}')
        self._watch()

    def is_alive(self):
        if not self._alive:
            return False
        return not self._task.done()

    async def wait_ready(self):
        if self._ready.is_set() and not self._task.done():
            return True
        waiter = self._loop.create_task(self._ready.wait())
        try:
            await asyncio.wait((waiter, self._task), return_when=asyncio.FIRST_COMPLETED)
        finally:
            if not waiter.done():
                waiter.cancel()
        return self._ready.is_set() and not self._task.done()

    def terminate(self):
        self._alive = False
        self.interrupt_by_parent = True
        self._sig.set()

    def kill(self):
        self._alive = False
        self.interrupt_by_parent = True
        self._task.cancel()

    def join(self, timeout=None):
        return asyncio.wait_for(self._task, timeout=timeout)


class Server(AbstractServer[AsyncWorker]):
    def __init__(
        self,
        target: Any,
        address: str = '127.0.0.1',
        port: int = 8000,
        uds: Path | None = None,
        interface: Interfaces = Interfaces.RSGI,
        blocking_threads: int | None = None,
        blocking_threads_idle_timeout: int = 30,
        runtime_threads: int = 1,
        runtime_blocking_threads: int | None = None,
        task_impl: TaskImpl = TaskImpl.asyncio,
        http: HTTPModes = HTTPModes.auto,
        websockets: bool = True,
        backlog: int = 128,
        backpressure: int | None = None,
        http1_settings: HTTP1Settings | None = None,
        http2_settings: HTTP2Settings | None = None,
        log_enabled: bool = True,
        log_level: LogLevels = LogLevels.info,
        log_dictconfig: dict[str, Any] | None = None,
        log_access: bool = False,
        log_access_format: str | None = None,
        ssl_cert: Path | None = None,
        ssl_key: Path | None = None,
        ssl_key_password: str | None = None,
        ssl_protocol_min: SSLProtocols = SSLProtocols.tls13,
        ssl_ca: Path | None = None,
        ssl_crl: list[Path] | None = None,
        ssl_client_verify: bool = False,
        url_path_prefix: str | None = None,
        factory: bool = False,
        static_path_route: Sequence[str] | None = None,
        static_path_mount: Sequence[Path] | None = None,
        static_path_dir_to_file: str | None = None,
        static_path_expires: int = 86400,
        workers_kill_timeout: int | None = None,
    ):
        super().__init__(
            target=target,
            address=address,
            port=port,
            uds=uds,
            interface=interface,
            blocking_threads=blocking_threads,
            blocking_threads_idle_timeout=blocking_threads_idle_timeout,
            runtime_threads=runtime_threads,
            runtime_blocking_threads=runtime_blocking_threads,
            task_impl=task_impl,
            http=http,
            websockets=websockets,
            backlog=backlog,
            backpressure=backpressure,
            http1_settings=http1_settings,
            http2_settings=http2_settings,
            log_enabled=log_enabled,
            log_level=log_level,
            log_dictconfig=log_dictconfig,
            log_access=log_access,
            log_access_format=log_access_format,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            ssl_key_password=ssl_key_password,
            ssl_protocol_min=ssl_protocol_min,
            ssl_ca=ssl_ca,
            ssl_crl=ssl_crl,
            ssl_client_verify=ssl_client_verify,
            url_path_prefix=url_path_prefix,
            factory=factory,
            static_path_route=static_path_route,
            static_path_mount=static_path_mount,
            static_path_dir_to_file=static_path_dir_to_file,
            static_path_expires=static_path_expires,
            workers_kill_timeout=workers_kill_timeout,
        )
        self.main_loop_interrupt = asyncio.Event()
        #: Monotonic identifier of the worker generation currently serving. Only bumped
        #: once a candidate is ready and its listener has been published on the bind path.
        self.generation = 1
        #: Inode of the socket currently advertised on the bind pathname.
        self._listener_identity = None
        self._reload_candidates = set()
        self._retiring = set()
        self._reload_lock = asyncio.Lock()
        self._spawn_target = None
        self._target_loader = None
        self._pending_retirement = None

    def _is_reload_candidate(self, worker) -> bool:
        return worker in self._reload_candidates

    def _listener_ino(self, path: Path | None = None):
        path = path or self.bind_uds
        if path is None:
            return None
        try:
            info = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISSOCK(info.st_mode):
            return None
        return info.st_ino

    def _stale_listener_present(self) -> bool:
        """True when the bind path exists but no process accepts on it."""
        if self.bind_uds is None or self._listener_ino() is None:
            return False
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.2)
            probe.connect(str(self.bind_uds))
        except OSError:
            return True
        finally:
            probe.close()
        return False

    def _bind_shared_listener(self):
        """Bind the public listener, recovering a name left behind by a dead server."""
        try:
            self._init_shared_socket()
        except RuntimeError as exc:
            if getattr(exc, 'errno', None) != errno.EADDRINUSE and 'Address already in use' not in str(exc):
                raise
            if not self._stale_listener_present():
                raise
            logger.warning(f'Removing stale Unix socket {self.bind_uds} left by a dead listener')
            self.bind_uds.unlink()
            self._init_shared_socket()

    def _unlink_owned_listener(self, path: Path | None = None, inode=None):
        """Remove the bind path only when it still points at the socket we created."""
        path = path or self.bind_uds
        if path is None:
            return False
        try:
            if self._listener_ino(path) != (inode or self._listener_identity):
                return False
            path.unlink()
            return True
        except OSError:
            return False

    def current_listener(self) -> ListenerGeneration:
        """Public, best-effort view of the listener advertised for the active generation."""
        inode = self._listener_ino()
        return ListenerGeneration(self.generation, str(self.bind_uds) if self.bind_uds else None, inode)

    def _spawn_worker(self, idx, target, callback_loader, generation: int | None = None) -> AsyncWorker:
        sig = WorkerSignal()
        generation = self.generation if generation is None else generation
        # Resolve the application once per generation: a reload candidate must be able
        # to build (and fail) a fresh instance without touching the active generation.
        callback = callback_loader()

        if self.bind_uds:
            if generation == 1 and self._shd is not None:
                # The initial generation serves directly on the shared listener.
                sock = (None, self._shd)
                private = None
            else:
                private = self._candidate_path(generation)
                with contextlib.suppress(FileNotFoundError):
                    private.unlink()
                sock = (None, UnixSocketSpec(str(private), self.backlog, self.uds_permissions).build())
        else:
            sock = (self._ssp, self._shd)
            private = None

        worker = AsyncWorker(
            parent=self,
            idx=idx,
            target=target,
            args=(
                idx + 1,
                sig,
                callback,
                sock,
                self.runtime_threads,
                self.runtime_blocking_threads,
                self.blocking_threads,
                self.blocking_threads_idle_timeout,
                self.backpressure,
                self.task_impl,
                self.http,
                self.http1_settings,
                self.http2_settings,
                self.websockets,
                self.static_path,
                self.log_access_format if self.log_access else None,
                self.ssl_ctx,
                {'url_path_prefix': self.url_path_prefix},
            ),
            sig=sig,
            generation=generation,
            socket_holder=sock[1],
        )
        worker.private_path = private
        return worker

    def _candidate_path(self, generation: int) -> Path:
        """Private, same-directory path a reload candidate binds before publication."""
        name = f'.{self.bind_uds.name}.g{generation}.{os.getpid()}'
        candidate = self.bind_uds.with_name(name)
        # UNIX socket paths are limited to ~104 bytes: keep the unique part if needed.
        if len(str(candidate).encode()) > 100:
            candidate = self.bind_uds.with_name(f'.g{generation}.{os.getpid()}')
        return candidate

    def _discard_candidate(self, worker):
        path = worker.private_path
        self._reload_candidates.discard(worker)
        worker.discarded = True
        if path is not None:
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    async def _discard_worker(self, worker):
        worker.discarded = True
        worker.terminate()
        try:
            await asyncio.wait_for(worker.join(), timeout=self.workers_kill_timeout or 5)
        except (TimeoutError, FatalError):
            worker.kill()
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(worker.join(), timeout=1)
        with contextlib.suppress(BaseException):
            worker._task.exception()
        self._discard_candidate(worker)

    def _publish_candidate(self, worker) -> bool:
        """Atomically move the candidate listener onto the public bind path."""
        path = worker.private_path
        if path is None:
            return True
        try:
            inode = self._listener_ino(path)
            if inode is None:
                return False
            os.replace(path, self.bind_uds)
        except OSError as exc:
            logger.error(f'Unable to publish the new listener: {exc}')
            return False
        # Only now the new generation owns the advertised name.
        worker.private_path = None
        self._listener_identity = inode
        return True

    async def _stop_worker(self, worker):
        worker.terminate()
        try:
            await worker.join(self.workers_kill_timeout)
        except (TimeoutError, asyncio.TimeoutError):
            pass
        if self.workers_kill_timeout:
            if worker.is_alive():
                await asyncio.sleep(0.001)
            if worker.is_alive():
                logger.warning(f'Killing worker-{worker.idx + 1} after it refused to gracefully stop')
                worker.kill()
                with contextlib.suppress(BaseException):
                    await worker.join()
        with contextlib.suppress(BaseException):
            worker._task.exception()

    async def _swap_generation(self) -> bool:
        idx = 0
        old_wrk = self.wrks.pop(idx)
        candidate_gen = self.generation + 1
        try:
            wrk = self._spawn_worker(
                idx=idx,
                target=self._spawn_target,
                callback_loader=self._target_loader,
                generation=candidate_gen,
            )
        except Exception:
            logger.exception(f'Unable to prepare worker-{idx + 1}, keeping the previous generation in service')
            self.wrks.insert(idx, old_wrk)
            return False

        self._reload_candidates.add(wrk)
        wrk.start()
        try:
            ready = await wrk.wait_ready()
        except BaseException:
            # A reload cancelled mid-flight must not leak a half-started candidate.
            self._discard_candidate(wrk)
            wrk.kill()
            self.wrks.insert(idx, old_wrk)
            raise
        if not ready:
            logger.error(f'New worker-{idx + 1} failed to start, keeping the previous generation in service')
            await self._discard_worker(wrk)
            self.wrks.insert(idx, old_wrk)
            return False

        # The candidate was built for the next generation; the label is only advanced
        # once its listener becomes the one a fresh client reaches.
        self._publish_candidate(wrk)

        self._reload_candidates.discard(wrk)
        self.generation = candidate_gen
        self.wrks.insert(idx, wrk)
        old_wrk.retiring = True
        logger.info(f'Generation {candidate_gen} is ready and accepting connections')
        # Draining happens in the background: the receipt must describe the listener a
        # fresh client reaches without waiting for old keep-alive sessions to expire.
        task = asyncio.ensure_future(self._retire_worker(old_wrk))
        self._retiring.add(task)
        task.add_done_callback(self._retiring.discard)
        self._pending_retirement = task
        return True

    async def _retire_worker(self, worker):
        logger.info(f'Stopping old worker-{worker.idx + 1}')
        await self._stop_worker(worker)
        logger.info(f'Stopped old worker-{worker.idx + 1}')

    async def reconfigure(self) -> ListenerGeneration:
        """Apply a new generation and return the listener actually advertised on the bind path.

        If the candidate fails, the active generation keeps serving and the returned
        receipt reports it unchanged. The inode is read from the same path a fresh
        client would connect to.
        """
        async with self._reload_lock:
            self._env_loader(self.env_files)
            self._call_hooks(self.hooks_reload)
            await self._swap_generation()
            return self.current_listener()

    async def wait_drained(self):
        """Wait for the generation retired by the last swap to finish draining."""
        pending, self._pending_retirement = self._pending_retirement, None
        if pending is not None and not pending.done():
            with contextlib.suppress(BaseException):
                await pending

    @staticmethod
    @AsyncWorker.wrap_target
    async def _spawn_asgi_worker(
        worker_id: int,
        shutdown_event: Any,
        callback: Any,
        sock: Any,
        loop: Any,
        runtime_threads: int,
        runtime_blocking_threads: int | None,
        blocking_threads: int,
        blocking_threads_idle_timeout: int,
        backpressure: int,
        task_impl: TaskImpl,
        http_mode: HTTPModes,
        http1_settings: HTTP1Settings | None,
        http2_settings: HTTP2Settings | None,
        websockets: bool,
        static_path: tuple[str, str, str | None, str | None] | None,
        log_access_fmt: str | None,
        ssl_ctx: SSLCtx,
        scope_opts: dict[str, Any],
        ready_event: asyncio.Event | None = None,
    ):
        wcallback = _future_watcher_wrapper(_asgi_call_wrap(callback, scope_opts, {}, log_access_fmt))
        fut = loop.create_future()

        def shutdown_glue():
            def _inner():
                if not fut.done():
                    fut.set_result(None)

            loop.call_soon_threadsafe(_inner)

        shutdown_event.add_cb(shutdown_glue)

        worker = ASGIWorker(
            worker_id,
            sock,
            None,
            runtime_threads,
            runtime_blocking_threads,
            blocking_threads,
            blocking_threads_idle_timeout,
            backpressure,
            http_mode,
            http1_settings,
            http2_settings,
            websockets,
            static_path,
            *ssl_ctx,
            (None, None),
        )
        serve = worker.serve_async_uds if (sock[0] or sock[1]).is_uds() else worker.serve_async
        scheduler = _new_cbscheduler(loop, wcallback, impl_asyncio=task_impl == TaskImpl.asyncio)
        serve(scheduler, loop, shutdown_event)
        if ready_event is not None:
            ready_event.set()
        await fut

    @staticmethod
    @AsyncWorker.wrap_target
    async def _spawn_asgi_lifespan_worker(
        worker_id: int,
        shutdown_event: Any,
        callback: Any,
        sock: Any,
        loop: Any,
        runtime_threads: int,
        runtime_blocking_threads: int | None,
        blocking_threads: int,
        blocking_threads_idle_timeout: int,
        backpressure: int,
        task_impl: TaskImpl,
        http_mode: HTTPModes,
        http1_settings: HTTP1Settings | None,
        http2_settings: HTTP2Settings | None,
        websockets: bool,
        static_path: tuple[str, str, str | None, str | None] | None,
        log_access_fmt: str | None,
        ssl_ctx: SSLCtx,
        scope_opts: dict[str, Any],
        ready_event: asyncio.Event | None = None,
    ):
        lifespan_handler = LifespanProtocol(callback)
        wcallback = _future_watcher_wrapper(
            _asgi_call_wrap(callback, scope_opts, lifespan_handler.state, log_access_fmt)
        )

        await lifespan_handler.startup()
        if lifespan_handler.interrupt:
            logger.error('ASGI lifespan startup failed', exc_info=lifespan_handler.exc)
            raise FatalError('ASGI lifespan startup')

        fut = loop.create_future()

        def shutdown_glue():
            def _inner():
                if not fut.done():
                    fut.set_result(None)

            loop.call_soon_threadsafe(_inner)

        shutdown_event.add_cb(shutdown_glue)

        worker = ASGIWorker(
            worker_id,
            sock,
            None,
            runtime_threads,
            runtime_blocking_threads,
            blocking_threads,
            blocking_threads_idle_timeout,
            backpressure,
            http_mode,
            http1_settings,
            http2_settings,
            websockets,
            static_path,
            *ssl_ctx,
            (None, None),
        )
        serve = worker.serve_async_uds if (sock[0] or sock[1]).is_uds() else worker.serve_async
        scheduler = _new_cbscheduler(loop, wcallback, impl_asyncio=task_impl == TaskImpl.asyncio)
        serve(scheduler, loop, shutdown_event)
        if ready_event is not None:
            ready_event.set()
        await fut
        await lifespan_handler.shutdown()

    @staticmethod
    @AsyncWorker.wrap_target
    async def _spawn_rsgi_worker(
        worker_id: int,
        shutdown_event: Any,
        callback: Any,
        sock: Any,
        loop: Any,
        runtime_threads: int,
        runtime_blocking_threads: int | None,
        blocking_threads: int,
        blocking_threads_idle_timeout: int,
        backpressure: int,
        task_impl: TaskImpl,
        http_mode: HTTPModes,
        http1_settings: HTTP1Settings | None,
        http2_settings: HTTP2Settings | None,
        websockets: bool,
        static_path: tuple[str, str, str | None, str | None] | None,
        log_access_fmt: str | None,
        ssl_ctx: SSLCtx,
        scope_opts: dict[str, Any],
        ready_event: asyncio.Event | None = None,
    ):
        callback, callback_init, callback_del = _rsgi_cbs_from_target(callback)
        wcallback = _future_watcher_wrapper(_rsgi_call_wrap(callback, log_access_fmt))
        fut = loop.create_future()

        def shutdown_glue():
            def _inner():
                if not fut.done():
                    fut.set_result(None)

            loop.call_soon_threadsafe(_inner)

        shutdown_event.add_cb(shutdown_glue)

        callback_init(loop)

        worker = RSGIWorker(
            worker_id,
            sock,
            None,
            runtime_threads,
            runtime_blocking_threads,
            blocking_threads,
            blocking_threads_idle_timeout,
            backpressure,
            http_mode,
            http1_settings,
            http2_settings,
            websockets,
            static_path,
            *ssl_ctx,
            (None, None),
        )
        serve = worker.serve_async_uds if (sock[0] or sock[1]).is_uds() else worker.serve_async
        scheduler = _new_cbscheduler(loop, wcallback, impl_asyncio=task_impl == TaskImpl.asyncio)
        serve(scheduler, loop, shutdown_event)
        if ready_event is not None:
            ready_event.set()
        await fut
        callback_del(loop)

    async def _respawn_workers(self, workers, spawn_target, target_loader, delay: float = 0):
        # All embedded workers share the same single listener: a replacement is only
        # published once it is ready, and the previous generation drains on its own.
        await self._swap_generation()

    async def _stop_workers(self):
        # Drain the retired generation first: an orderly stop lets its in-flight
        # requests finish before the process tears everything down.
        pending, self._pending_retirement = self._pending_retirement, None
        if pending is not None and not pending.done():
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(asyncio.shield(pending), timeout=self.workers_kill_timeout or None)
        for task in list(self._retiring):
            if not task.done():
                task.cancel()
        self._retiring.clear()

        for wrk in self.wrks:
            wrk.discarded = True
            wrk.terminate()

        for wrk in self.wrks:
            try:
                await wrk.join(self.workers_kill_timeout)
            except (TimeoutError, asyncio.TimeoutError):
                pass
            except BaseException:
                pass
            if self.workers_kill_timeout:
                if wrk.is_alive():
                    logger.warning(f'Killing worker-{wrk.idx + 1} after it refused to gracefully stop')
                    wrk.kill()
                    with contextlib.suppress(BaseException):
                        await wrk.join()

        self.wrks.clear()

    def startup(self, spawn_target, target_loader):
        logger.info('Starting granian (embedded)')
        self._spawn_target = spawn_target
        self._target_loader = target_loader
        if self.bind_uds:
            self._bind_shared_listener()
        else:
            self._init_shared_socket()
        proto = 'https' if self.ssl_ctx[0] else 'http'
        logger.info(f'Listening at: {proto}://{self._bind_addr_fmt}')
        self._listener_identity = self._listener_ino()

        load_env(self.env_files)
        self._call_hooks(self.hooks_startup)
        self._spawn_workers(spawn_target, target_loader)

    async def _serve_loop(self, spawn_target, target_loader):
        while True:
            await self.main_loop_interrupt.wait()
            self.main_loop_interrupt.clear()
            if self.interrupt_signal:
                break

            if self.interrupt_children:
                self.interrupt_children.clear()
                if not self.respawn_failed_workers:
                    break
                self._reload_candidates.clear()
                if self.wrks:
                    await self._swap_generation()
                continue

            if self.reload_signal:
                await self._reload(spawn_target, target_loader)

    async def _reload(self, spawn_target, target_loader):
        logger.info('HUP signal received, gracefully respawning workers..')
        self.reload_signal = False
        self._env_loader(self.env_files)
        self._call_hooks(self.hooks_reload)
        await self._swap_generation()
        self.main_loop_interrupt.clear()

    async def shutdown(self, exit_code=0):
        logger.info('Shutting down granian')
        await self._stop_workers()
        self._call_hooks(self.hooks_shutdown)
        # Only remove the name if it still resolves to the listener this server owns.
        self._unlink_owned_listener()

    async def _serve(self, spawn_target, target_loader):
        self.startup(spawn_target, target_loader)
        await self._serve_loop(spawn_target, target_loader)
        await self.shutdown()

    async def serve(self, spawn_target: Callable[..., None] | None = None):
        def target_loader(*args, **kwargs):
            if self.factory:
                return self.target()
            return self.target

        default_spawners = {
            Interfaces.ASGI: self._spawn_asgi_lifespan_worker,
            Interfaces.ASGINL: self._spawn_asgi_worker,
            Interfaces.RSGI: self._spawn_rsgi_worker,
        }

        logger.warning('Embedded server is experimental!')

        if self.interface == Interfaces.WSGI:
            logger.error('WSGI is not supported in embedded mode')
            raise ConfigurationError('interface')

        if self.reload_on_changes:
            logger.error('The changes reloader is not supported in embedded mode')
            raise ConfigurationError('reload')

        if self.workers_rss:
            logger.error('The resource monitor is not supported in embedded mode')
            raise ConfigurationError('workers_max_rss')

        if self.metrics_enabled:
            logger.error('Metrics are not available in embedded mode')
            raise ConfigurationError('metrics_enabled')

        if not spawn_target:
            spawn_target = default_spawners[self.interface]

        if self.bind_uds and sys.platform == 'win32':
            logger.error('Unix Domain sockets are not available on Windows')
            raise ConfigurationError('uds')

        if self.blocking_threads > 1:
            logger.error('Blocking threads > 1 is not supported on ASGI and RSGI')
            raise ConfigurationError('blocking_threads')

        if self.websockets:
            if self.http == HTTPModes.http2:
                logger.info('Websockets are not supported on HTTP/2 only, ignoring')

        if self.env_files and dotenv is None:
            logger.error('Environment file(s) usage requires the granian[dotenv] extra')
            raise ConfigurationError('env_files')

        if self.blocking_threads_idle_timeout < 5 or self.blocking_threads_idle_timeout > 600:
            logger.error('Blocking threads idle timeout must be between 10 and 600 seconds')
            raise ConfigurationError('blocking_threads_idle_timeout')

        cpus = multiprocessing.cpu_count()
        if self.runtime_threads > cpus:
            logger.warning(
                'Configured number of Rust threads appears to be too high given the amount of CPU cores available. '
                'Mind that Rust threads are not involved in Python code execution, and they almost never be the '
                'limiting factor in scaling. Consider configuring the amount of blocking threads instead'
            )

        if self.task_impl == TaskImpl.rust:
            if _PYV >= _PY_312:
                self.task_impl = TaskImpl.asyncio
                logger.warning('Rust task implementation is not available on Python >= 3.12, falling back to asyncio')
            else:
                logger.warning('Rust task implementation is experimental!')

        await self._serve(spawn_target, target_loader)

    def stop(self):
        self.signal_handler_interrupt()

    def reload(self):
        self.signal_handler_reload()
