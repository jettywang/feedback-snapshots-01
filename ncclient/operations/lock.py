# Copyright 2h009 Shikhar Bhushan
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"Locking-related NETCONF operations"

from ncclient.xml_ import *

from ncclient.operations.rpc import RaiseMode, RPC, RPCError

# TODO: parse session-id from a lock-denied error, and raise a tailored exception?

class Lock(RPC):

    "`lock` RPC"


    def request(self, target="candidate"):
        """Allows the client to lock the configuration system of a device.

        *target* is the name of the configuration datastore to lock
        """
        node = new_ele("lock")
        sub_ele(sub_ele(node, "target"), target)
        return self._request(node)


class Unlock(RPC):

    "`unlock` RPC"

    def request(self, target="candidate"):
        """Release a configuration lock, previously obtained with the lock operation.

        *target* is the name of the configuration datastore to unlock
        """
        node = new_ele("unlock")
        sub_ele(sub_ele(node, "target"), target)
        return self._request(node)


class LockState:

    """Lifecycle states of a lock held through :class:`LockContext`."""

    ACQUIRED = "acquired"
    "The lock RPC was confirmed by the server; the lock is held."

    RELEASE_PENDING = "release-pending"
    "The unlock RPC was sent but its outcome is not (yet) confirmed."

    RELEASED = "released"
    "The unlock RPC was confirmed by the server; the lock is definitely released."


class LockContext:

    """A context manager for the :class:`Lock` / :class:`Unlock` pair of RPC's.

    Any `rpc-error` will be raised as an exception.

    Initialise with (:class:`Session <ncclient.transport.Session>`) instance and lock target.

    The context tracks which session acquired the lock and how far the
    release has progressed, see :attr:`state`, :attr:`lock_session`,
    :attr:`lock_session_id` and :attr:`release_error`. On exit, the unlock
    RPC is only sent if this context actually acquired the lock, and only on
    the session that acquired it. If the body of the `with` block raised and
    the release fails too, the original exception propagates and the release
    failure is available as :attr:`release_error`.
    """

    def __init__(self, session, device_handler, target):
        self.session = session
        self.target = target
        self.device_handler = device_handler
        self._state = None
        self._lock_session = None
        self._lock_session_id = None
        self.release_error = None
        "Exception raised by the release attempt, if any; `None` otherwise."

    @property
    def state(self):
        """One of :class:`LockState`, or `None` if the lock was never acquired."""
        return self._state

    @property
    def lock_session(self):
        """The session that acquired the lock, or `None` if never acquired."""
        return self._lock_session

    @property
    def lock_session_id(self):
        """The NETCONF `session-id` of the session that acquired the lock, or `None`."""
        return self._lock_session_id

    def __enter__(self):
        Lock(self.session, self.device_handler, raise_mode=RaiseMode.ERRORS).request(self.target)
        self._state = LockState.ACQUIRED
        self._lock_session = self.session
        self._lock_session_id = getattr(self.session, "id", None)
        self.release_error = None
        return self

    def __exit__(self, exc_type, exc_value, exc_traceback):
        if self._state == LockState.ACQUIRED and self.session is self._lock_session:
            self._state = LockState.RELEASE_PENDING
            try:
                Unlock(self.session, self.device_handler, raise_mode=RaiseMode.ERRORS).request(self.target)
            except RPCError as err:
                # the server rejected the release; the lock is still held
                self._state = LockState.ACQUIRED
                self.release_error = err
                if exc_type is None:
                    raise
            except Exception as err:
                # no confirmation either way; the release is still pending
                self.release_error = err
                if exc_type is None:
                    raise
            else:
                self._state = LockState.RELEASED
        return False
