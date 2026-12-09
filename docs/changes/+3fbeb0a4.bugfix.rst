Fix a socket wait being cancelled a second time when the cancellation raced
with the socket becoming readable.

A request can end client-side (or a greenlet can stop waiting) at the same
moment the socket becomes ready. The cancellation is delivered from a deferred
loop callback. It used to be thrown into whichever waiter the socket's io
watcher carried when the callback finally ran, which is the wrong waiter when
the waiting greenlet had already resumed on the readiness and started its next
read on the same socket. That killed the live request a second time and
dropped the data that had just arrived on the (possibly reused) file
descriptor. The cancellation is now only delivered to the waiter that was
parked when it was requested; if that wait has already resumed, it is dropped
and any newer wait is left alone. The watcher is still closed when the caller
asks for that.
