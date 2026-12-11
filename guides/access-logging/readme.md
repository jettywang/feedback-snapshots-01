# Access Logging

This guide explains how to send request logs to a local receiver without coupling the web server to the receiver's speed.

## Overview

Falcon's verbose middleware ({ruby Falcon::Middleware::Verbose}) writes directly to the console. That is convenient for development, but if the console is a pipe or socket which stops being read, the write blocks the fiber that is handling the request. Because Falcon serves all requests from a single event loop per worker, one blocked write can stall every other request in that worker.

The access log middleware ({ruby Falcon::AccessLog::Middleware}) takes a different approach:

- Each record is serialized on the request fiber, so it captures the request that produced it.
- The record is handed to a bounded queue.
- A dedicated writer thread owns the outbound connection and writes the record.

If the receiver stops reading, only the writer thread waits. The request fibers continue to run, and the queue stops accepting new records once its budget is exhausted.

## Configuration

Pass a destination to `falcon serve`:

```bash
$ falcon serve --access-log unix:/run/falcon/access.sock
```

Supported destinations:

- `unix:/path` — a local UNIX stream socket (the default for a bare path).
- `tcp://host:port` — a TCP socket.
- `file:/path` — append to a file.
- `stderr` — write to standard error.

`--access-log-capacity` controls the maximum number of bytes buffered across all sinks (default 1 MiB). When the budget is exhausted, records are dropped (and counted) rather than blocking the request.

In a `falcon.rb`, configure the same options on the service:

```ruby
service "hello.localhost" do
	include Falcon::Environment::Rack

	access_log "unix:/run/falcon/access.sock"
	access_log_capacity 1024 * 1024
	access_log_control "/run/falcon/access.control"
end
```

## Changing the destination at runtime

When `--access-log-control` (or `access_log_control`) is set, the worker binds a local UNIX socket. Send newline-delimited JSON commands to it:

```bash
$ echo '{"command":"status"}' | socat - UNIX-CONNECT:/run/falcon/access.control
$ echo '{"command":"set","destination":"unix:/run/falcon/access-new.sock"}' | socat - UNIX-CONNECT:/run/falcon/access.control
$ echo '{"command":"clear"}' | socat - UNIX-CONNECT:/run/falcon/access.control
$ echo '{"command":"drain","timeout":2}' | socat - UNIX-CONNECT:/run/falcon/access.control
```

The command set is:

- `status` — report the current destination and queue state.
- `set` — send subsequent records to a new destination.
- `clear` — stop sending records. The previous destination is allowed to finish writing records it already accepted.
- `drain` — wait for previous destinations to finish draining.

Changing the destination does not restart the process, and it does not interrupt requests which are already in flight. Each record is assigned a globally increasing `sequence` number when it is accepted, and that number is written into the record. A record is written to exactly one destination: either the destination which was active when it was accepted, or nowhere at all.

## Guarantees

- **No stalled requests.** A receiver which stops reading cannot block the request fibers. The writer thread waits on the socket instead.
- **Unique attribution.** Each record carries a unique `sequence` number and is delivered to at most one destination. Switching destinations is a clean cut: records accepted before the switch go to the old destination, records accepted afterwards go to the new one.
- **Complete output on withdrawal.** Records which have already started writing are always completed. Clearing the destination stops new records but lets the previous writer drain.
- **Bounded memory.** The buffered data is bounded by a single shared budget (default 1 MiB), and the number of sinks retained across destination changes is bounded too. Under sustained back-pressure, records are dropped rather than buffered without limit. The additional memory observed for a blocked receiver is dominated by the budget itself.

## Metrics

The dispatcher's `status` includes the number of dropped records, the number of write errors and the number of bytes currently buffered. Use these to detect a receiver which is not keeping up.
