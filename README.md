# faktory\_worker\_ruby

![CI status](https://github.com/contribsys/faktory_worker_ruby/actions/workflows/ci.yml/badge.svg)

Faktory\_worker\_ruby is the official Ruby client and worker process for the
Faktory background job server.  It is similar to [Sidekiq](http://sidekiq.org).

```
                       +--------------------+
                       |                    |
                       |     Faktory        |
                       |     Server         |
        +---------->>>>|                    +>>>>--------+
        |              |                    |            |
        |              |                    |            |
        |              +--------------------+            |
+-----------------+                            +-------------------+
|                 |                            |                   |
|    Client       |                            |     Worker        |
|    pushes       |                            |     fetches       |
|     jobs        |                            |      jobs         |
|                 |                            |                   |
|                 |                            |                   |
+-----------------+                            +-------------------+
```

* Client - an API any process can use to push jobs to the Faktory server.
* Worker - a process that pulls jobs from Faktory and executes them.
* Server - the Faktory daemon which stores background jobs in
  queues to be processed by Workers.

This gem contains only the client and worker parts.  The
server part is [here](https://github.com/contribsys/faktory/)

## Requirements

* Ruby 3.2 or higher
* Faktory 1.9 or higher [Installation](https://github.com/contribsys/faktory/wiki/Installation)

Optionally, Rails 7.0+ for ActiveJob.

## Installation

    gem install faktory_worker_ruby

## Documentation

See the [wiki](//github.com/contribsys/faktory_worker_ruby/wiki) for more details.

## Your First Job

Your Jobs should include the Faktory::Job module and have a `perform`
method.

```ruby
class SomeJob
  include Faktory::Job

  def perform(...)
  end
end
```

then just call `SomeJob.perform_async(...)` to create a job.

Arguments to the perform method must be simple types supported
by JSON, exactly like Sidekiq.

## Cancelling jobs during a broker migration

When migrating between two independent Faktory brokers with dual writes, the
same business operation (for example a summary number) exists as two distinct
jobs with different JIDs on different brokers. Cancellation must therefore be
scoped to one broker connection and one exact JID; matching only the shared
business number with a payload regexp can cancel the same-number job on the
other broker.

`Faktory::Client#cancel_job` provides that safe, outcome-aware path on top of
the MUTATE API. It resolves the JID's real state on the connected broker (via
the server's dashboard pages), optionally verifies the payload's business
identity, issues an exact-JID MUTATE, and returns a structured
`Faktory::CancellationResult`:

```ruby
client = Faktory::Client.new(url: "tcp://old-broker.example:7419")

state = client.job_state(jid) # :retries, :scheduled, :dead, :busy, :queue, :none

result = client.cancel_job(
  jid,
  business_key: "SUMMARY-20261212-001", # checked against custom.business_key and args
  action: :discard                      # or :kill to move the entry to Dead
)
result.status
# :canceled | :killed | :running | :queued | :dead |
# :not_found | :identity_mismatch | :uncertain | :failed
result.to_h # includes broker, location_before/after and elapsed_ms for audit
```

A job that has already been fetched is in Busy and cannot be removed by a
state-set mutation; `cancel_job` returns `:running` with a clear message
instead of silently reporting success. The low-level
`Faktory::Mutator#discard`/`#kill` APIs remain available and accept
`filter.jids = [jid]` for exact targeting. The multi-broker acceptance
scenario under `scenario/` (`python3 scenario/run_lab.py fleet`) exercises the
dual-broker, three-container migration window, disposition latency and enqueue
P99 overhead.

## Start the worker

Once you've created a job, you need to start a Worker process to execute
those jobs.

```ruby
bundle exec faktory-worker
```

## Why not Sidekiq?

Sidekiq is awesome; it's stable and useful. It suffers from two design limitations:

1. Sidekiq uses Redis and Redis is a plain datastore, all Sidekiq features are
   implemented in Ruby and have to travel over the network to access data.
2. Because of (1), Sidekiq is limited to Ruby.  You can't execute jobs
   with, e.g., Python and get the same Sidekiq features.

Instead Faktory is a "smart" server that implements all major features
within the server itself; the worker process can be dumb and rely on
the server for job retries, reservation, Web UI, etc.  This also means
we can create workers in any programming language.

If your organization is 100% Ruby, Sidekiq will serve you well.  If your
organization is polyglot, Faktory will be a better fit.

faktory\_worker\_ruby tries to be Sidekiq API compatible where possible (and
PRs to improve this are very welcome).

## Author

Mike Perham, [@getajobmike](https://ruby.social/@getajobmike), mike @ contribsys.com
