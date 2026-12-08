# Runtime Middleware Switching (Hot Rollback)

`Sidekiq::Middleware::HotSwitch` lets you swap a capsule's server middleware
chain at runtime — for example to roll back a CPU-heavy middleware upgrade —
without restarting the process or interrupting jobs already running.

## Why

A normal middleware change requires a process restart, which either kills
in-flight jobs or waits for every long job to finish. `HotSwitch` keeps two
versions of the chain in memory and flips a reference to choose between them.

## Semantics

* A job snapshots the active chain when it **enters** the middleware and keeps
  that chain for its whole lifetime. Switching versions mid-job cannot split a
  middleware's entry/exit (or resource acquire/release) pair, even when the
  business method raises.
* Jobs already inside the old/new chain finish on the version they entered.
* Work fetched **after** the switch point runs the newly approved chain.
* A switch only changes a reference under a mutex: it starts no threads and
  never blocks a running job.
* The switch is attached per capsule, so neighbouring capsules keep processing
  their own queues with their own middleware.

## Usage

```ruby
require "sidekiq/middleware/hot_switch"

Sidekiq.configure_server do |config|
  switch = Sidekiq::Middleware::HotSwitch.new(config)

  # The approved (safe) version. The first version built becomes active.
  switch.build(:old) do |chain|
    chain.add CheapStatsMiddleware
  end

  # The candidate upgrade, kept ready but not active yet.
  switch.build(:new) do |chain|
    chain.add FancyStatsMiddleware
  end

  config.capsule("default") do |capsule|
    capsule.use_hot_switch(switch)
  end

  # Keep a reference so an operator can trigger the change later.
  config[:middleware_switch] = switch
end
```

Deploy the upgrade, then roll back while jobs are running:

```ruby
switch = Sidekiq.default_configuration[:middleware_switch]

switch.activate(:new)    # newly fetched work now runs the upgrade
switch.rollback_to(:old) # emergency rollback; in-flight jobs finish on :new
```

## Observing the switch

```ruby
switch.active_version      # :old | :new
switch.inflight_count      # total jobs currently inside a chain
switch.inflight_count(:new)
switch.inflight_versions   # versions with at least one job still running
```

A version stays reported as in flight until the last job that entered it
finishes. Once `inflight_count(:new)` reaches zero, the upgrade has fully
drained and only the approved version is serving jobs.

## Guarantees and limits

* `activate`/`rollback_to` raise `HotSwitch::UnapprovedError` if the named
  version was never built, and invoking a switch with no built version raises
  the same error.
* Building a version again replaces it; use a distinct name for each revision.
* The switch only wraps server middleware. Client middleware and the job
  payload are unaffected.
