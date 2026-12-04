<!--- this file is synced from dry-rb/template-gem project -->
[gem]: https://rubygems.org/gems/dry-container
[actions]: https://github.com/dry-rb/dry-container/actions

# dry-container [![Gem Version](https://badge.fury.io/rb/dry-container.svg)][gem] [![CI Status](https://github.com/dry-rb/dry-container/workflows/ci/badge.svg)][actions]

## Links

* [User documentation](https://dry-rb.org/gems/dry-container)
* [API documentation](http://rubydoc.info/gems/dry-container)
* [Forum](https://discourse.dry-rb.org)

## Supported Ruby versions

This library officially supports the following Ruby versions:

* MRI `>= 3.0.0`
* jruby `>= 9.4` (not tested on CI)

## Safe release prewarm

When a container holds a service that is normally built lazily (for example an
application security client), `Dry::Container::Prewarm` lets a release try the
real dependency graph before the new objects become visible.

Candidate registrations are declared in a disposable shadow stage that snapshots
the live container. Only the keys listed in `required` are explicitly warmed,
so registered-but-unrequired objects are never constructed. Every attempt
returns a `Result` that saves both outcomes -- the `registrations` and the
`resolutions` -- together with an ordered `trace` of the real construction
calls. If any required dependency raises, the attempt is aborted and the stage
is discarded: the live container keeps resolving the previously approved
objects and no temporary instance reaches later requests. After the cause is
fixed, retrying builds the graph again; a fully successful attempt atomically
switches the live container to the warmed stage.

```ruby
container = Dry::Container.new
container.register(:security_client, memoize: true) { approved_client }

result = container.prewarm(required: %i[crypto policy security_client]) do |stage|
  stage.register(:crypto, memoize: true) { Crypto.new }
  stage.register(:policy, memoize: true) { Policy.new }
  stage.register(:security_client, memoize: true) do
    SecurityClient.new(crypto: stage.resolve(:crypto), policy: stage.resolve(:policy))
  end
end

result.success?            # => true after every required key warmed
container.resolve(:security_client) # => the new, fully warmed client
```

Use `Dry::Container::Prewarm.new(container, required: keys).prepare { ... }` for
the explicit two-phase flow, then call `result.commit!` to cut over. See
`spec/integration/prewarm_spec.rb` for the failure-then-recovery acceptance
sequence and `examples/security_client_prewarm.rb` for a runnable timeline.

## License

See `LICENSE` file.
