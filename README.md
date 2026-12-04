<!--- this file is synced from dry-rb/template-gem project -->
[gem]: https://rubygems.org/gems/dry-container
[actions]: https://github.com/dry-rb/dry-container/actions

# dry-container [![Gem Version](https://badge.fury.io/rb/dry-container.svg)][gem] [![CI Status](https://github.com/dry-rb/dry-container/workflows/ci/badge.svg)][actions]

## Explicit cross-namespace sharing

`resolve_shared` lets one consumer (a business namespace or role) read a
registration owned by another business, but only after an explicit approval
names the source that was authorised:

```ruby
container.register("billing.client", -> { BillingClient.new }, memoize: true)
container.register("reports.client", -> { ReportsClient.new }, memoize: true)

container.namespace("billing") do
  share("client", to: "reports", as: "shared_client")
end

# Reports gets billing's approved object; each namespace keeps its own local entry
container.resolve_shared("reports", "shared_client").object # => BillingClient
container.resolve("reports.client")                          # => ReportsClient
container.resolve("billing.client")                          # => BillingClient
```

The owning business confirms the share from inside its own namespace, so the
source is always its fully namespaced local key. `share("client", to:
"reports")` approves the direct key; `as:` records an explicit sharing alias
under the consumer's namespace. Aliases are invisible to normal `resolve` and
grant nothing on their own.

Approvals bind to the registration reached at approval time. A missing
approval, an unregistered source, a replaced registration or an alias that now
points elsewhere raises instead of falling back to a same-named local entry or
the old business's default resolution. `resolve_shared` returns a decision
record (`consumer`, `key`, `source`, `alias_path`, `object`), and
`container.sharing.decisions` keeps the audited sequence.

See `examples/shared_client_report.rb` for a runnable comparison of two
same-named sources, one approved alias, one missing approval, the old
business's default resolution and an alias redirected after approval.

## Links

* [User documentation](https://dry-rb.org/gems/dry-container)
* [API documentation](http://rubydoc.info/gems/dry-container)
* [Forum](https://discourse.dry-rb.org)

## Supported Ruby versions

This library officially supports the following Ruby versions:

* MRI `>= 3.0.0`
* jruby `>= 9.4` (not tested on CI)

## License

See `LICENSE` file.
