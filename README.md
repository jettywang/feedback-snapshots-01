<!--- this file is synced from dry-rb/template-gem project -->
[gem]: https://rubygems.org/gems/dry-container
[actions]: https://github.com/dry-rb/dry-container/actions

# dry-container [![Gem Version](https://badge.fury.io/rb/dry-container.svg)][gem] [![CI Status](https://github.com/dry-rb/dry-container/workflows/ci/badge.svg)][actions]

## Public dependency manifest

Status pages only need the registered dependency names and whether they are
ready. `#manifest` (and the controlled `#public_manifest` entry) reports the
observable state of every registration without calling any factory or
constructing internal clients:

* `:ready` - a registered value or a completed memoized construction
* `:preparing` - a factory has started but has not finished
* `:pending` - a callable factory has not been constructed yet

```ruby
container = Dry::Container.new
container.register(:billing, memoize: true, public: true) { BillingClient.new }
container.register(:currency, CurrencyClient.new, public: true)
container.namespace(:internal) do
  register(:token) { SecretToken.new } # not approved for the public page
end

container.public_manifest.rows
# => [{ name: "billing", state: :pending, ready: false, approved: true },
#     { name: "currency", state: :ready, ready: true, approved: true }]

# While the billing factory is paused mid-construction, the same read returns
# state: :preparing immediately and never blocks on the construction lock.
container.public_manifest.render
# => "billing: preparing\ncurrency: ready"
```

Approval is declared with a `public: true` (also `approved:`, `exposed:` or
`visible:`) registration option, an `only:` allowlist, or a `namespace:`
public scope. The full `container.manifest` lists every registration,
including nested ones, with its `approved` flag. Normal `resolve` behaviour is
unchanged and still returns the real objects.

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
