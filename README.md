# RequestStore [![CI](https://github.com/steveklabnik/request_store/actions/workflows/ci.yml/badge.svg)](https://github.com/steveklabnik/request_store/actions/workflows/ci.yml) [![Code Climate](https://codeclimate.com/github/steveklabnik/request_store.svg)](https://codeclimate.com/github/steveklabnik/request_store)

Ever needed to use a global variable in Rails? Ugh, that's the worst. If you
need global state, you've probably reached for `Thread.current`. Like this:

```ruby
def self.foo
  Thread.current[:foo] ||= 0
end

def self.foo=(value)
  Thread.current[:foo] = value
end
```

Ugh! I hate it. But you gotta do what you gotta do...

### The problem

Everyone's worrying about concurrency these days. So people are using those
fancy threaded web servers, like Thin or Puma. But if you use `Thread.current`,
and you use one of those servers, watch out! Values can stick around longer
than you'd expect, and this can cause bugs. For example, if we had this in
our controller:

```ruby
def index
  Thread.current[:counter] ||= 0
  Thread.current[:counter] += 1

  render :text => Thread.current[:counter]
end
```

If we ran this on MRI with Webrick, you'd get `1` as output, every time. But if
you run it with Thin, you get `1`, then `2`, then `3`...

### The solution

Add this line to your application's Gemfile:

```ruby
gem 'request_store'
```

And change the code to this:

```ruby
def index
  RequestStore.store[:foo] ||= 0
  RequestStore.store[:foo] += 1

  render :text => RequestStore.store[:foo]
end
```

Yep, everywhere you used `Thread.current` just change it to
`RequestStore.store`. Now no matter what server you use, you'll get `1` every
time: the storage is local to that request.

### API

The `fetch` method returns the stored value if it already exists. If no stored value exists, it uses the provided block to add a new stored value.

```ruby
top_posts = RequestStore.fetch(:top_posts) do
  # code to obtain the top posts
end
```

### Rails 2 compatibility

The gem includes a Railtie that will configure everything properly for Rails 3+
apps, but if your app is tied to an older (2.x) version, you will have to
manually add the middleware yourself.  Typically this should just be a matter
of adding:

```ruby
config.middleware.use RequestStore::Middleware
```

into your config/environment.rb.

### No Rails? No Problem!

A Railtie is added that configures the Middleware for you, but if you're not
using Rails, no biggie! Just use the Middleware yourself, however you need.
You'll probably have to shove this somewhere:

```ruby
use RequestStore::Middleware
```

#### No Rails + Rack::Test

In order to have `RequestStore` storage cleared between requests, add it to the
`app`:

```ruby
# spec_helper.rb

def app
  Rack::Builder.new do
    use RequestStore::Middleware
    run MyApp
  end
end
```

### Request log excerpts

`RequestStore::LogBus` is an optional, request-local queue for log excerpts. It
does not change the normal `RequestStore.read`/`write` API: application code
can keep sharing one mutable Hash under several RequestStore keys.

```ruby
require 'request_store'

receiver = :reporting
bus = RequestStore::LogBus.new(markers: %i[audit request])
bus.set_approvals(receiver, [
  %w[account id],
  %w[request amount],
  %w[request tags]
])

RequestStore.write(:audit, record)       # same object can be stored under
RequestStore.write(:request, record)     # any number of keys

entry = bus.enqueue(:audit, receiver: receiver)
entry.deliver_to(receiver)
# => { "account" => { "id" => 7 }, "request" => { "amount" => 0, "tags" => [] } }
```

An entry captures the marker's value when it is enqueued. Only paths approved
for that receiver at that moment are copied, and the copied excerpt is deep and
independent of the source Hash. When the entry is delivered, the bus intersects
the enqueue-time paths with the receiver's current paths. A grant made later can
therefore narrow an entry, but never add a field that was not present when it
was queued. Revoking a path removes it (and its descendants) even when a broader
parent path is approved. Values such as `0`, `false`, `nil`, and `[]` are kept
as values; they are not treated as missing.

The default module-level bus is per request and is cleared by
`RequestStore.clear!`:

```ruby
RequestStore.log_bus = RequestStore::LogBus.new(markers: %i[audit])
RequestStore.log(:audit, receiver: receiver)
RequestStore.deliver_logs(receiver)
```

## Using with Sidekiq

This gem uses a Rack middleware to clear the store object after every request,
but that doesn't translate well to background processing with
[Sidekiq](https://github.com/mperham/sidekiq).

A companion library,
[request_store-sidekiq](https://rubygems.org/gems/request_store-sidekiq)
creates a Sidekiq middleware that will ensure the store is cleared after each
job is processed, for security and consistency with how this is done in Rack.

## Semantic Versioning

This project conforms to [semver](http://semver.org/). As a result of this
policy, you can (and should) specify a dependency on this gem using the
[Pessimistic Version Constraint](http://guides.rubygems.org/patterns/) with
two digits of precision. For example:

```ruby
spec.add_dependency 'request_store', '~> 1.0'
```

This means your project is compatible with request_store 1.0 up until 2.0.
You can also set a higher minimum version:

```ruby
spec.add_dependency 'request_store', '~> 1.1'
```

## Contributing

1. Fork it
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create new Pull Request

Don't forget to run the tests with `rake`.
