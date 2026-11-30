# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Ispec -e 'ARGV.each { |path| require_relative path }' spec/rack/test/cookie_jar_spec.rb spec/rack/test/multipart_spec.rb
```

Measured on macOS in 0.279 seconds. Tests use local fixtures and require no external service.
