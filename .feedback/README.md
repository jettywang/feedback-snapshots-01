# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Itest -e 'ARGV.each { |path| require_relative path }' test/mustache_test.rb test/partial_test.rb
```

Measured on macOS in 0.528 seconds. Tests use local fixtures and require no external service.
