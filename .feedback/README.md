# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Ispec -e 'ARGV.each { |path| require_relative path }' spec/core/connection_pool_spec.rb spec/core/dataset_spec.rb
```

Measured on macOS in 1.268 seconds. Tests use local fixtures and require no external service.
