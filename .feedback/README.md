# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./.feedback/offline-spec-test.rb spec/open_feature/sdk/evaluation_context_spec.rb spec/open_feature/sdk/evaluation_context_builder_spec.rb
```

Measured on macOS in 0.184 seconds. Tests use local fixtures and require no external service.
