# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Ispec -e 'ARGV.each { |path| require_relative path }' spec/rack/test/cookie_jar_spec.rb spec/rack/test/multipart_spec.rb
```

Measured on macOS in 0.279 seconds. Tests use local fixtures and require no external service.

## Redirect follow probe

Run the two-host observer at the Rack app boundary:

```sh
ruby -Ilib .feedback/redirect_follow_probe.rb
```

It prints, per call, the method, HTTP_HOST, SERVER_NAME, PATH_INFO, QUERY_STRING,
content headers, and raw `rack.input` bytes (hex). It intentionally does not
open sockets: this sandbox cannot bind TCP ports. Treat its output as evidence
of what the app is handed, not as a packet capture.
