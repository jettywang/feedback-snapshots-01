# Sites Example

This example hosts two Rack applications behind a single listener using `falcon sites`.

```bash
falcon sites --bind http://localhost:8080 sites.yml
```

Each site is addressed by its authority:

```bash
curl -H 'Host: alpha.localhost' http://localhost:8080/
curl -H 'Host: beta.localhost' http://localhost:8080/
```

Replace a site's resources (its rackup file or the files it loads) and send `SIGHUP` to the process:

```bash
kill -HUP "$(pgrep -f 'falcon sites')"
```

The status endpoint reports the effective generation, in-flight responses and content of every site:

```bash
curl -H 'Host: alpha.localhost' http://localhost:8080/.falcon/status
```

`alpha`'s `/slow` response keeps streaming across a reload because its generation is only closed once the response body is closed. A failing candidate for `alpha` leaves the previous generation serving and is reported in `failed_reloads` and `last_error`.
