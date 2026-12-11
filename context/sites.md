# Sites

A site is a named Rack application whose configuration can be replaced while it is serving requests. `falcon sites` hosts several sites behind a single listener, so replacing one site's configuration (or failing to) does not interrupt its neighbours.

## Registry

Sites are described by a registry document. Each `path` may point at a `.ru` Rack application or a `.rb` protocol middleware file:

``` yaml
sites:
  - name: alpha
    authority: alpha.localhost
    path: apps/alpha/config.ru
  - name: beta
    authority: beta.localhost
    path: apps/beta/config.ru
```

Each site is addressed by its `authority`. Requests whose authority does not match any site are answered by the shared status endpoint or with `404`.

## Generations

Each successful reload creates a new *generation*. New requests are dispatched to the current generation. A request that is still reading an older response body keeps that generation alive; the generation is closed only once its last response body has been closed. Long responses therefore finish naturally rather than being cut off by a configuration change.

If a candidate fails to build (for example a syntax error or a missing file), the site keeps serving its previous generation. The failure is recorded in the status as `failed_reloads` and `last_error`. A failed candidate for one site never affects the other sites, the listener, or the process.

If a candidate describes exactly the content that is already effective, the reload is skipped: the generation is not replaced and in-flight requests are untouched.

## Status

The shared status endpoint reports every site:

``` bash
curl -H 'Host: alpha.localhost' http://localhost:8080/.falcon/status
```

The document includes the process id, the bound addresses, the number of in-flight responses, the active fiber count, and per site:

- `effective_generation` and `generation`: the generation currently serving new requests.
- `content`: the path, size, modification time and digest of the configuration file for that generation.
- `in_flight`: responses still being read, including responses from older generations.
- `reloads`, `skipped_reloads`, `failed_reloads`, `last_error`: what happened on the last reloads.
- `last_reload`: the most recent reload receipt, including whether it activated a new generation, skipped an unchanged candidate or failed, the previous and effective generations, and any error. This distinguishes a reload that really took effect from one that was skipped or failed.
- `generations`: every live generation, with its state (`active`, `draining` or `closed`) and content.

Responses also carry `x-falcon-site` and `x-falcon-generation` headers, so a response can be attributed to the exact generation that served it.

## Reloading

Send `SIGHUP` to the process, or call {ruby Falcon::Site::Host#reload!}. Reloads run asynchronously in a dedicated task, so the signal handler never blocks on a slow candidate. Each site's candidate is built concurrently, so a slow candidate for one site does not delay the others.
