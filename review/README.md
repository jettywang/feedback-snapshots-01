# Named-session evidence review

Run:

```sh
ruby -Ilib review/session_probe.rb
```

Expected final line: `ALL CHECKS PASSED` (exit 0).

The probe defines two apps A and B answering the same routes, each wrapped by a
middleware that writes `review.middleware_tag` into the request env and an
`x-review-middleware` header into the response. Each app writes `review.app_tag`
and sets its own cookie (`a` for A, `b` for B). Object ids printed by the probe
are runtime values; compare them within one run, not across runs.

## What the probe establishes

1. `current_session` memoizes through `rack_test_session(:default)`.
   `rack_test_session(nil)` is the only form that bypasses the hash and builds a
   fresh `Session` every call.
2. `with_session(:name)` only swaps `@_rack_test_current_session`. Session
   construction is lazy, so the app is resolved by `build_rack_test_session`
   at first use of that name, not at `with_session` entry.
3. `with_session` has `ensure`, so an exception raised in the block restores the
   outer current session. After the abort, `last_request`, `last_response` and
   the cookie jar seen through the Methods API belong to the pre-block session.
4. The named Session and its jar are not rolled back. They stay in
   `@_rack_test_sessions[:named]`, including the request that succeeded before
   the raise (and, for an app-level raise, the failed `last_request`).
5. `Session#restore_state` restores request/response/jar and the
   `after_request` list, but it does not restore the Methods current-session
   pointer. It is a Session-level snapshot, not a `with_session` substitute.
6. Session construction captures the `app` object once. Changing the harness
   `app` method later does not rewire memoized sessions. A kept named session
   still calls the old app object and keeps the old jar; a new session name
   built after the change calls the new app object.
7. Because both apps are present in the same process and answer identical
   routes, a status-only assertion cannot distinguish them. The distinguishing
   evidence is the env tag/middleware tag, the response app header, the cookie
   name/value, and object identity of the Session and jar.

## Evidence caveat for Rack::Test's parallel regression

After an abort, a delegated `last_response` is the outer chain's response, not
the named chain's last response. A test that catches the exception and then
asserts through the Methods API is asserting the old chain. To assert the named
chain deliberately, re-enter `with_session(:name)` and read from that session,
or read the named Session object directly. Do not infer which app answered from
the status code alone when both apps use the same routes.

## Recheck steps

1. Run `ruby -Ilib review/session_probe.rb`; require exit 0.
2. Confirm section 2 `after_abort` has the same `current_session` id as
   `after_first_default_get`, while the named slot id is different.
3. Confirm section 3 `named_reentry` has the same session and jar ids as
   `inside_named_after_request`, and its request env tags are `A`/`mw-A`.
4. Confirm section 4 `inside_named_after_app_raise` has `last_request` path
   `/boom` but the previous `last_response` body; after the block, the default
   request ids are unchanged.
5. Confirm section 6 `kept_named_after_host_swap` still shows app A and the
   `a` cookie, while `fresh_named_after_host_swap` shows app B and the `b`
   cookie.
6. Repeat the run with a different seed/order only if the harness is changed;
   the probe itself has no randomness.
