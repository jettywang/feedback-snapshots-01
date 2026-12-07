---
title: Preview Range
---

The `preview_range` plugin adds an auditable file-reading Rack entry point for
**previews that must only expose an approved byte interval** — for example a
support agent reading the opening explanation of an attachment while the full
content remains gated by a separate approval.

The range is **not** taken from the client's `Range` header. It is bound to a
server-side [grant](#grants) that names one Shrine uploaded file and one
inclusive byte interval. The endpoint validates the exact interval that will
be returned against the file size before building the response, and the Rack
body enforces that interval while streaming fixed-size read blocks. This
matters when block boundaries cut through the approved interval (or through
multi-byte text): declaring `Content-Range` in the headers alone would still
let a whole-block reader emit bytes outside the grant.

Every decision and streaming lifecycle event is written to an
[audit log](#audit-log), and the underlying file is opened lazily when the
body is consumed and closed when the Rack server closes the body — including
when consumption stops early.

## Setup

```rb
class MyUploader < Shrine
  plugin :preview_range, chunk_size: 16 * 1024
end
```

Options:

- `:chunk_size` — fixed read block size (default `16*1024`). Smaller values are
  useful in tests to force blocks that cross the approved interval.
- `:disposition` — `Content-Disposition` disposition (default `"inline"`).
- `:cache_control` — default `"private, no-store"`, because responses are
  authorization-bound.
- `:content_type` — force the response content type; otherwise the file's
  MIME metadata or the extension is used.

## Grants

A `Shrine::PreviewGrant` is the approval record. It is bound to an
`UploadedFile` (storage key, id and the resolved local path for
`FileSystem` storage), a `start_offset..end_offset` byte interval, and optional
audit metadata such as `ticket`, `subject`, `granted_by` and `reason`.

The plugin ships with a thread-safe in-memory `Shrine::PreviewGrantRegistry`
that issues opaque bearer tokens:

```rb
grants = Shrine::PreviewGrantRegistry.new

grant = grants.issue(
  uploaded_file,
  start_offset: 0,
  end_offset: 4095,                 # only the opening 4 KiB is approved
  ticket:      "TICKET-58604",
  subject:     "support-agent@example",
  granted_by:  "approval-service",
  reason:      "客服查看附件开头说明",
)

grant.token #=> opaque token presented by the preview client
```

In a real application the registry is usually replaced by your approval
system (a persisted ticket/approval row or a signed token). The endpoint
resolves the grant through a callable `authorizer`, so any source works:

```rb
endpoint = MyUploader.preview_range_endpoint(
  authorizer: ->(request) { ApprovalService.preview_grant_for(request.params["grant"]) },
  audit_log:  audit_log,
)
```

The default registry adapter `grants.method(:resolve_request)` reads
`?grant=<token>` or an `Authorization: Bearer <token>` header.

## Mounting the endpoint

Mount the returned Rack app like any other Shrine endpoint:

```rb
# config.ru
require "./app"

grants = Shrine::PreviewGrantRegistry.new
audit  = Shrine::PreviewAuditLog.new

run MyUploader.preview_range_endpoint(
  authorizer: grants.method(:resolve_request),
  audit_log:  audit,
)
```

A request with a valid grant returns `206 Partial Content` with the validated
representation:

```http
GET /preview?grant=9f3c…
206 Partial Content
Content-Length: 4096
Content-Type: text/plain; charset=utf-8
Content-Range: bytes 0-4095/18432
Accept-Ranges: none
Cache-Control: private, no-store
X-Preview-Grant-Id: 9b1e…
```

The body yields the exact approved bytes, sliced from each read block that
overlaps the interval. A missing/unknown/expired grant returns `403` and a
static error body **without opening the file**; an interval that no longer
fits the file returns `416`.

## Consumption and closure

The body is a standard Rack body object (`#each` / `#close`). The file stream
is opened on the first `#each` and closed by `#close`, which a Rack server
calls after a full response or when the client disconnects. If a consumer
stops iterating early (for example after the first chunk), calling `#close`
closes the underlying local file and the audit record marks
`completed: false` with the bytes delivered so far.

```rb
status, headers, body = endpoint.call(env)
body.each { |chunk| client.write(chunk) } # full consumption
body.close                                # always closes the stream
```

## Audit log

`Shrine::PreviewAuditLog` records monotonic, timestamped events:

- `preview_authorized` — grant identity, bound file identity and the resolved
  `{ begin, end, length }` interval;
- `preview_denied` / `preview_error_response` — rejection reason;
- `preview_stream_opened` — the bound local path and block size;
- `preview_block_read` — every fixed block's file offset, size and decision
  (`whole`, `sliced`, `before_range`, `after_range`) plus slice offsets;
- `preview_chunk_yielded` — every Rack chunk's absolute offset and byte count;
- `preview_stream_completed` — delivered bytes and chunk/block counts;
- `preview_stream_closed` — `completed`, delivered bytes and
  `underlying_closed`.

Events are kept in memory and can be mirrored as JSON Lines or exported:

```rb
audit = Shrine::PreviewAuditLog.new(io: File.open("preview-audit.jsonl", "a"))
# …
audit.write_jsonl("preview-audit.jsonl")
```

## Full downloads stay separately authorized

This plugin only governs grant-bound previews. Full attachment downloads
continue to use the existing [`download_endpoint`](download_endpoint.md)
authorization (for example HMAC-signed expiring URLs via `secret_key`, or the
application's own authorization in front of the mounted endpoint). The two
entries are intentionally separate: a preview grant never authorizes the full
file, and an unauthorized full-download request is rejected by the existing
signature/authorization before its file body is opened.

## Verification

The repository includes a deterministic acceptance scenario that builds a
multi-byte UTF-8 notice, chooses an interval whose edges cut 16-byte blocks,
fully consumes one cross-block preview, ends a second consumption early, and
checks the unauthorized full download opens no stream:

```sh
ruby -Ilib test/acceptance/preview_range_acceptance.rb
```

It writes `evidence/preview-range/` with `SUMMARY.md`, `report.json`,
`audit-log.jsonl` and the retrieved raw byte artifacts. The matching Minitest
coverage is `test/plugin/preview_range_test.rb`.
