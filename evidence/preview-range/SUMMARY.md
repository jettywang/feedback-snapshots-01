# Preview range acceptance evidence — FB-20261208-WORK-58604

Generated: 2026-12-07T16:42:55.270187Z (Ruby 4.0.7, Rack 3.2.8)

## Scenario

- Fixture: `/tmp/claude-501/shrine-preview-58604-40612/support/customer-service-note.txt` (1351 bytes, sha256 `e25c81b5318eb5e8c507c9f796d62e88b0aefe150fe04c058c8f29df55e99584`), multibyte UTF-8 Chinese notice.
- Approved interval: bytes `87..534` (length 448), block size 16.
- Misalignment: `start % block = 7`, `(end+1) % block = 7`, blocks touched 29; edges cut the 16-byte read grid.

## Consumption 1 — full cross-block preview

- Status: **206**
- Response headers:

```json
{
  "content-length": "448",
  "content-type": "text/plain",
  "content-disposition": "inline; filename=\"customer-service-note.txt\"",
  "content-range": "bytes 87-534/1351",
  "accept-ranges": "none",
  "cache-control": "private, no-store",
  "x-preview-grant-id": "4c3f2830-bc19-4119-901e-e1c0f9db1af8"
}
```

- Delivered 448 bytes in 29 Rack chunks; sha256 `7e30c53c0c8df7726e5937920859b256c73ee6c06704da1b0dc36c584d7a8836`.
- Raw bytes match the source interval: **yes** (`preview-full.bin` == `source-slice.bin`, identical SHA-256).
- Body finished: true; body closed: true; underlying IO: opens=1, closes=1, underlying_closed=true, offsets 0..528 (34 blocks).

## Consumption 2 — early termination

- Status: **206**; headers declare the same validated `Content-Range`.
- Delivered 9/448 bytes after the first chunk, then `close`.
- Exact prefix of approved slice: **yes** (`preview-early.bin`).
- Recorded completion: `completed=false`; stream closed: true; underlying IO: opens=1, closes=1, underlying_closed=true, offsets 0..80 (6 blocks).

## Full download — existing separate authorization

- Unauthorized forged signature: status **403**, body `Signature does not match`; storage opens=0 and reads=0 (no file body/stream opened).
- Valid signed URL: status **200**, 1351 bytes, matches source: **yes** (`full-download.bin`); IO: opens=1, closes=1, underlying_closed=true, offsets 0..0 (1 blocks).

## Checks

- [x] fixture contains multibyte UTF-8 text
- [x] approved interval crosses multiple read blocks — `blocks_touched=29`
- [x] read-block boundaries are misaligned with the allowed interval — `start_mod=7, end_next_mod=7`
- [x] approved slice is the opening explanation and is valid UTF-8
- [x] preview grant is bound to a real local Shrine file — `/tmp/claude-501/shrine-preview-58604-40612/support/customer-service-note.txt`
- [x] full preview returns 206 Partial Content — `status=206`
- [x] full preview Content-Range declares the validated actual interval — `bytes 87-534/1351`
- [x] full preview Content-Length equals approved interval length — `448`
- [x] full preview raw bytes exactly equal the source interval — `got=448 expected=448`
- [x] full preview crosses at least two Rack chunks — `chunks=29`
- [x] chunk boundaries cut through multibyte text (raw reassembly still exact) — `some chunk is not standalone UTF-8 but joined slice is valid`
- [x] full consumption marks body finished
- [x] full consumption closes the Rack body
- [x] underlying local file stream was opened and closed — `{"opens":1,"reads":[{"offset":0,"requested":16,"returned":16},{"offset":16,"requested":16,"returned":16},{"offset":32,"requested":16,"returned":16},{"offset":48,"requested":16,"returned":16},{"offset":64,"requested":16,"returned":16},{"offset":80,"requested":16,"returned":16},{"offset":96,"requested":16,"returned":16},{"offset":112,"requested":16,"returned":16},{"offset":128,"requested":16,"returned":16},{"offset":144,"requested":16,"returned":16},{"offset":160,"requested":16,"returned":16},{"offset":176,"requested":16,"returned":16},{"offset":192,"requested":16,"returned":16},{"offset":208,"requested":16,"returned":16},{"offset":224,"requested":16,"returned":16},{"offset":240,"requested":16,"returned":16},{"offset":256,"requested":16,"returned":16},{"offset":272,"requested":16,"returned":16},{"offset":288,"requested":16,"returned":16},{"offset":304,"requested":16,"returned":16},{"offset":320,"requested":16,"returned":16},{"offset":336,"requested":16,"returned":16},{"offset":352,"requested":16,"returned":16},{"offset":368,"requested":16,"returned":16},{"offset":384,"requested":16,"returned":16},{"offset":400,"requested":16,"returned":16},{"offset":416,"requested":16,"returned":16},{"offset":432,"requested":16,"returned":16},{"offset":448,"requested":16,"returned":16},{"offset":464,"requested":16,"returned":16},{"offset":480,"requested":16,"returned":16},{"offset":496,"requested":16,"returned":16},{"offset":512,"requested":16,"returned":16},{"offset":528,"requested":16,"returned":16}],"closes":1,"last_io_closed":true}`
- [x] reader scanned the block grid from offset 0 through the end block and never past it — `reads=[0, 16, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 272, 288, 304, 320, 336, 352, 368, 384, 400, 416, 432, 448, 464, 480, 496, 512, 528]`
- [x] early preview still returns 206 with the full approved range headers
- [x] early consumption delivered only a prefix of the approved bytes — `delivered=9/448`
- [x] early bytes are an exact prefix of the approved slice
- [x] early termination is recorded as not completed — `{seq: 77, time: "2026-12-07T16:42:55.268862Z", event: "preview_stream_closed", grant_id: "791722f3-7b17-4845-89ed-97c451e1368b", completed: false, started: true, delivered_bytes: 9, chunk_count: 1, block_count: 6, underlying_closed: true}`
- [x] early consumption still closes the underlying stream — `{"opens":1,"reads":[{"offset":0,"requested":16,"returned":16},{"offset":16,"requested":16,"returned":16},{"offset":32,"requested":16,"returned":16},{"offset":48,"requested":16,"returned":16},{"offset":64,"requested":16,"returned":16},{"offset":80,"requested":16,"returned":16}],"closes":1,"last_io_closed":true}`
- [x] early stop never reads beyond the block that yields the first slice
- [x] unauthorized full download is rejected by the existing signature authorization — `status=403`
- [x] unauthorized full request never opened the file/body stream — `{"opens":0,"reads":[],"closes":0,"last_io_closed":null}`
- [x] unauthorized full response uses a static error body, not a file body — `Array`
- [x] valid separate authorization still serves the complete file — `delivered=1351/1351`
- [x] authorized full download opens and closes the local stream
- [x] full download carries no preview-only range headers — `content-length=1351, content-range=nil`
- [x] unknown preview grant is rejected with 403 and opens no stream — `status=403`

**Result: 28/28 checks passed; all_passed=true.**

Full per-block geometry and every lifecycle event are in `report.json` and `audit-log.jsonl` (79 events).
