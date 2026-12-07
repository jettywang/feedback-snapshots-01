# Encoding evidence and original-byte positions

SmarterCSV turns CSV bytes into hashes. When two suppliers submit files that
decode to the same table but use different encodings (or one carries a BOM),
the decoded hashes alone cannot tell an operator *which format was actually
used* or *where each value lived in the original bytes*.

Pass `encoding_evidence: true` to opt into a passive provenance report. The
feature is off by default; ordinary reads, result hashes and the hot path are
unchanged.

## Quick start

```ruby
reader = SmarterCSV::Reader.new("supplier_b_gb18030.csv",
                                file_encoding: "gb18030",
                                encoding_evidence: true)
rows = reader.process
evidence = reader.encoding_evidence

evidence[:encoding][:basis]                 # => :explicit_option
evidence[:encoding][:effective_source_encoding] # => "GB18030"
evidence[:encoding][:bom]                   # => nil for a BOM-less GB18030 file

record = evidence[:records].find { |r| r[:role] == :data && r[:row_index] == 0 }
record[:byte_start]                         # => 37  (0-based, half-open)
record[:byte_end]                           # => 86
field = record[:fields].find { |f| f[:name] == "remark" }
field[:byte_start], field[:byte_end]        # => [67, 85]
field[:output_value]                        # => "华东仓补货（加急）"

# Class-level API stores the same report per thread:
rows = SmarterCSV.process(path, encoding_evidence: true)
SmarterCSV.encoding_evidence[:encoding][:basis]
```

## Coordinate contract

- Offsets are **byte** offsets from the first byte of the original source
  (the file on disk, or the first byte emitted by a stream), zero-based and
  half-open `[byte_start, byte_end)`.
- A BOM is reported separately as `encoding.bom.range` (for UTF-8: `[0, 3)`
  with `bytes_hex: "efbbbf"`) and excluded from the first record's content
  range.
- Record ranges cover every physical line of a logical record, including the
  row separator and stitched continuation lines for quoted multi-line fields.
- Field ranges are scanned at byte level from the raw source bytes, so
  multibyte encodings (UTF-8, GB18030, ...) never shift the offsets. A range
  can be read back directly:

  ```ruby
  fragment = File.binread(path).byteslice(field[:byte_start],
                                          field[:byte_end] - field[:byte_start])
  fragment.force_encoding("GB18030").encode("UTF-8") == field[:output_value]
  ```

## Encoding basis

`encoding.basis` is one of:

- `:explicit_option` — the caller passed `file_encoding:` (its raw value is
  preserved in `requested_option`, including an `ext:int` transcoding pair).
- `:bom_signature` — no explicit encoding, but a recognized BOM prefix
  determines the source encoding (UTF-8/UTF-16/UTF-32, BE/LE).
- `:default_option` — neither; SmarterCSV uses its default `file_encoding:
  "utf-8"`. SmarterCSV auto-detects separators and strips BOMs; it does **not**
  sniff non-BOM text encodings. A GB18030 file read under this default keeps
  the raw bytes leniently and produces invalid UTF-8 strings — the evidence
  report makes that visible instead of hiding it.

## Forward-only streams

Non-seekable inputs (pipes, STDIN, custom one-pass IOs) are wrapped in
`PeekableIO` exactly as for normal detection. The recorder accounts for a BOM
stripped during the initial `peek` via a coordinate base correction, so the
reported ranges match those of a seekable file read. On a true one-pass
stream a consumed range cannot be re-read randomly (a real pipe raises
`Errno::ESPIPE` on `rewind`); the offsets remain usable as checkpoints during
the forward pass to harvest the minimal fragment in flight, and are always
re-verifiable against the persisted original archive.

A worked forensic walkthrough with two supplier archives, dual explicit/default
re-checks, fragment readback and a forward-only example lives in
[`forensics/REPORT.md`](../forensics/REPORT.md) with runnable scripts under
[`forensics/tools/`](../forensics/tools/).

## Scope notes

- Field-level ranges use the byte scanner for the default ASCII-compatible
  single-byte `col_sep`/`quote_char` configuration. Record-level ranges are
  exact for any separator.
- For an `ext:int` transcoding-pair handle the reader may hand the recorder
  already-transcoded line bytes; the demonstrated single-encoding and default
  UTF-8 paths report original-source byte coordinates exactly.
- The recorder never mutates row hashes and stores no fragments by default;
  production forensic pipelines that need post-hoc fragment proof should
  persist the original file digest and/or capture target fragments.
