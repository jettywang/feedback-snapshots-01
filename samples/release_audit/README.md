# Offline release audit

An offline verification entry point for Rubyzip-produced update archives. It
answers one question for a finished release file: did the archive actually
carry out every member disposition (retain / replace / remove) that the
release checklist declared?

It exists because a ZIP has two independent ways to enumerate members, and a
failed or partial commit can make them disagree:

- the **central directory** (the authoritative name-to-entry relationship that
  `Zip::File` and most random-access readers use), and
- the **local file headers** read in physical order by a streaming client
  (`Zip::InputStream`, `java.util.zip.ZipInputStream`, ...).

When a commit rewrites the central directory but leaves old local headers in
the byte stream, the central directory looks correct while a sequential
client still encounters the stale entries. This tool reads both ways and
reports any disagreement instead of trusting one of them.

## What is checked, separately

For every logical name declared in the manifest, three bodies of evidence are
kept distinct and each conclusion cites the file and view it came from:

1. **Central-directory relationship** — which name maps to which entry, and
   whether duplicates exist.
2. **Actually readable content** — decompressed bytes and their SHA-256, from
   both views, including whether the content is readable at all.
3. **Candidate-only changes** — logical names the manifest says were changed
   in the candidate archive but that never reached the release.

Naming conventions are supplied entirely by the caller through the manifest.
The tool never infers that two paths are "the same" member; raw member names
are mapped to logical names only through the explicit `logical_names` table.

Each disposition is reported as one of:

- `IMPLEMENTED` — fully carried out and verifiable,
- `NOT IMPLEMENTED` — a concrete contradiction was found,
- `NEEDS VERIFICATION` — there is not enough evidence to decide (for example a
  member the manifest never declares). No disposition is guessed.

Legal duplicate content and ordinary updates are preserved: duplicates that
share identical content are accepted when the manifest sets
`allow_shared_content: true`, and a normal in-place update whose local header
moves is not misreported.

## Manifest

See `manifest.example.yml`. A manifest declares:

- `logical_names` — each logical name with every raw member name (alias) that
  represents it,
- `dispositions` — per logical name, the `action` (`retain`, `replace`,
  `remove`), optional `expected_content`, and optional
  `allow_shared_content`,
- `candidate_changes` — optional logical names to compare against the
  candidate archive.

A raw member name may only belong to one logical name; the loader rejects a
manifest that aliases the same name twice.

## Running the audit

```shell
ruby -Ilib samples/release_audit/audit_release.rb \
  --manifest path/to/manifest.yml \
  --release  path/to/release.zip \
  --candidate path/to/candidate.zip \
  --format text
```

`--candidate` and `--format` are optional. `--format json` emits a
machine-readable report. The process exits `0` only when every disposition is
implemented and nothing needs verification; it exits `1` when any finding is
`NOT IMPLEMENTED` or `NEEDS VERIFICATION`, and `2` on manifest or file errors.

## Drill

`build_drill.rb` generates a self-contained scenario in an output directory:

- two small members spelling the same logical name
  (`conf/routing.conf` and `config/routing.conf`),
- one distinct member genuinely allowed to share content
  (`notice.txt` and `META-INF/notice.txt`, identical bytes),
- one ordinary update (`app/payload.bin`),
- one removed legacy member (`legacy/route.old`),
- `release-faulty.zip`, which simulates a failed commit: the central
  directory drops the legacy member while its local header stays readable
  sequentially.

```shell
ruby -Ilib samples/release_audit/build_drill.rb --out /tmp/drill
cp samples/release_audit/manifest.example.yml /tmp/drill/manifest.yml

# Well-formed release: all dispositions implemented, exit 0.
ruby -Ilib samples/release_audit/audit_release.rb \
  -m /tmp/drill/manifest.yml -r /tmp/drill/release-good.zip \
  -c /tmp/drill/candidate.zip

# Failed commit: the removed member is flagged NOT IMPLEMENTED, exit 1.
ruby -Ilib samples/release_audit/audit_release.rb \
  -m /tmp/drill/manifest.yml -r /tmp/drill/release-faulty.zip \
  -c /tmp/drill/candidate.zip
```

The drill also produces `release-candidate-only.zip` (a change present in the
candidate but missing from the release) and `release-undeclared.zip` (a member
the manifest does not declare, reported as needing verification).

## Files

- `manifest_schema.rb` — loads and validates the caller's manifest.
- `views.rb` — the central-directory view and the sequential view, plus an
  independent validated scan of inter-entry gaps for orphan local headers.
- `auditor.rb` — combines the views into per-disposition findings.
- `report.rb` — text and JSON rendering, with per-finding evidence.
- `audit_release.rb` — command-line entry point.
- `build_drill.rb` — builds the drill archives.
