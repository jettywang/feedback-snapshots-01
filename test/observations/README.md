# Write-path observation: raw input, final target, actual write

This directory records how Representable's write (deserialization) path actually behaves,
using the real entry points rather than a reimplementation.

## Reproduce

```sh
# from the repository root
BUNDLE_FROZEN=true .feedback/bundle-env exec ruby -Ilib test/observations/write_path.rb
BUNDLE_FROZEN=true .feedback/bundle-env exec ruby -Ilib -Itest test/write_path_test.rb
```

`write_path.rb` prepends logging to the real `Representable::Pipeline`, `Binding#evaluate_option`
and the real `Representable::SetValue`/`Setter` functions. It does not modify `lib/`.

The companion `test/write_path_test.rb` pins the same conclusions as ordinary assertions;
run it with the same bundle (see the command above).

## Where each step happens (real entry points)

The public call is `from_hash` (`lib/representable/hash.rb:30`), which calls
`update_properties_from` (`lib/representable.rb:45`), which walks one binding per property
(`lib/representable.rb:65-73`). Each binding runs a compiled pipeline
(`lib/representable/binding.rb:50-56`) built by `parse_functions`
(`lib/representable/pipeline_factories.rb:18-24`).

Compiled order (verified by `Trace` on the real binding; see section D of the output):

| # | Step | Code | What it sees / does |
|---|------|------|----------------------|
| 1 | `Stop` | `pipeline_factories.rb:59` | Only when `writeable: false`. Nothing is read. |
| 2 | `StopOnExcluded` | `deserializer.rb:98` | Consults `include:`/`exclude:`; no per-field raw input. |
| 3 | `If` | `deserializer.rb:96` | Evaluates the `:if` callable with `input: nil` (it receives `options[:doc]`, the whole document), before any read. |
| 4 | `AssignName` / `AssignAs` | `serializer.rb` (`AssignName`) | Sets the document key to read. |
| 5 | `Reader` / `ReadFragment` | `deserializer.rb:11-12` | **Raw input boundary**: reads the document value (or `FragmentNotFound`). |
| 6 | `Default` / `StopOnNotFound` | `deserializer.rb:14-28` | Applies `:default` only for `FragmentNotFound`; `StopOnNotFound` ends a binding with no default. |
| 7 | `OverwriteOnNil` | `deserializer.rb:22-24` | **Write bypass**: an explicit `nil` is written directly with `SetValue` and stops the pipeline. |
| 8 | `AssignFragment` | `deserializer.rb:9` | Copies the value into `options[:fragment]`. |
| 9 | `SkipParse` | `deserializer.rb:30` | Runs **after** step 7, so it cannot veto an explicit `nil`. |
| 10 | `CreateObject::Class`/`Instance`/`Populator` | `pipeline_factories.rb:72-79`, `populator.rb:3-17` | Chooses/reuses the child target. `FindOrInstantiate` **assigns the child to the parent before parsing** (`populator.rb:13`). |
| 11 | `Decorate` | `deserializer.rb:43-57` | `prepare`s the nested representer. |
| 12 | `Deserialize` | `deserializer.rb:77-84` | Recurses into the child (`from_hash`), re-running steps 1-11 there. |
| 13 | `ParseFilter` | `deserializer.rb:86-88` | Runs on the fully parsed value, before the setter. |
| 14 | `Setter` / `SetValue` | `deserializer.rb:90-91` | **Actual write**: calls the custom `:setter` in the exec context, or `receiver.public_send(setter, value)` for `SetValue`. |

`exec_context` is fixed at `lib/representable/binding.rb:90-98`: represented object by default,
the binding for `exec_context: :binding`, the decorator for `exec_context: :decorator`.

Nested default dispatch (`lib/representable/pipeline_factories.rb:72-79`): a `:class` produces a
**new** child; `:instance` reuses one; `:populator` replaces both. If both `:class` and
`:instance` are present, the `:class` branch wins.

## Observation table

`receiver` is the object whose method actually ran. `write` is the actual writer invocation.
`read` is what step 5 returned (`FragmentNotFound` = key absent, `nil` = explicit null).
Labels are stable per run. Fields not listed were untouched; the profile starts as
`profile#N` with name/role `"OLD"/"OLD"`.

| Case | Input | gate / decision | read result | receiver and actual writes | final state |
|------|-------|-----------------|-------------|-----------------------------|-------------|
| A1 missing | `{}` | — | title/body/status/handle/profile = `FragmentNotFound` | `doc#1`; `body` `"OLD"`→`"DFLT"` | title `"OLD"` (untouched), body `"DFLT"` |
| A2 explicit null | `{"title"=>nil,"body"=>nil,"status"=>nil}` | — | title/body/status = `nil` | `doc#2`; `title`,`body`,`status` `"OLD"`→`nil` | all three `nil` |
| A3 empty string | `{"title"=>"","body"=>""}` | — | title/body = `""` | `doc#3`; `title`,`body` `"OLD"`→`""` | both `""` |
| A4 value == default | `{"body"=>"DFLT"}` | — | body = `"DFLT"` | `doc#4`; `body` `"OLD"`→`"DFLT"` | body `"DFLT"` (same values as A1) |
| B1 `:if` false | `{"nickname"=>"N2"}` | `if(nickname)=false` | nickname **not read** | `doc#5`; only `body` | nickname `"KEEP"` (untouched) |
| B2 setter keeps | `{"nickname"=>"N2"}` + allow | `if(nickname)=true`; custom setter called | nickname = `"N2"` | `doc#6`; only `body`; setter ran, kept value | nickname `"KEEP"` (same values as B1) |
| B3 setter writes | `{"nickname"=>"N2"}` + allow | `if(nickname)=true`; custom setter called | nickname = `"N2"` | `doc#7`; `body`, `nickname` `"KEEP"`→`"SET:N2"` | nickname `"SET:N2"` |
| B4 nested keep, new child | `{"profile"=>{"name"=>"PNEW","role"=>"R2"}}` | — | name=`"PNEW"`, role=`"R2"` | `doc#8`; `body`, then `profile`; `ProfileRecord#1` received `name` `"OLD"`→`"OLD"` and `role` `"OLD"`→`"R2"` | new child `ProfileRecord#1`, name `"OLD"`, role `"R2"` |
| B5 nested name absent | `{"profile"=>{"role"=>"R2"}}` | — | name=`FragmentNotFound`, role=`"R2"` | `doc#9`; `body`, `profile`; `ProfileRecord#2` received `role` only | new child, name `"OLD"` (untouched), role `"R2"` |
| B6 nested both write | `{"profile"=>{"name"=>"PNEW","role"=>"R2"}}` | — | both values | `doc#10`; `body`, `profile`; `ProfileRecord#3` received `name`,`role` | name `"PNEW"`, role `"R2"` |
| B7a `:instance` reuse | same as B4 | — | same as B4 | `doc#11`; `body`, `profile`; `profile#11` (existing) received `name`,`role` | name `"OLD"`, role `"R2"`; same object re-attached |
| B7b `:instance` partial abort | `{"profile"=>{"name"=>"NEW","role"=>"BOOM"}}` | `:role` setter raises | name=`"NEW"`, role=`"BOOM"` | `doc#12`; `body`; `profile#12`; `name` **commits** `"OLD"`→`"NEW"` | name `"NEW"`, role `"OLD"`; `BusinessError` |
| B8 explicit null + `:if true` + custom setter | `{"nickname"=>nil}` + allow | `if(nickname)=true`; custom setter **not called** | nickname=`nil` | `doc#11`; `body`; `nickname` `"KEEP"`→`nil` via `SetValue` | nickname `nil` |
| B9 explicit null + `skip_parse` + default | `{"body"=>nil}` | `Default` sees `nil`; `SkipParse` **never runs** | body=`nil` | `doc#12`; `body` `"OLD"`→`nil` | body `nil`; default not applied |
| C1 nested reject at first child field | `{"title"=>"T2","profile"=>{"name"=>"BOOM","role"=>"R2"}}` | `:name` setter raises | name=`"BOOM"` | `doc#13`; `title`,`body` only | title `"T2"`, profile untouched `"OLD"/"OLD"` |
| C2 sibling committed, then nested role rejects | `{"title"=>"T2","profile"=>{"name"=>"NEW","role"=>"BOOM"}}` | `:role` setter raises | name=`"NEW"`, role=`"BOOM"` | `doc#14`; `title`,`body`; **`ProfileRecord#5` received `name` `"OLD"`→`"NEW"`** (child never attached) | title `"T2"`; doc profile `nil`; `BusinessError` |
| C3 sibling committed, nested name rejects | `{"title"=>"T2","profile"=>{"name"=>"BOOM"}}` | `:name` setter raises | name=`"BOOM"` | `doc#15`; `title`,`body` only | title `"T2"`, profile untouched |
| C4 `:instance` reuse, role rejects | same as C2 | `:role` setter raises | same as C2 | `doc#16`; `body`; `profile#16` received `name` `"OLD"`→`"NEW"` | attached name `"NEW"`, role `"OLD"`; partial commit visible |

Exact per-case counters are printed by `write_path.rb` (`counts`, `gate/read`). For example,
A1 runs `ReadFragment` 5 times and `StopOnNotFound` 4 times (it stops at step 6 for fields
with no default); A2 adds one `OverwriteOnNil` and one `SetValue` for each explicit null.

## Same final representation, different path

The `COMPARE` section of the output proves these pairs (identical final values, different
provenance). The point of each pair is that one boundary alone cannot separate them.

| Pair | Same final values | Path difference, and which boundary can see it |
|------|-------------------|-------------------------------------------------|
| A1 vs A4 | body `"DFLT"`; one `body` write on `doc#1`/`doc#4` | A1's read is `FragmentNotFound` and `Default` supplies `"DFLT"`; A4's read is the literal `"DFLT"`. Raw-read boundary sees it; final-state and write-only boundaries do not. |
| B1 vs B2 | nickname `"KEEP"`; only `body` mutated | B1's `:if` stops **before** `ReadFragment` (nickname not read, custom setter never called); B2 reads `"N2"`, calls the setter once, and the setter keeps `"KEEP"`. Raw-read boundary sees "not requested" vs "supplied"; the write boundary does not (neither case writes nickname). |
| B4 vs B7a | profile name `"OLD"`, role `"R2"`; same writes recorded | B4 creates `ProfileRecord#1` and writes `name`/`role` on it, then attaches it; B7a writes `name`/`role` on the existing `profile#11` and re-attaches the same object. Write boundary sees receiver identity and object count; raw-read boundary does not. |
| C3 vs C2 | title `"T2"`; both raise `BusinessError` | C3 only writes `doc#15` (`title`, `body`). C2 additionally commits `name` `"OLD"`→`"NEW"` on `ProfileRecord#5`, which is **never attached** to `doc#14`; doc profile stays `nil`. Final state alone cannot see that write; the write boundary can, if it also tracks attachment. |

## Which boundary is promisable

Three candidate boundaries, evaluated against the table:

1. **Raw input (after step 5 `ReadFragment`, before step 6).**
   Sees: key absent (`FragmentNotFound`), explicit `nil`, and the literal value, per field, on the
   correct receiver. Does **not** see: the `:if`/`include`/`exclude` gates (they already
   short-circuited at steps 2-3 with `input: nil`), defaults, filters, custom setters, or the
   child's receiver identity. Promise you can keep: "the document supplied / did not supply this
   value". Cannot promise: "the value was accepted" or "the target changed".

2. **Final target state (after step 14, or after the whole `from_hash`).**
   Sees only the final values. Cannot distinguish A1/A4, B1/B2, B4/B7a, or C3/C2; it
   also silently loses writes to children that a later error prevented from being attached.

3. **Actual write (wrap `SetValue` and `Setter`, steps 7 and 14).**
   Sees the exact receiver, setter name, and value. Cannot see why a field was skipped
   (B1's gate never reaches a writer) and cannot see that an explicit `nil` skipped the custom
   setter (B8) or that `skip_parse` never ran (B9). It also records C2's unreachable write
   as "successful" unless it is paired with attachment tracking.

**Conclusion.** No single boundary carries all the semantics the team needs. The promisable
design is two-phase:

- **Phase 1, raw gate** — a check inserted between `ReadFragment` and `Default` (replace
  `StopOnNotFound` with a gate aware of `FragmentNotFound` vs `nil` vs value), **or** a
  decoration around `Binding#read`. This is the only place that can promise "the input
  explicitly supplied this field" (needed for authorization decisions on explicit `nil`) and
  the only place that can distinguish "absent" from "supplied".
- **Phase 2, write gate** — a check at the single write primitive. Wrapping both
  `Representable::SetValue` (the proc used by `OverwriteOnNil` and the pipeline) and
  `Representable::Setter` (the custom-callback path) covers every actual target mutation,
  including explicit-nil bypasses. Report the receiver and value actually written.
  Pair it with the populator's pre-attachment assignment (`populator.rb:13`) if "writes to
  detached children" must be treated differently.

For authorization, Phase 1 should decide whether the field may be read/accepted at all, and
Phase 2 should record/deny the committed mutation. If only one can be integrated, Phase 2 has the
stronger "did the target change" guarantee, but it cannot express the B1-vs-B2 input distinction;
Phase 1 has the stronger "what did the client send" guarantee, but it cannot express whether the
write reached a reachable target.

## Integration hazards observed

- `:if` runs with `input: nil` and before the read (`deserializer.rb:96`); it receives the
  whole `options[:doc]` plus `options[:as]` (the document key), but not the per-field raw
  value, so it cannot express conditions such as "only when the incoming value is blank".
  `skip_parse` sees the parsed value, but note the next hazard.
- `OverwriteOnNil` writes and stops before `SkipParse` (`deserializer.rb:22-24`,
  `pipeline_factories.rb:64-70`), so an explicit `nil` defeats both `:default` and
  `:skip_parse`, and bypasses `:setter` (B8).
- `StopOnExcluded`/`:if` run before the read, so they cannot log or authorize the raw value;
  `:exclude` also skips `:if` entirely.
- Default `:class` creates a new child; `:instance` reuses; `FindOrInstantiate` attaches before
  parsing. A failing nested callback therefore can leave a partially written, reachable child
  (B7b) or an unreachable one (C2).
- There is no transaction/rollback: a `BusinessError` from a nested setter propagates and
  leaves all prior writes committed (C2/C4). Enforcing "all-or-nothing" requires collecting
  writes and applying them after validation, or snapshot/restore, at the integration layer.
- `from_hash` requires string keys by default; symbol-key documents silently become
  `FragmentNotFound` and are skipped.

