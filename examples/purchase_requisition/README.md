# Purchase requisition: draft & review

A purchase requisition (采购申请) moves through two actions — drafting (拟定)
and review (复核) — that share a single dry-validation contract structure.

- `contract.rb` — `RequisitionContract` holds the common field validation;
  `DraftContract` / `ReviewContract` subclass it and inherit the schema.
- `workflow.rb` — versions every confirmed submission, binds each review
  receipt to an explicit version and field scope, and hands a `Decision`
  (passed action + approved fields + effective version) to the save
  operation. Roles are confirmed by the application before calling; the
  workflow only records the actor it is given.
- `scenario.rb` — runs draft → review → legal resubmit, interleaves a
  stale-version review and a type-error change, and asserts every contract
  outcome, the actually-saved versions, and receipt validity scope.

Semantics:

- An invalid submission returns form errors and never replaces confirmed
  material (saved record and receipts stay untouched).
- Resubmitting keeps review evidence whose field scope was not changed;
  a receipt is dropped only when its own fields were touched, so changes to
  permission fields force a re-review of exactly the affected receipts.
- A receipt issued for an old version is rejected and cannot fill a gap on
  the current version.

Run it from the repository root:

```sh
.feedback/bundle-env exec ruby -Ilib examples/purchase_requisition/scenario.rb
```
