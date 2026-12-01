# PURL import reconciliation report

Import check step for migrating a raw-name governance ledger to PURL.

- Generated at: `2026-12-02T00:00:00Z`
- Legacy index: `gov-package-ledger-raw-v1`
- Import batch: `import-batch-20261202-01`
- Similar-name advisory threshold: `0.7`

## Summary

| Metric | Value |
| --- | --- |
| batch_id | import-batch-20261202-01 |
| ledger_id | gov-package-ledger-raw-v1 |
| import_coordinates | 14 |
| import_groups | 11 |
| legacy_records | 11 |
| items | {"linked": 7, "merged": 1, "new": 1, "pending_review": 2} |
| proven_merge_records | 4 |
| conflicts | {"total": 3, "pending_human_review": 2, "separated_by_purl_type": 1} |
| legacy_trace | {"incorporated": 9, "preserved_unmatched": 2} |
| access_grants_consolidated | 14 |
| issues | 0 |
| similarity_threshold | 0.7 |

## Reconciled items（导入核对项）

### npm:@babel/core
- Canonical PURL: `pkg:npm/%40babel/core@7.24.7`
- Disposition: **linked** (basis: `exact_raw`)
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-001`, `IMP-002`
- Raw coordinates preserved:
  - `IMP-001` npm:@babel/core@7.24.7 -> `pkg:npm/%40babel/core@7.24.7`
  - `IMP-002` npm:@Babel/Core@7.24.7 -> `pkg:npm/%40babel/core@7.24.7`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-NPM-0001` `npm:@babel/core`@7.24.0 -> `pkg:npm/%40babel/core@7.24.0` [`exact_raw`] access: team-frontend:maintain, secops:read
- Access carried with provenance:
  - `team-frontend:maintain` <- `LEG-NPM-0001`
  - `secops:read` <- `LEG-NPM-0001`
- Rationale: Identity key 'npm:@babel/core' matches 1 legacy record(s) under proof rule 'npm_case_insensitive'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'npm_case_insensitive' (canonical form '@babel/core'): import IMP-002 raw '@Babel/Core'. 2 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### npm:lodash
- Canonical PURL: `pkg:npm/lodash@4.17.21`
- Disposition: **linked** (basis: `normalized_equivalent`)
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-003`
- Raw coordinates preserved:
  - `IMP-003` npm:Lodash@4.17.21 -> `pkg:npm/lodash@4.17.21`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-NPM-0002` `npm:lodash`@4.17.21 -> `pkg:npm/lodash@4.17.21` [`normalized_equivalent`] access: team-frontend:read
- Access carried with provenance:
  - `team-frontend:read` <- `LEG-NPM-0002`
- Rationale: Identity key 'npm:lodash' matches 1 legacy record(s) under proof rule 'npm_case_insensitive'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'npm_case_insensitive' (canonical form 'lodash'): import IMP-003 raw 'Lodash'. 1 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### npm:react
- Canonical PURL: `pkg:npm/react@18.3.1`
- Disposition: **linked** (basis: `exact_raw`)
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-004`
- Raw coordinates preserved:
  - `IMP-004` npm:react@18.3.1 -> `pkg:npm/react@18.3.1`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-NPM-0003` `npm:react`@18.3.1 -> `pkg:npm/react@18.3.1` [`exact_raw`] access: team-frontend:admin, secops:read
- Access carried with provenance:
  - `team-frontend:admin` <- `LEG-NPM-0003`
  - `secops:read` <- `LEG-NPM-0003`
- Rationale: Identity key 'npm:react' matches 1 legacy record(s) under proof rule 'npm_case_insensitive'. 2 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### npm:react-dom
- Canonical PURL: `pkg:npm/react-dom@18.3.1`
- Disposition: **pending_review**
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-005`
- Raw coordinates preserved:
  - `IMP-005` npm:react-dom@18.3.1 -> `pkg:npm/react-dom@18.3.1`
- Related conflicts: `CF-001`
- Rationale: No proven identity match in the legacy index; one or more similar legacy names were found but similarity is not a normalization proof, so the group is held for manual review and no legacy access is copied onto it.

### npm:requests
- Canonical PURL: `pkg:npm/requests@2.0.1`
- Disposition: **linked** (basis: `exact_raw`)
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-006`
- Raw coordinates preserved:
  - `IMP-006` npm:requests@2.0.1 -> `pkg:npm/requests@2.0.1`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-NPM-0004` `npm:requests`@2.0.1 -> `pkg:npm/requests@2.0.1` [`exact_raw`] access: team-integrations:write
- Access carried with provenance:
  - `team-integrations:write` <- `LEG-NPM-0004`
- Related conflicts: `CF-003`
- Rationale: Identity key 'npm:requests' matches 1 legacy record(s) under proof rule 'npm_case_insensitive'. 1 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### npm:@angular/core
- Canonical PURL: `pkg:npm/%40angular/core@17.3.4`
- Disposition: **linked** (basis: `normalized_equivalent`)
- Proof rule: `npm_case_insensitive`
- Import references: `IMP-007`
- Raw coordinates preserved:
  - `IMP-007` npm:@angular/core@17.3.4 -> `pkg:npm/%40angular/core@17.3.4`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-NPM-0005` `npm:@Angular/Core`@17.3.0 -> `pkg:npm/%40angular/core@17.3.0` [`normalized_equivalent`] access: team-frontend:maintain
- Access carried with provenance:
  - `team-frontend:maintain` <- `LEG-NPM-0005`
- Rationale: Identity key 'npm:@angular/core' matches 1 legacy record(s) under proof rule 'npm_case_insensitive'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'npm_case_insensitive' (canonical form '@angular/core'): legacy LEG-NPM-0005 raw '@Angular/Core'. 1 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### pypi:requests
- Canonical PURL: `pkg:pypi/requests@2.32.3`
- Disposition: **linked** (basis: `normalized_equivalent`)
- Proof rule: `pypi_pep503_name_normalization`
- Import references: `IMP-008`
- Raw coordinates preserved:
  - `IMP-008` pypi:Requests@2.32.3 -> `pkg:pypi/requests@2.32.3`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-PY-0001` `pypi:requests`@2.31.0 -> `pkg:pypi/requests@2.31.0` [`normalized_equivalent`] access: team-platform:admin, secops:read
- Access carried with provenance:
  - `team-platform:admin` <- `LEG-PY-0001`
  - `secops:read` <- `LEG-PY-0001`
- Related conflicts: `CF-003`
- Rationale: Identity key 'pypi:requests' matches 1 legacy record(s) under proof rule 'pypi_pep503_name_normalization'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'pypi_pep503_name_normalization' (canonical form 'requests'): import IMP-008 raw 'Requests'. 2 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### pypi:python-dateutil
- Canonical PURL: `pkg:pypi/python-dateutil@2.9.0`
- Disposition: **merged** (basis: `exact_raw`)
- Proof rule: `pypi_pep503_name_normalization`
- Import references: `IMP-009`, `IMP-010`, `IMP-011`
- Raw coordinates preserved:
  - `IMP-009` pypi:python_dateutil@2.9.0 -> `pkg:pypi/python-dateutil@2.9.0`
  - `IMP-010` pypi:Python-Dateutil@2.9.0 -> `pkg:pypi/python-dateutil@2.9.0`
  - `IMP-011` pypi:python-dateutil@2.9.0 -> `pkg:pypi/python-dateutil@2.9.0`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-PY-0002` `pypi:python_dateutil`@2.9.0.post0 -> `pkg:pypi/python-dateutil@2.9.0.post0` [`exact_raw`] access: team-data:read
  - `LEG-PY-0003` `pypi:python-dateutil`@2.8.2 -> `pkg:pypi/python-dateutil@2.8.2` [`exact_raw`] access: team-data:write, secops:read
- Access carried with provenance:
  - `team-data:read` <- `LEG-PY-0002`
  - `team-data:write` <- `LEG-PY-0003`
  - `secops:read` <- `LEG-PY-0003`
- Rationale: Identity key 'pypi:python-dateutil' matches 2 legacy record(s) under proof rule 'pypi_pep503_name_normalization'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'pypi_pep503_name_normalization' (canonical form 'python-dateutil'): import IMP-009 raw 'python_dateutil'; import IMP-010 raw 'Python-Dateutil'; legacy LEG-PY-0002 raw 'python_dateutil'. The legacy index stores 2 distinct old ids (LEG-PY-0002, LEG-PY-0003) for one proven item; they are consolidated into a single PURL item and every old id and raw coordinate is retained. 3 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### pypi:django
- Canonical PURL: `pkg:pypi/django@5.0.6`
- Disposition: **linked** (basis: `exact_raw`)
- Proof rule: `pypi_pep503_name_normalization`
- Import references: `IMP-012`
- Raw coordinates preserved:
  - `IMP-012` pypi:Django@5.0.6 -> `pkg:pypi/django@5.0.6`
- Legacy references (old IDs and raw coordinates retained):
  - `LEG-PY-0004` `pypi:Django`@5.0.6 -> `pkg:pypi/django@5.0.6` [`exact_raw`] access: team-backend:maintain, secops:read
- Access carried with provenance:
  - `team-backend:maintain` <- `LEG-PY-0004`
  - `secops:read` <- `LEG-PY-0004`
- Rationale: Identity key 'pypi:django' matches 1 legacy record(s) under proof rule 'pypi_pep503_name_normalization'. Raw spelling variants are proven equivalent by the ecosystem normalization rule 'pypi_pep503_name_normalization' (canonical form 'django'): import IMP-012 raw 'Django'; legacy LEG-PY-0004 raw 'Django'. 2 access grant(s) are carried onto the merged item with per-grant legacy provenance; no grant is copied from a record without a proven identity link.

### pypi:django-allauth
- Canonical PURL: `pkg:pypi/django-allauth@0.63.0`
- Disposition: **new**
- Proof rule: `pypi_pep503_name_normalization`
- Import references: `IMP-013`
- Raw coordinates preserved:
  - `IMP-013` pypi:django-allauth@0.63.0 -> `pkg:pypi/django-allauth@0.63.0`
- Rationale: No legacy record shares identity key 'pypi:django-allauth' under rule 'pypi_pep503_name_normalization' and no similar legacy name reaches the review threshold 0.7; register this as a new PURL-governed item with no inherited access.

### pypi:urllib
- Canonical PURL: `pkg:pypi/urllib@2.0.0`
- Disposition: **pending_review**
- Proof rule: `pypi_pep503_name_normalization`
- Import references: `IMP-014`
- Raw coordinates preserved:
  - `IMP-014` pypi:urllib@2.0.0 -> `pkg:pypi/urllib@2.0.0`
- Related conflicts: `CF-002`
- Rationale: No proven identity match in the legacy index; one or more similar legacy names were found but similarity is not a normalization proof, so the group is held for manual review and no legacy access is copied onto it.

## Proven merges（相似名称为何合并）

### MG-001 — npm:lodash
- Merge type: `normalized_link`; proof rule: `npm_case_insensitive`
- Rule: npm package names and scopes are case-insensitive: fold the scope (without its leading '@') and the package name to lower case, as required by the npm PURL type definition.
- Target PURL: `pkg:npm/lodash@4.17.21`

| Side | Reference | Raw coordinate | Canonical form | PURL | Basis |
| --- | --- | --- | --- | --- | --- |
| import | IMP-003 | `npm:Lodash` | `lodash` | `pkg:npm/lodash@4.17.21` | import_variant |
| legacy | LEG-NPM-0002 | `npm:lodash` | `lodash` | `pkg:npm/lodash@4.17.21` | normalized_equivalent |

- Consolidated access (with legacy provenance): `team-frontend:read` from `LEG-NPM-0002`
- Reason: Rule npm_case_insensitive proves that all listed raw coordinates canonicalize to 'lodash' in ecosystem 'npm'; merging is allowed because equivalence is deterministic and documented, not inferred from name similarity.

### MG-002 — npm:@angular/core
- Merge type: `normalized_link`; proof rule: `npm_case_insensitive`
- Rule: npm package names and scopes are case-insensitive: fold the scope (without its leading '@') and the package name to lower case, as required by the npm PURL type definition.
- Target PURL: `pkg:npm/%40angular/core@17.3.4`

| Side | Reference | Raw coordinate | Canonical form | PURL | Basis |
| --- | --- | --- | --- | --- | --- |
| import | IMP-007 | `npm:@angular/core` | `@angular/core` | `pkg:npm/%40angular/core@17.3.4` | import_variant |
| legacy | LEG-NPM-0005 | `npm:@Angular/Core` | `@angular/core` | `pkg:npm/%40angular/core@17.3.0` | normalized_equivalent |

- Consolidated access (with legacy provenance): `team-frontend:maintain` from `LEG-NPM-0005`
- Reason: Rule npm_case_insensitive proves that all listed raw coordinates canonicalize to '@angular/core' in ecosystem 'npm'; merging is allowed because equivalence is deterministic and documented, not inferred from name similarity.

### MG-003 — pypi:requests
- Merge type: `normalized_link`; proof rule: `pypi_pep503_name_normalization`
- Rule: PyPI/PEP 503 name equivalence: lower-case the name and collapse every run of '-', '_' and '.' separators into a single '-'.
- Target PURL: `pkg:pypi/requests@2.32.3`

| Side | Reference | Raw coordinate | Canonical form | PURL | Basis |
| --- | --- | --- | --- | --- | --- |
| import | IMP-008 | `pypi:Requests` | `requests` | `pkg:pypi/requests@2.32.3` | import_variant |
| legacy | LEG-PY-0001 | `pypi:requests` | `requests` | `pkg:pypi/requests@2.31.0` | normalized_equivalent |

- Consolidated access (with legacy provenance): `team-platform:admin` from `LEG-PY-0001`, `secops:read` from `LEG-PY-0001`
- Reason: Rule pypi_pep503_name_normalization proves that all listed raw coordinates canonicalize to 'requests' in ecosystem 'pypi'; merging is allowed because equivalence is deterministic and documented, not inferred from name similarity.

### MG-004 — pypi:python-dateutil
- Merge type: `legacy_variant_consolidation`; proof rule: `pypi_pep503_name_normalization`
- Rule: PyPI/PEP 503 name equivalence: lower-case the name and collapse every run of '-', '_' and '.' separators into a single '-'.
- Target PURL: `pkg:pypi/python-dateutil@2.9.0`

| Side | Reference | Raw coordinate | Canonical form | PURL | Basis |
| --- | --- | --- | --- | --- | --- |
| import | IMP-009 | `pypi:python_dateutil` | `python-dateutil` | `pkg:pypi/python-dateutil@2.9.0` | import_variant |
| import | IMP-010 | `pypi:Python-Dateutil` | `python-dateutil` | `pkg:pypi/python-dateutil@2.9.0` | import_variant |
| import | IMP-011 | `pypi:python-dateutil` | `python-dateutil` | `pkg:pypi/python-dateutil@2.9.0` | import_variant |
| legacy | LEG-PY-0002 | `pypi:python_dateutil` | `python-dateutil` | `pkg:pypi/python-dateutil@2.9.0.post0` | exact_raw |
| legacy | LEG-PY-0003 | `pypi:python-dateutil` | `python-dateutil` | `pkg:pypi/python-dateutil@2.8.2` | exact_raw |

- Consolidated access (with legacy provenance): `team-data:read` from `LEG-PY-0002`, `team-data:write` from `LEG-PY-0003`, `secops:read` from `LEG-PY-0003`
- Reason: Rule pypi_pep503_name_normalization proves that all listed raw coordinates canonicalize to 'python-dateutil' in ecosystem 'pypi'; merging is allowed because equivalence is deterministic and documented, not inferred from name similarity.

## Conflicts for manual handling（为何留待确认）

### CF-001 [similar_name_unproven] Similar names require manual confirmation: npm:react-dom
- Status: **pending_human_review**
- Related item: `npm:react-dom`
- Reason: No ecosystem normalization rule equates 'npm:react-dom' with the similar legacy identity key(s): npm:react (similarity 0.71). Sequence similarity at/above threshold 0.7 is a hint only and is not proof of identity.

| Side | Reference | Ecosystem | Raw coordinate | PURL | Similarity | Access |
| --- | --- | --- | --- | --- | --- | --- |
| import | IMP-005 | npm | `npm:react-dom` | `pkg:npm/react-dom@18.3.1` | - | - |
| legacy | LEG-NPM-0003 | npm | `npm:react` | `pkg:npm/react@18.3.1` | 0.71 | team-frontend:admin, secops:read |

- Recommended action: Keep the coordinates as separate items; do not merge them and do not transfer access qualifications. A governance owner should confirm whether they are the same package and, if so, record an explicit alias/merge decision.

### CF-002 [similar_name_unproven] Similar names require manual confirmation: pypi:urllib
- Status: **pending_human_review**
- Related item: `pypi:urllib`
- Reason: No ecosystem normalization rule equates 'pypi:urllib' with the similar legacy identity key(s): pypi:urllib3 (similarity 0.92). Sequence similarity at/above threshold 0.7 is a hint only and is not proof of identity.

| Side | Reference | Ecosystem | Raw coordinate | PURL | Similarity | Access |
| --- | --- | --- | --- | --- | --- | --- |
| import | IMP-014 | pypi | `pypi:urllib` | `pkg:pypi/urllib@2.0.0` | - | - |
| legacy | LEG-PY-0005 | pypi | `pypi:urllib3` | `pkg:pypi/urllib3@2.2.2` | 0.92 | team-platform:read |

- Recommended action: Keep the coordinates as separate items; do not merge them and do not transfer access qualifications. A governance owner should confirm whether they are the same package and, if so, record an explicit alias/merge decision.

### CF-003 [cross_ecosystem_same_name] Same normalized name across ecosystems: 'requests' (npm, pypi)
- Status: **separated_by_purl_type**
- Reason: The raw name 'requests' normalizes to the same name in ecosystems ['npm', 'pypi'], but a PURL identity always includes its type: pkg:npm/requests and the other type-specific PURLs are different packages. Name-only normalization would incorrectly collide them.

| Side | Reference | Ecosystem | Raw coordinate | PURL | Similarity | Access |
| --- | --- | --- | --- | --- | --- | --- |
| import | IMP-006 | npm | `npm:requests` | `pkg:npm/requests@2.0.1` | - | - |
| import | IMP-008 | pypi | `pypi:Requests` | `pkg:pypi/requests@2.32.3` | - | - |
| legacy | LEG-NPM-0004 | npm | `npm:requests` | `pkg:npm/requests@2.0.1` | - | team-integrations:write |
| legacy | LEG-PY-0001 | pypi | `pypi:requests` | `pkg:pypi/requests@2.31.0` | - | team-platform:admin, secops:read |

- Recommended action: Keep each PURL type as an independent item and never move access qualifications between ecosystems. The record is retained for governance awareness and name-reuse policy review.

## Legacy trace（旧编号与原始坐标回溯）

Every legacy id is listed here with its verbatim raw coordinate and final fate, so old references can always be queried back from the output.

| Legacy id | Raw coordinate | PURL | Status | Resolved item | Related conflicts | Access |
| --- | --- | --- | --- | --- | --- | --- |
| LEG-NPM-0001 | `npm:@babel/core` | `pkg:npm/%40babel/core@7.24.0` | incorporated | `npm:@babel/core` | - | team-frontend:maintain, secops:read |
| LEG-NPM-0002 | `npm:lodash` | `pkg:npm/lodash@4.17.21` | incorporated | `npm:lodash` | - | team-frontend:read |
| LEG-NPM-0003 | `npm:react` | `pkg:npm/react@18.3.1` | incorporated | `npm:react` | CF-001 | team-frontend:admin, secops:read |
| LEG-NPM-0004 | `npm:requests` | `pkg:npm/requests@2.0.1` | incorporated | `npm:requests` | CF-003 | team-integrations:write |
| LEG-NPM-0005 | `npm:@Angular/Core` | `pkg:npm/%40angular/core@17.3.0` | incorporated | `npm:@angular/core` | - | team-frontend:maintain |
| LEG-PY-0001 | `pypi:requests` | `pkg:pypi/requests@2.31.0` | incorporated | `pypi:requests` | CF-003 | team-platform:admin, secops:read |
| LEG-PY-0002 | `pypi:python_dateutil` | `pkg:pypi/python-dateutil@2.9.0.post0` | incorporated | `pypi:python-dateutil` | - | team-data:read |
| LEG-PY-0003 | `pypi:python-dateutil` | `pkg:pypi/python-dateutil@2.8.2` | incorporated | `pypi:python-dateutil` | - | team-data:write, secops:read |
| LEG-PY-0004 | `pypi:Django` | `pkg:pypi/django@5.0.6` | incorporated | `pypi:django` | - | team-backend:maintain, secops:read |
| LEG-PY-0005 | `pypi:urllib3` | `pkg:pypi/urllib3@2.2.2` | preserved_unmatched | `-` | CF-002 | team-platform:read |
| LEG-PY-0006 | `pypi:PyYAML` | `pkg:pypi/pyyaml@6.0.1` | preserved_unmatched | `-` | - | team-data:write |

## Normalization rules

- `npm_case_insensitive` (npm): npm package names and scopes are case-insensitive: fold the scope (without its leading '@') and the package name to lower case, as required by the npm PURL type definition.
- `pypi_pep503_name_normalization` (pypi): PyPI/PEP 503 name equivalence: lower-case the name and collapse every run of '-', '_' and '.' separators into a single '-'.
- `raw_coordinate_verbatim` (*): No ecosystem normalization proof is registered for this type; the raw coordinate is compared verbatim after trimming whitespace, so spelling variants are never treated as the same item automatically.
