# Corpus Change Auditing with `auditdiff`

A Wycheproof corpus update routinely renumbers test cases (`tcId`) and moves
them between test groups. An auditor comparing two versions needs to answer
security questions, not mechanical ones:

* Is every attack scenario from the old corpus still present?
* Did any expected **rejection** get relaxed (for example `invalid` becoming
  `acceptable` or `valid`)?
* Which records genuinely cannot be matched, and why?

The `auditdiff` tool and the underlying `github.com/c2sp/wycheproof/audit`
package answer those questions with a **read-only** audit. Neither input
version is ever created, modified or deleted.

## Running

```sh
go run ./tools/auditdiff \
  --old /path/to/corpus-v1 \
  --new /path/to/corpus-v2 \
  --old-label v1 --new-label v2 \
  --out report.json
```

Each argument may be a corpus directory containing `*.json` vector files or a
single vector file. Files are matched across the two versions by base name.
The JSON report is written to `--out` (or stdout); a one-screen summary is
written to stderr. The exit status is non-zero only when the audit itself
cannot run (missing path, unreadable root). Findings — weakened expectations,
coverage loss, ambiguous contexts, audit gaps — are data, not tool failures,
so the caller decides whether an update is acceptable.

## How scenarios are identified

Matching by `tcId` would confuse a harmless renumbering with evidence loss.
The audit instead fingerprints the **full cryptographic context** of every
test case:

* all fields of its enclosing test group except the bookkeeping fields
  `type`, `source` and `tests`;
* all fields of the test case except the bookkeeping fields `tcId`,
  `result`, `comment` and `flags`.

JSON is canonicalized before fingerprinting (sorted object keys, numbers kept
in their original lexical form), so formatting and key-order differences do
not affect identity. Two records with the same fingerprint are the same
attack scenario regardless of numbering or placement.

## Reading the report

`counts` summarizes the findings; the detailed arrays retain the full source
and location (file, group index, group type, source descriptor, `tcId`) of
both sides of every finding.

* `matches` — context-identical record pairs. Each pair is annotated:
  * `renumbered` — the `tcId` changed;
  * `regrouped` — the group position, type or source name changed;
  * `resultChanged` with `oldResult`/`newResult` and a `weakened` direction
    (`weaker`, `stronger`, or `changed` when the direction cannot be ranked);
  * `flagsAdded`/`flagsRemoved` — changes to attack and edge-case labels;
  * `commentChanged` — free-text-only change;
  * `duplicateContext` — the pairing is deterministic but not uniquely
    determined, because other records share the same context.
* `coverage` — records with no counterpart. Entries with `"missing": true`
  are attack coverage that disappeared from the new corpus; the rest are
  newly added coverage. Duplicate records are listed individually, so a
  repeated entry can never mask the loss of a distinct record.
* `ambiguous` — contexts whose records cannot be paired into unique
  correspondences. Every involved record is listed with its own source and
  result. This covers two distinct situations:
  * records sharing a context carry **different expected results** (the
    corpus really does contain multiple conclusions — they are never
    silently collapsed into one record);
  * the number of records with a context differs between versions, so no
    one-to-one mapping exists.
* `auditGaps` — content that could not be interpreted: an unreadable or
  unparseable file, a test case without an integer `tcId`, or an unknown
  `result` value. Gaps never suppress the other, decidable findings; the
  rest of the report is delivered in full.

### Result ranking

The security direction of a result change uses the ordering
`invalid` (rejection required) → `acceptable` (rejection left to the
implementation) → `valid` (acceptance required). A move toward `valid` is
reported as `weaker`, a move toward `invalid` as `stronger`.

## Library use

Callers can embed the audit instead of shelling out:

```go
import "github.com/c2sp/wycheproof/audit"

report, err := audit.AuditFS(oldFS, newFS, audit.Options{
    Old: audit.VersionRef{Label: "v1"},
    New: audit.VersionRef{Label: "v2"},
})
```

Both arguments implement `io/fs.FS` and are only read. The package uses the
Go standard library alone and builds on the module's minimum supported Go
version.
