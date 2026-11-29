//go:build go1.27

package vectorgen

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
)

// Replace swaps the single group matching filter in the vector file at
// vectorPath with a fresh group built from env's GroupTemplate and Tests.
// The new group is inserted at the original group's position. Every test in
// the file is renumbered sequentially from 1 in file order; numberOfTests is
// recomputed.
//
// Evidence-preserving schemas apply the same rules as Add: a replacement test
// that merely repeats another source's equivalent record is dropped rather
// than duplicated, and any contradiction on the same cryptographic input —
// inside the replacement batch or against any other group — aborts the write
// with an EvidenceConflictError. Groups belonging to other sources, and
// their conclusions, are left untouched.
//
// Errors:
//   - The filter matches zero or more than one group.
//   - The envelope has top-level metadata fields set (Algorithm, Schema,
//     Header) — those are only meaningful when creating a new file.
//   - The envelope has IntoGroup set — that's an Add-only mode.
//
// On schema-validation failure the candidate output is written to
// vectorPath+".rej" and the original is left untouched.
func Replace(vectorPath string, env AddEnvelope, filter SourceFilter, opts Options) (MergeReport, error) {
	var report MergeReport
	if filter.Name == "" {
		return report, errors.New("filter.Name is required")
	}
	if len(env.Tests) == 0 {
		return report, errors.New("envelope.tests is empty")
	}
	if err := rejectSuppliedTcIds(env.Tests); err != nil {
		return report, err
	}
	if len(env.GroupTemplate) == 0 {
		return report, errors.New("envelope.groupTemplate is required")
	}
	if env.Algorithm != "" || env.Schema != "" || len(env.Header) > 0 {
		return report, errors.New("envelope must not set algorithm/schema/header for replace (those are for new files)")
	}
	if env.IntoGroup != "" {
		return report, errors.New("envelope.intoGroup is for add, not replace")
	}

	existing, err := os.ReadFile(vectorPath)
	if err != nil {
		return report, err
	}
	root, err := parseObject(existing)
	if err != nil {
		return report, fmt.Errorf("parsing %s: %w", vectorPath, err)
	}

	schemaName, err := readVectorSchema(existing)
	if err != nil {
		return report, err
	}
	profile := evidenceProfileFor(schemaName)

	// Build an evidence index from every group except the one being replaced:
	// its old records are about to disappear and must not veto the new batch.
	staleRoot, err := removeGroupForEvidence(root, filter)
	if err != nil {
		return report, err
	}
	report, err = filterIncomingEvidence(staleRoot, envelopeSourceLabel(env), env.Tests, profile)
	if err != nil {
		return report, err
	}
	if len(report.Added) == 0 {
		return report, errors.New("replacement tests contain no new evidence after duplicate removal; refusing to replace the group with an empty one")
	}

	root, err = replaceGroup(root, filter, env.GroupTemplate, report.Added)
	if err != nil {
		return report, err
	}

	if len(env.Notes) > 0 {
		root, err = mergeNotes(root, env.Notes)
		if err != nil {
			return report, err
		}
	}

	root, err = renumberAllTests(root)
	if err != nil {
		return report, err
	}

	root, err = recomputeNumberOfTests(root)
	if err != nil {
		return report, err
	}

	// Backstop: confirm the fully merged file has no unresolved contradiction.
	if err := checkEvidenceConflicts(root, profile); err != nil {
		return report, err
	}

	if err := finalizeAndWrite(vectorPath, root, opts); err != nil {
		return report, err
	}
	return report, nil
}

// removeGroupForEvidence returns a copy of root with the single group matching
// filter omitted, so the replaced group's stale records do not participate in
// incoming evidence checks. The filter's zero/multi-match validation is
// deferred to replaceGroup; here a missing or ambiguous filter simply yields
// the original root.
func removeGroupForEvidence(root RawObject, filter SourceFilter) (RawObject, error) {
	groups, err := getTestGroups(root)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i, g := range groups {
		group, err := parseObject(g)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		match, err := filter.Matches(group)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
		if match {
			if idx >= 0 {
				// Ambiguous: let replaceGroup produce the canonical error.
				return root, nil
			}
			idx = i
		}
	}
	if idx < 0 {
		return root, nil
	}
	kept := append(append([]jsontext.Value(nil), groups[:idx]...), groups[idx+1:]...)
	// Clone the member slice so the Set below cannot mutate root's backing
	// array (RawObject.Set rewrites the existing member in place).
	clone := append(RawObject(nil), root...)
	return clone.Set("testGroups", mustMarshalArray(kept)), nil
}

// replaceGroup finds the single group matching filter and swaps it for a
// freshly built group (template + tests) at the same position.
func replaceGroup(root RawObject, filter SourceFilter, groupTemplate jsontext.Value, tests []jsontext.Value) (RawObject, error) {
	groups, err := getTestGroups(root)
	if err != nil {
		return nil, err
	}
	idx, err := findSingleMatchingGroup(groups, filter, "source")
	if err != nil {
		return nil, err
	}

	newGroup, err := parseObject(groupTemplate)
	if err != nil {
		return nil, fmt.Errorf("parsing groupTemplate: %w", err)
	}
	if _, exists := newGroup.Get("tests"); exists {
		return nil, errors.New("groupTemplate must not contain a tests field; pass tests separately")
	}
	// Insert tests with placeholder numbering; renumberAllTests will rewrite
	// them in their final positions based on file order.
	numbered, err := renumberTests(tests, 1)
	if err != nil {
		return nil, err
	}
	newGroup = newGroup.Set("tests", mustMarshalArray(numbered))
	encoded, err := json.Marshal(&newGroup)
	if err != nil {
		return nil, err
	}
	groups[idx] = encoded
	return root.Set("testGroups", mustMarshalArray(groups)), nil
}

// renumberAllTests rewrites every test's tcId across every group, starting
// from 1 and incrementing in file order. Used by Replace because a swapped
// group may differ in size from the one it replaced.
func renumberAllTests(root RawObject) (RawObject, error) {
	groups, err := getTestGroups(root)
	if err != nil {
		return nil, err
	}
	id := 1
	for gi, g := range groups {
		group, err := parseObject(g)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}

		tests, err := getTestsArray(group)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}
		if len(tests) == 0 {
			continue
		}

		renumbered, err := renumberTests(tests, id)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}

		id += len(tests)
		group = group.Set("tests", mustMarshalArray(renumbered))

		encoded, err := json.Marshal(&group)
		if err != nil {
			return nil, err
		}
		groups[gi] = encoded
	}

	return root.Set("testGroups", mustMarshalArray(groups)), nil
}
