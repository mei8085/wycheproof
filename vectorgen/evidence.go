//go:build go1.27

package vectorgen

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"sort"
	"strings"
)

// Evidence-preserving merge rules.
//
// A vector file can be fed by several generation sources. When the same
// cryptographic input is produced more than once — by a generator re-run or
// by an independent source — the merge must not silently collapse or duplicate
// evidence:
//
//   - Two tests with the same complete derivation semantics are the same
//     cryptographic input. When their claims (expected output, result, flags)
//     agree, they are equivalent evidence: the existing record stays and the
//     duplicate is skipped. Records from distinct sources are both retained,
//     so every source of an equivalent record is preserved.
//   - When the claims disagree, the contradiction is an unresolved conflict.
//     The merge names every record involved (source and tcId) and refuses to
//     write, rather than picking one declaration to win.
//
// The rules are schema-scoped through evidenceProfile. Schemas without a
// profile keep the historical behavior unchanged.
//
// See doc/vectorgen.md ("Evidence-preserving merges").

// hkdfSchemaName is the only schema with an evidence profile today. HKDF's
// cryptographic input is the tuple (ikm, salt, info, size): RFC 5869's
// derivation is fully determined by it (see doc/hkdf.md).
const hkdfSchemaName = "hkdf_test_schema_v1.json"

// evidenceProfile describes how one schema's tests are compared for
// equivalence and contradiction during a merge.
type evidenceProfile struct {
	// schema is the schema basename the profile applies to.
	schema string

	// identityFields name the test fields that fully determine the
	// cryptographic operation. Two tests with equal identity values describe
	// the same cryptographic input. Every field is required on every test.
	identityFields []string

	// claimFields name the fields that constitute a source's declaration
	// about an input: its expected output and its interpretation. Equal
	// claims corroborate; different claims conflict.
	claimFields []string

	// setFields names claim fields whose values are arrays treated as sets
	// (order-insensitive comparison), e.g. Wycheproof flags.
	setFields map[string]bool
}

// hkdfEvidenceProfile defines the HKDF evidence rules. The identity tuple is
// (ikm, salt, info, size); the claims are the expected okm, the result and
// the flags. "comment" is free-form prose and is deliberately part of
// neither.
var hkdfEvidenceProfile = evidenceProfile{
	schema:         hkdfSchemaName,
	identityFields: []string{"ikm", "salt", "info", "size"},
	claimFields:    []string{"okm", "result", "flags"},
	setFields:      map[string]bool{"flags": true},
}

// evidenceProfileFor returns the evidence profile for a vector's declared
// schema, or nil when the schema has no evidence rules (historical behavior
// is then preserved).
func evidenceProfileFor(schemaName string) *evidenceProfile {
	switch schemaName {
	case hkdfSchemaName:
		return &hkdfEvidenceProfile
	default:
		return nil
	}
}

// readVectorSchema extracts the declared schema basename from vector bytes.
func readVectorSchema(data []byte) (string, error) {
	var ref struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(data, &ref); err != nil {
		return "", fmt.Errorf("decoding schema reference: %w", err)
	}
	return ref.Schema, nil
}

// MergeReport summarizes what an evidence-preserving merge did with an
// incoming batch of tests.
type MergeReport struct {
	// Added are the incoming tests that were genuinely new evidence and were
	// kept, in the order they were presented.
	Added []jsontext.Value

	// Skipped are incoming tests that repeated evidence already on file (same
	// cryptographic input, same claims). No spurious evidence is added.
	Skipped []SkippedEvidence

	// profile is the ruleset in effect; nil when the schema has no profile.
	profile *evidenceProfile
}

// SkippedEvidence pairs an incoming duplicate with the record it repeated.
type SkippedEvidence struct {
	// IncomingIndex is the position of the skipped test in the incoming batch.
	IncomingIndex int

	// ExistingSource labels the group holding the retained record.
	ExistingSource string

	// ExistingTcId is the tcId of the retained record (0 for records not yet
	// numbered, e.g. within a single incoming batch).
	ExistingTcId int
}

// EvidenceConflict is a traceable contradiction: one cryptographic input with
// two declarations that disagree.
type EvidenceConflict struct {
	// Identity is the canonicalized identity tuple, as JSON object text.
	Identity string

	// Records are the disagreeing declarations, each with its source and
	// tcId, in the order they were encountered.
	Records []ConflictRecord
}

// ConflictRecord is one side of an EvidenceConflict.
type ConflictRecord struct {
	Source string
	TcId   int
	// Claims is the canonicalized claim object, as JSON object text.
	Claims string
}

// EvidenceConflictError reports one or more unresolved evidence conflicts.
// The original file is never written when this error is returned.
type EvidenceConflictError struct {
	Conflicts []EvidenceConflict
}

func (e *EvidenceConflictError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d unresolved evidence conflict(s); refusing to write:", len(e.Conflicts))
	for _, c := range e.Conflicts {
		fmt.Fprintf(&b, "\n- input %s has contradictory declarations:", c.Identity)
		for _, r := range c.Records {
			fmt.Fprintf(&b, "\n    * source %q tcId %d claims %s", r.Source, r.TcId, r.Claims)
		}
	}
	b.WriteString("\nresolve the disagreement in the sources before re-importing")
	return b.String()
}

// evidenceRecord is one indexed test, flattened into an identity key and a
// canonicalized claim value.
type evidenceRecord struct {
	source   string
	tcId     int
	identity string
	claims   string
}

// evidenceIndex maps an identity key to every record carrying it, in
// encounter order. The first entry for a key is the retained record.
type evidenceIndex map[string][]evidenceRecord

// filterIncomingEvidence merges incoming into the evidence already present in
// root, applying profile's rules. Equivalent duplicates (same input, same
// claims) are dropped and reported; contradictions — between incoming tests
// and existing records, or within the incoming batch itself — produce an
// EvidenceConflictError and no partial result.
//
// incomingSource labels the envelope's own tests in conflict traces.
func filterIncomingEvidence(root RawObject, incomingSource string, incoming []jsontext.Value, profile *evidenceProfile) (MergeReport, error) {
	report := MergeReport{profile: profile}
	if profile == nil {
		report.Added = incoming
		return report, nil
	}

	index, err := buildEvidenceIndex(root, profile)
	if err != nil {
		return report, err
	}

	for i, t := range incoming {
		obj, err := parseObject(t)
		if err != nil {
			return report, fmt.Errorf("incoming test %d: %w", i, err)
		}
		identity, claims, err := profile.flatten(obj)
		if err != nil {
			return report, fmt.Errorf("incoming test %d: %w", i, err)
		}

		if existing := index[identity]; len(existing) > 0 {
			kept := existing[0]
			if kept.claims != claims {
				return report, conflictFor(index, identity,
					evidenceRecord{source: incomingSource, tcId: 0, identity: identity, claims: claims})
			}
			report.Skipped = append(report.Skipped, SkippedEvidence{
				IncomingIndex:  i,
				ExistingSource: kept.source,
				ExistingTcId:   kept.tcId,
			})
			continue
		}

		// First sighting overall, or the first sighting inside this batch.
		index = appendRecord(index, evidenceRecord{
			source:   incomingSource,
			tcId:     0,
			identity: identity,
			claims:   claims,
		})
		report.Added = append(report.Added, t)
	}

	return report, nil
}

// checkEvidenceConflicts scans a fully merged root for contradictions under
// profile's rules and returns them all, or nil when every cryptographic input
// has at most one declaration. Used as a backstop after in-place operations
// (update, replace) that never go through filterIncomingEvidence.
func checkEvidenceConflicts(root RawObject, profile *evidenceProfile) error {
	if profile == nil {
		return nil
	}
	index, err := buildEvidenceIndex(root, profile)
	if err != nil {
		return err
	}

	var conflicts []EvidenceConflict
	// Stable ordering makes failures reproducible.
	keys := make([]string, 0, len(index))
	for k := range index {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		records := index[k]
		first := records[0].claims
		for _, r := range records[1:] {
			if r.claims != first {
				conflicts = append(conflicts, EvidenceConflict{Identity: k, Records: cloneRecords(records)})
				break
			}
		}
	}
	if len(conflicts) > 0 {
		return &EvidenceConflictError{Conflicts: conflicts}
	}
	return nil
}

// buildEvidenceIndex walks every group's tests in file order. An empty root
// (a brand-new file, before any group exists) yields an empty index.
func buildEvidenceIndex(root RawObject, profile *evidenceProfile) (evidenceIndex, error) {
	index := evidenceIndex{}
	if _, ok := root.Get("testGroups"); !ok {
		return index, nil
	}
	groups, err := getTestGroups(root)
	if err != nil {
		return nil, err
	}
	for gi, g := range groups {
		group, err := parseObject(g)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}
		source := groupSourceLabel(group)
		tests, err := getTestsArray(group)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}
		for ti, t := range tests {
			obj, err := parseObject(t)
			if err != nil {
				return nil, fmt.Errorf("group %d test %d: %w", gi, ti, err)
			}
			identity, claims, err := profile.flatten(obj)
			if err != nil {
				return nil, fmt.Errorf("group %d test %d: %w", gi, ti, err)
			}
			tcId, _ := readTcId(t) // absent tcId reads back as 0; fine for traces
			index = appendRecord(index, evidenceRecord{
				source:   source,
				tcId:     tcId,
				identity: identity,
				claims:   claims,
			})
		}
	}
	return index, nil
}

// appendRecord appends rec under its identity key, preserving encounter order.
func appendRecord(index evidenceIndex, rec evidenceRecord) evidenceIndex {
	index[rec.identity] = append(index[rec.identity], rec)
	return index
}

// conflictFor builds an EvidenceConflictError containing every record already
// known for an identity plus the new, disagreeing record.
func conflictFor(index evidenceIndex, identity string, rec evidenceRecord) error {
	records := cloneRecords(index[identity])
	records = append(records, ConflictRecord{
		Source: rec.source,
		TcId:   rec.tcId,
		Claims: rec.claims,
	})
	return &EvidenceConflictError{Conflicts: []EvidenceConflict{{
		Identity: identity,
		Records:  records,
	}}}
}

func cloneRecords(in []evidenceRecord) []ConflictRecord {
	out := make([]ConflictRecord, len(in))
	for i, r := range in {
		out[i] = ConflictRecord{Source: r.source, TcId: r.tcId, Claims: r.claims}
	}
	return out
}

// groupSourceLabel renders a group's source as "name" or "name@version" for
// conflict traces. Groups without a source are labeled "<unsourced>".
func groupSourceLabel(group RawObject) string {
	raw, ok := group.Get("source")
	if !ok {
		return "<unsourced>"
	}
	src, err := parseObject(raw)
	if err != nil {
		return "<unsourced>"
	}
	nameVal, ok := src.Get("name")
	if !ok {
		return "<unsourced>"
	}
	var name string
	if err := json.Unmarshal(nameVal, &name); err != nil {
		return "<unsourced>"
	}
	if verVal, ok := src.Get("version"); ok {
		var version string
		if err := json.Unmarshal(verVal, &version); err == nil && version != "" {
			return name + "@" + version
		}
	}
	return name
}

// flatten reduces a test to (canonical identity object, canonical claims
// object) under the profile. Missing identity fields are errors: a test
// without the full derivation semantics cannot be safely classified.
func (p *evidenceProfile) flatten(test RawObject) (identity, claims string, err error) {
	idObj := RawObject{}
	for _, name := range p.identityFields {
		v, ok := test.Get(name)
		if !ok {
			return "", "", fmt.Errorf("test is missing identity field %q", name)
		}
		idObj = append(idObj, ObjectMember[jsontext.Value]{Name: name, Value: v})
	}
	identity, err = canonicalObject(idObj)
	if err != nil {
		return "", "", err
	}

	claimObj := RawObject{}
	for _, name := range p.claimFields {
		v, ok := test.Get(name)
		if !ok {
			// Absence is itself a declaration (e.g. a test with no "okm");
			// encode it as explicit null so it compares distinctly.
			v = jsontext.Value("null")
		}
		if p.setFields[name] {
			v, err = canonicalSet(v)
			if err != nil {
				return "", "", fmt.Errorf("canonicalizing set field %q: %w", name, err)
			}
		}
		claimObj = append(claimObj, ObjectMember[jsontext.Value]{Name: name, Value: v})
	}
	claims, err = canonicalObject(claimObj)
	if err != nil {
		return "", "", err
	}
	return identity, claims, nil
}

// canonicalObject encodes obj and canonicalizes the result, giving a stable
// textual form independent of input key order or whitespace.
func canonicalObject(obj RawObject) (string, error) {
	raw, err := json.Marshal(&obj)
	if err != nil {
		return "", err
	}
	v := jsontext.Value(bytes.Clone(raw))
	if err := v.Canonicalize(); err != nil {
		return "", err
	}
	return string(v), nil
}

// canonicalSet canonicalizes an array value as an order-insensitive set: the
// elements are sorted by canonical form. Non-arrays are returned canonicalized
// as-is.
func canonicalSet(v jsontext.Value) (jsontext.Value, error) {
	var elems []jsontext.Value
	if err := json.Unmarshal(v, &elems); err != nil {
		// Not an array: canonicalize the scalar directly.
		out := jsontext.Value(bytes.Clone(v))
		if err := out.Canonicalize(); err != nil {
			return nil, err
		}
		return out, nil
	}
	canonical := make([]string, len(elems))
	for i, e := range elems {
		c := jsontext.Value(bytes.Clone(e))
		if err := c.Canonicalize(); err != nil {
			return nil, err
		}
		canonical[i] = string(c)
	}
	sort.Strings(canonical)
	return jsontext.Value("[" + strings.Join(canonical, ",") + "]"), nil
}

// ensure EvidenceConflictError satisfies error at compile time.
var _ error = (*EvidenceConflictError)(nil)
