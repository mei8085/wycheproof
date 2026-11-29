// Package audit performs read-only security change audits between two
// versions of a Wycheproof test vector corpus.
//
// A corpus update often renumbers test case IDs (tcId) or regroups test
// cases without changing what is actually tested. An audit based on tcId
// alone therefore cannot distinguish a harmless renumbering from the
// deletion of an attack vector or the weakening of an expected rejection.
//
// The audit instead identifies test cases by the full cryptographic
// context they carry: every field of the enclosing test group except its
// bookkeeping (type/source/tests) and every field of the test case except
// its bookkeeping (tcId/result/comment/flags). Two records sharing that
// context are treated as the same attack scenario regardless of their
// numbering or placement.
//
// The audit never writes to either version. Every finding retains the
// source (file, group source descriptor, group index, tcId) of both the
// old and the new side, so an auditor can trace each conclusion back to
// the exact records it was derived from.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
)

// Result values used by Wycheproof test cases.
const (
	ResultValid      = "valid"
	ResultInvalid    = "invalid"
	ResultAcceptable = "acceptable"
)

// Source identifies the provenance of a test group.
type Source struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// Location points at a single test case within a corpus.
type Location struct {
	// File is the corpus-relative name of the vector file.
	File string `json:"file"`
	// GroupIndex is the zero-based position of the test group within the
	// file's testGroups array.
	GroupIndex int `json:"groupIndex"`
	// GroupType is the group's "type" field.
	GroupType string `json:"groupType,omitempty"`
	// Source is the group's "source" descriptor, when present.
	Source Source `json:"source,omitempty"`
	// TcID is the test case identifier local to the file.
	TcID int `json:"tcId"`
}

// Record is the audit's view of one test case.
type Record struct {
	Loc     Location
	Result  string
	Flags   []string
	Comment string
	// Fingerprint identifies the full cryptographic context (group
	// parameters plus all non-bookkeeping test case fields), independent
	// of tcId, grouping, result, flags and comments.
	Fingerprint string
}

// recordRef is the compact descriptor embedded in findings.
type recordRef struct {
	Location Location `json:"location"`
	Result   string   `json:"result"`
	Flags    []string `json:"flags,omitempty"`
	Comment  string   `json:"comment,omitempty"`
}

func makeRef(r Record) recordRef {
	return recordRef{Location: r.Loc, Result: r.Result, Flags: r.Flags, Comment: r.Comment}
}

// EquivalentMatch pairs two records with identical cryptographic context.
// Renumbered, regrouped and unchanged records all appear here.
type EquivalentMatch struct {
	Old recordRef `json:"old"`
	New recordRef `json:"new"`
	// Renumbered is true when the matched records carry different tcIds.
	Renumbered bool `json:"renumbered,omitempty"`
	// Regrouped is true when the matched records live in different test
	// groups (different group index, type or source descriptor).
	Regrouped bool `json:"regrouped,omitempty"`
	// ResultChanged is true when the expected result differs. When false
	// and the flags are unchanged, the match is a purely administrative
	// change (renumbering and/or regrouping only).
	ResultChanged bool `json:"resultChanged,omitempty"`
	// OldResult and NewResult carry the expected results on each side;
	// they are equal unless ResultChanged is set.
	OldResult string `json:"oldResult,omitempty"`
	NewResult string `json:"newResult,omitempty"`
	// Weakened describes the security direction of a result change.
	// "weaker" means an expected rejection became less strict,
	// "stronger" means it became stricter, and "changed" means the
	// direction cannot be ranked (for example valid <-> invalid).
	Weakened string `json:"weakened,omitempty"`
	// FlagsAdded and FlagsRemoved report changes to the attack/edge-case
	// labels, including the named attack coverage of the test case.
	FlagsAdded   []string `json:"flagsAdded,omitempty"`
	FlagsRemoved []string `json:"flagsRemoved,omitempty"`
	// CommentChanged is true when only the free-text comment changed.
	CommentChanged bool `json:"commentChanged,omitempty"`
	// DuplicateContext is true when further records with the same
	// cryptographic context exist, so this pairing cannot claim to be
	// the unique correspondence for the scenario.
	DuplicateContext bool `json:"duplicateContext,omitempty"`
}

// CoverageChange reports a record with no counterpart on the other side.
type CoverageChange struct {
	// Missing is true for an old record absent from the new corpus
	// (attack coverage that disappeared); false for a new record with no
	// old counterpart (newly added coverage).
	Missing bool `json:"missing"`
	recordRef
}

// AmbiguousContext reports a cryptographic context whose records cannot
// be paired into unique old/new correspondences. Every involved record is
// listed separately; duplicates never cancel each other out, and records
// with different results are never silently treated as the same test.
type AmbiguousContext struct {
	Fingerprint string      `json:"fingerprint"`
	Old         []recordRef `json:"old"`
	New         []recordRef `json:"new"`
	// DistinctResults lists the expected results seen across all involved
	// records. More than one entry means records with different security
	// conclusions share a context and cannot be merged.
	DistinctResults []string `json:"distinctResults"`
	// Reason explains why a unique correspondence could not be built.
	Reason string `json:"reason"`
}

// AuditGap marks corpus content that could not be interpreted and was
// therefore excluded from matching. Other, decidable findings are still
// delivered in full alongside the gap.
type AuditGap struct {
	// File is the corpus-relative file name, or empty for a whole-corpus
	// failure (for example an unreadable or unparseable file).
	File string `json:"file,omitempty"`
	// Location, when present, locates the specific malformed test case.
	Location *Location `json:"location,omitempty"`
	Reason   string    `json:"reason"`
	// Detail carries additional context, such as a parse error message.
	Detail string `json:"detail,omitempty"`
}

// Counts summarizes the findings.
type Counts struct {
	OldRecords int `json:"oldRecords"`
	NewRecords int `json:"newRecords"`
	// Equivalent counts context-identical pairs, including renumbered and
	// regrouped ones.
	Equivalent int `json:"equivalent"`
	// Renumbered and Regrouped further break down Equivalent pairs.
	Renumbered int `json:"renumbered"`
	Regrouped  int `json:"regrouped"`
	// Administrative counts pairs with no security-bearing change
	// (same result, same flags); comment-only changes are not administrative.
	Administrative int `json:"administrative"`
	// ResultChanged counts pairs whose expected result changed.
	ResultChanged int `json:"resultChanged"`
	// Weakened counts result changes that relax an expected rejection.
	Weakened int `json:"weakened"`
	// Strengthened counts result changes that tighten an expectation.
	Strengthened int `json:"strengthened"`
	// FlagChanged counts pairs whose attack/edge-case flags changed.
	FlagChanged int `json:"flagChanged"`
	// CoverageRemoved and CoverageAdded count records without counterparts.
	CoverageRemoved int `json:"coverageRemoved"`
	CoverageAdded   int `json:"coverageAdded"`
	// AmbiguousContexts counts non-uniquely matchable contexts;
	// AmbiguousRecords counts every record involved in them.
	AmbiguousContexts int `json:"ambiguousContexts"`
	AmbiguousRecords  int `json:"ambiguousRecords"`
	// AuditGaps counts uninterpretable entries.
	AuditGaps int `json:"auditGaps"`
}

// Report is the complete audit result for one corpus comparison.
type Report struct {
	OldVersion VersionRef        `json:"oldVersion"`
	NewVersion VersionRef        `json:"newVersion"`
	Counts     Counts            `json:"counts"`
	Matches    []EquivalentMatch `json:"matches,omitempty"`
	// Coverage lists every unmatched record from both sides. Duplicate
	// records are listed individually, so repeated entries never mask the
	// loss of a distinct record.
	Coverage  []CoverageChange   `json:"coverage,omitempty"`
	Ambiguous []AmbiguousContext `json:"ambiguous,omitempty"`
	Gaps      []AuditGap         `json:"auditGaps,omitempty"`
}

// VersionRef describes one side of the comparison as presented by the
// caller. The audit reads but never mutates it.
type VersionRef struct {
	// Label is a caller-chosen name (for example a git tag).
	Label string `json:"label,omitempty"`
	// Root is the filesystem path or FS description of the version.
	Root string `json:"root,omitempty"`
}

// Options controls a corpus audit.
type Options struct {
	Old, New VersionRef
}

type loadedFile struct {
	doc     vectorFile
	records []Record
	gaps    []AuditGap
}

type vectorFile struct {
	Algorithm  string            `json:"algorithm"`
	Schema     string            `json:"schema"`
	TestGroups []json.RawMessage `json:"testGroups"`
}

// AuditFS compares two corpora addressed through fs.FS values. Both
// filesystems are opened read-only; no file is ever created or modified.
//
// Files are matched by base name across the two corpora. A file present
// on only one side contributes every one of its records as a coverage
// change; a file that cannot be parsed is recorded as an audit gap while
// all remaining files are still audited.
func AuditFS(oldFS, newFS fs.FS, opts Options) (*Report, error) {
	oldFiles, oldGaps, err := loadCorpus(oldFS)
	if err != nil {
		return nil, fmt.Errorf("loading old corpus: %w", err)
	}
	newFiles, newGaps, err := loadCorpus(newFS)
	if err != nil {
		return nil, fmt.Errorf("loading new corpus: %w", err)
	}

	rep := &Report{OldVersion: opts.Old, NewVersion: opts.New}
	rep.Gaps = append(rep.Gaps, oldGaps...)
	rep.Gaps = append(rep.Gaps, newGaps...)

	names := make(map[string]struct{}, len(oldFiles)+len(newFiles))
	for n := range oldFiles {
		names[n] = struct{}{}
	}
	for n := range newFiles {
		names[n] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		of, oOK := oldFiles[name]
		nf, nOK := newFiles[name]
		switch {
		case oOK && nOK:
			auditFilePair(rep, of, nf)
		case oOK:
			rep.Gaps = append(rep.Gaps, of.gaps...)
			for _, r := range of.records {
				rep.Coverage = append(rep.Coverage, CoverageChange{Missing: true, recordRef: makeRef(r)})
			}
		case nOK:
			rep.Gaps = append(rep.Gaps, nf.gaps...)
			for _, r := range nf.records {
				rep.Coverage = append(rep.Coverage, CoverageChange{Missing: false, recordRef: makeRef(r)})
			}
		}
	}

	sortReport(rep)
	computeCounts(rep)
	return rep, nil
}

// loadCorpus reads every *.json file directly under the corpus root.
func loadCorpus(fsys fs.FS) (map[string]*loadedFile, []AuditGap, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string]*loadedFile)
	var gaps []AuditGap
	for _, e := range entries {
		if e.IsDir() || len(e.Name()) < 5 || e.Name()[len(e.Name())-5:] != ".json" {
			continue
		}
		lf, fileGaps := loadFile(fsys, e.Name())
		gaps = append(gaps, fileGaps...)
		files[e.Name()] = lf
	}
	return files, gaps, nil
}

func loadFile(fsys fs.FS, name string) (*loadedFile, []AuditGap) {
	lf := &loadedFile{}
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return lf, []AuditGap{{File: name, Reason: "file unreadable", Detail: err.Error()}}
	}
	if err := json.Unmarshal(data, &lf.doc); err != nil {
		return lf, []AuditGap{{File: name, Reason: "file is not valid Wycheproof vector JSON", Detail: err.Error()}}
	}

	var gaps []AuditGap
	for gi, rawGroup := range lf.doc.TestGroups {
		group, err := decodeObject(rawGroup)
		if err != nil {
			gaps = append(gaps, AuditGap{File: name, Reason: fmt.Sprintf("test group %d is not a JSON object", gi), Detail: err.Error()})
			continue
		}
		groupType, _ := group["type"].(string)
		src := decodeSource(group["source"])
		groupCtx := canonicalize(withoutKeys(group, "type", "source", "tests"))

		rawTests, ok := group["tests"].([]any)
		if !ok {
			gaps = append(gaps, AuditGap{File: name, Reason: fmt.Sprintf("group %d (%q) has no tests array", gi, groupType)})
			continue
		}
		for _, rt := range rawTests {
			tcMap, ok := rt.(map[string]any)
			if !ok {
				gaps = append(gaps, AuditGap{File: name, Reason: fmt.Sprintf("group %d (%q) contains a non-object test case", gi, groupType)})
				continue
			}
			loc := Location{File: name, GroupIndex: gi, GroupType: groupType, Source: src}

			tcID, idOK := intField(tcMap["tcId"])
			if !idOK {
				gaps = append(gaps, AuditGap{File: name, Location: &loc, Reason: "test case lacks an integer tcId; excluded from matching"})
				continue
			}
			loc.TcID = tcID

			result, resultOK := stringField(tcMap["result"])
			if !resultOK || !knownResult(result) {
				gaps = append(gaps, AuditGap{File: name, Location: &loc, Reason: fmt.Sprintf("test case has unknown or missing result %q; excluded from matching", rawValue(tcMap["result"]))})
				continue
			}

			comment, _ := tcMap["comment"].(string)
			flags := stringSliceField(tcMap["flags"])
			tcCtx := canonicalize(withoutKeys(tcMap, "tcId", "result", "comment", "flags"))

			sum := sha256.New()
			sum.Write([]byte(groupCtx))
			sum.Write([]byte{0})
			sum.Write([]byte(tcCtx))
			fp := hex.EncodeToString(sum.Sum(nil))

			lf.records = append(lf.records, Record{
				Loc:         loc,
				Result:      result,
				Flags:       flags,
				Comment:     comment,
				Fingerprint: fp,
			})
		}
	}
	return lf, gaps
}

func auditFilePair(rep *Report, oldFile, newFile *loadedFile) {
	rep.Gaps = append(rep.Gaps, oldFile.gaps...)
	rep.Gaps = append(rep.Gaps, newFile.gaps...)

	oldBuckets := bucketize(oldFile.records)
	newBuckets := bucketize(newFile.records)

	fps := make(map[string]struct{}, len(oldBuckets)+len(newBuckets))
	for fp := range oldBuckets {
		fps[fp] = struct{}{}
	}
	for fp := range newBuckets {
		fps[fp] = struct{}{}
	}
	for _, fp := range sortedKeys(fps) {
		oldRecs := oldBuckets[fp]
		newRecs := newBuckets[fp]
		switch {
		case len(oldRecs) == 1 && len(newRecs) == 1:
			rep.Matches = append(rep.Matches, buildMatch(oldRecs[0], newRecs[0], false))
		case len(oldRecs) == 0:
			for _, r := range newRecs {
				rep.Coverage = append(rep.Coverage, CoverageChange{Missing: false, recordRef: makeRef(r)})
			}
		case len(newRecs) == 0:
			for _, r := range oldRecs {
				rep.Coverage = append(rep.Coverage, CoverageChange{Missing: true, recordRef: makeRef(r)})
			}
		case pairPositionally(oldRecs, newRecs):
			// Equal cardinality with one uniform expected result on each
			// side: no distinct security conclusions are being collapsed,
			// so pair deterministically in location order and flag every
			// pair as non-uniquely determined.
			for i := range oldRecs {
				rep.Matches = append(rep.Matches, buildMatch(oldRecs[i], newRecs[i], true))
			}
		default:
			// Different cardinality, or records that disagree on the
			// expected result: no unique correspondence can be built.
			rep.Ambiguous = append(rep.Ambiguous, buildAmbiguous(fp, oldRecs, newRecs))
		}
	}
}

// pairPositionally reports whether duplicate-context buckets may be paired
// by position rather than reported as ambiguous. This requires equal
// cardinality and a single result value per side; records carrying
// different security conclusions are never silently merged.
func pairPositionally(oldRecs, newRecs []Record) bool {
	if len(oldRecs) != len(newRecs) || len(oldRecs) < 2 {
		return false
	}
	oldResult := oldRecs[0].Result
	for _, r := range oldRecs[1:] {
		if r.Result != oldResult {
			return false
		}
	}
	newResult := newRecs[0].Result
	for _, r := range newRecs[1:] {
		if r.Result != newResult {
			return false
		}
	}
	return true
}

func bucketize(records []Record) map[string][]Record {
	b := make(map[string][]Record)
	for _, r := range records {
		b[r.Fingerprint] = append(b[r.Fingerprint], r)
	}
	for fp := range b {
		sort.Slice(b[fp], func(i, j int) bool { return locLess(b[fp][i].Loc, b[fp][j].Loc) })
	}
	return b
}

func buildMatch(o, n Record, duplicate bool) EquivalentMatch {
	added, removed := diffFlags(o.Flags, n.Flags)
	m := EquivalentMatch{
		Old:              makeRef(o),
		New:              makeRef(n),
		Renumbered:       o.Loc.TcID != n.Loc.TcID,
		Regrouped:        !sameGroup(o.Loc, n.Loc),
		FlagsAdded:       added,
		FlagsRemoved:     removed,
		CommentChanged:   o.Comment != n.Comment,
		DuplicateContext: duplicate,
	}
	if o.Result != n.Result {
		m.ResultChanged = true
		m.OldResult = o.Result
		m.NewResult = n.Result
		m.Weakened = rankResultChange(o.Result, n.Result)
	}
	return m
}

func buildAmbiguous(fp string, oldRecs, newRecs []Record) AmbiguousContext {
	ac := AmbiguousContext{Fingerprint: fp, Reason: ambiguityReason(oldRecs, newRecs)}
	seen := map[string]struct{}{}
	for _, r := range oldRecs {
		ac.Old = append(ac.Old, makeRef(r))
		seen[r.Result] = struct{}{}
	}
	for _, r := range newRecs {
		ac.New = append(ac.New, makeRef(r))
		seen[r.Result] = struct{}{}
	}
	for r := range seen {
		ac.DistinctResults = append(ac.DistinctResults, r)
	}
	sort.Strings(ac.DistinctResults)
	return ac
}

func ambiguityReason(oldRecs, newRecs []Record) string {
	distinct := map[string]struct{}{}
	for _, r := range append(append([]Record{}, oldRecs...), newRecs...) {
		distinct[r.Result] = struct{}{}
	}
	switch {
	case len(distinct) > 1:
		return "records sharing this cryptographic context carry different expected results; refusing to collapse distinct security conclusions into one correspondence"
	case len(oldRecs) != len(newRecs):
		return "the number of records with this context differs between versions; no unique one-to-one correspondence exists"
	default:
		return "duplicate records with identical context exist on both sides; pairings are arbitrary rather than uniquely determined"
	}
}

// rankResultChange classifies the security direction of a result change.
// invalid is the strictest expectation (rejection required), acceptable
// leaves rejection to the implementation, valid requires acceptance.
func rankResultChange(oldResult, newResult string) string {
	rank := map[string]int{ResultInvalid: 0, ResultAcceptable: 1, ResultValid: 2}
	o, oOK := rank[oldResult]
	n, nOK := rank[newResult]
	if !oOK || !nOK {
		return "changed"
	}
	switch {
	case n > o:
		return "weaker"
	case n < o:
		return "stronger"
	default:
		return "changed"
	}
}

func knownResult(r string) bool {
	return r == ResultValid || r == ResultInvalid || r == ResultAcceptable
}

func diffFlags(a, b []string) (added, removed []string) {
	am := map[string]struct{}{}
	for _, f := range a {
		am[f] = struct{}{}
	}
	bm := map[string]struct{}{}
	for _, f := range b {
		bm[f] = struct{}{}
	}
	for f := range bm {
		if _, ok := am[f]; !ok {
			added = append(added, f)
		}
	}
	for f := range am {
		if _, ok := bm[f]; !ok {
			removed = append(removed, f)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func sameGroup(a, b Location) bool {
	// Group membership is the position, group type and source *name*. The
	// source version is corpus bookkeeping excluded from the fingerprint;
	// bumping it must not look like a regrouping.
	return a.GroupIndex == b.GroupIndex && a.GroupType == b.GroupType && a.Source.Name == b.Source.Name
}

func locLess(a, b Location) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.GroupIndex != b.GroupIndex {
		return a.GroupIndex < b.GroupIndex
	}
	return a.TcID < b.TcID
}

// --- decoding helpers (numbers kept verbatim via json.Number) ---

func decodeObject(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("JSON value is not an object")
	}
	return m, nil
}

func decodeSource(v any) Source {
	m, ok := v.(map[string]any)
	if !ok {
		return Source{}
	}
	s := Source{}
	s.Name, _ = m["name"].(string)
	s.Version, _ = m["version"].(string)
	return s
}

func withoutKeys(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		drop := false
		for _, dk := range keys {
			if k == dk {
				drop = true
				break
			}
		}
		if !drop {
			out[k] = v
		}
	}
	return out
}

func canonicalize(v any) string {
	b, err := json.Marshal(canonical(v))
	if err != nil {
		// canonical only contains JSON-encodable values decoded from JSON.
		panic(fmt.Sprintf("internal error: canonicalization failed: %v", err))
	}
	return string(b)
}

// canonical re-maps decoded JSON into a deterministic shape: object keys
// sorted, slices in original order, numbers rendered as their original
// lexical form (json.Number) so no precision or representation is lost.
func canonical(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([][2]any, 0, len(keys))
		for _, k := range keys {
			out = append(out, [2]any{k, canonical(t[k])})
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = canonical(e)
		}
		return out
	default:
		return v
	}
}

func intField(v any) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func stringField(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func stringSliceField(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func rawValue(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "<unprintable>"
	}
	return string(b)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func computeCounts(rep *Report) {
	c := &rep.Counts
	for _, m := range rep.Matches {
		c.Equivalent++
		if m.Renumbered {
			c.Renumbered++
		}
		if m.Regrouped {
			c.Regrouped++
		}
		if m.ResultChanged {
			c.ResultChanged++
			switch m.Weakened {
			case "weaker":
				c.Weakened++
			case "stronger":
				c.Strengthened++
			}
		}
		if len(m.FlagsAdded) > 0 || len(m.FlagsRemoved) > 0 {
			c.FlagChanged++
		}
		if !m.ResultChanged && len(m.FlagsAdded) == 0 && len(m.FlagsRemoved) == 0 &&
			!m.CommentChanged && !m.DuplicateContext {
			c.Administrative++
		}
	}
	for _, cc := range rep.Coverage {
		if cc.Missing {
			c.CoverageRemoved++
		} else {
			c.CoverageAdded++
		}
	}
	c.AmbiguousContexts = len(rep.Ambiguous)
	for _, ac := range rep.Ambiguous {
		c.AmbiguousRecords += len(ac.Old) + len(ac.New)
	}
	c.AuditGaps = len(rep.Gaps)
	// Record totals include every interpretable record; ambiguous records
	// are counted once, matches contribute one old and one new record.
	c.OldRecords = c.Equivalent + c.CoverageRemoved
	c.NewRecords = c.Equivalent + c.CoverageAdded
	for _, ac := range rep.Ambiguous {
		c.OldRecords += len(ac.Old)
		c.NewRecords += len(ac.New)
	}
}

func sortReport(rep *Report) {
	sort.Slice(rep.Matches, func(i, j int) bool {
		return locLess(rep.Matches[i].Old.Location, rep.Matches[j].Old.Location)
	})
	sort.Slice(rep.Coverage, func(i, j int) bool {
		return locLess(rep.Coverage[i].Location, rep.Coverage[j].Location)
	})
	sort.Slice(rep.Ambiguous, func(i, j int) bool {
		return rep.Ambiguous[i].Fingerprint < rep.Ambiguous[j].Fingerprint
	})
	sort.Slice(rep.Gaps, func(i, j int) bool {
		if rep.Gaps[i].File != rep.Gaps[j].File {
			return rep.Gaps[i].File < rep.Gaps[j].File
		}
		return rep.Gaps[i].Reason < rep.Gaps[j].Reason
	})
}
