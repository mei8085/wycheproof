package audit_test

import (
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/c2sp/wycheproof/audit"
)

// writeCorpus builds an in-memory fs.FS from filename -> JSON contents.
func writeCorpus(t *testing.T, files map[string]string) fs.FS {
	t.Helper()
	m := fstest.MapFS{}
	for name, content := range files {
		m[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return m
}

// envelope is a minimal Wycheproof-shaped vector document builder.
type group struct {
	typ    string
	source audit.Source
	params map[string]string // group-level cryptographic parameters
	tests  []map[string]any
}

func vectorFile(groups ...group) string {
	var b strings.Builder
	b.WriteString(`{"algorithm":"Test","schema":"test_schema.json","testGroups":[`)
	for gi, g := range groups {
		if gi > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"type":` + jsonString(g.typ))
		b.WriteString(`,"source":` + jsonObject(map[string]string{"name": g.source.Name, "version": g.source.Version}))
		for k, v := range g.params {
			b.WriteString("," + jsonString(k) + `:` + jsonString(v))
		}
		b.WriteString(`,"tests":[`)
		for ti, tc := range g.tests {
			if ti > 0 {
				b.WriteString(",")
			}
			b.WriteString(jsonMap(tc))
		}
		b.WriteString("]}")
	}
	b.WriteString("]}")
	return b.String()
}

func tc(tcID int, result string, flags []string, ctx map[string]any) map[string]any {
	m := map[string]any{"tcId": tcID, "result": result, "comment": ""}
	if flags != nil {
		m["flags"] = flags
	}
	for k, v := range ctx {
		m[k] = v
	}
	return m
}

func runAudit(t *testing.T, oldFiles, newFiles map[string]string) *audit.Report {
	t.Helper()
	rep, err := audit.AuditFS(writeCorpus(t, oldFiles), writeCorpus(t, newFiles), audit.Options{
		Old: audit.VersionRef{Label: "v0"},
		New: audit.VersionRef{Label: "v1"},
	})
	if err != nil {
		t.Fatalf("AuditFS: %v", err)
	}
	return rep
}

func TestPureRenumberingIsAdministrative(t *testing.T) {
	g := group{
		typ:    "AeadTest",
		source: audit.Source{Name: "src", Version: "1"},
		params: map[string]string{"keySize": "16"},
		tests: []map[string]any{
			tc(1, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa", "tag": "01"}),
			tc(2, "valid", nil, map[string]any{"key": "bb", "tag": "02"}),
		},
	}
	old := map[string]string{"f_test.json": vectorFile(g)}

	gNew := g
	gNew.tests = []map[string]any{
		tc(101, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa", "tag": "01"}),
		tc(102, "valid", nil, map[string]any{"key": "bb", "tag": "02"}),
	}
	new := map[string]string{"f_test.json": vectorFile(gNew)}

	rep := runAudit(t, old, new)
	if len(rep.Matches) != 2 {
		t.Fatalf("want 2 equivalent matches, got %d", len(rep.Matches))
	}
	for _, m := range rep.Matches {
		if !m.Renumbered {
			t.Errorf("match %d->%d not marked renumbered", m.Old.Location.TcID, m.New.Location.TcID)
		}
		if m.ResultChanged || m.Regrouped || m.CommentChanged ||
			len(m.FlagsAdded) != 0 || len(m.FlagsRemoved) != 0 {
			t.Errorf("renumbered match carries a semantic change: %+v", m)
		}
	}
	if rep.Counts.Administrative != 2 || rep.Counts.ResultChanged != 0 ||
		rep.Counts.CoverageRemoved != 0 || rep.Counts.CoverageAdded != 0 ||
		len(rep.Ambiguous) != 0 || len(rep.Gaps) != 0 {
		t.Errorf("unexpected counts for pure renumbering: %+v", rep.Counts)
	}
	// Both sides' provenance must be retained on every match.
	m0 := rep.Matches[0]
	if m0.Old.Location.File != "f_test.json" || m0.New.Location.File != "f_test.json" ||
		m0.Old.Location.Source.Name != "src" || m0.New.Location.Source.Version != "1" {
		t.Errorf("match lost source/location provenance: %+v", m0)
	}
}

func TestPureRegroupingIsAdministrative(t *testing.T) {
	ctx := map[string]any{"key": "aa", "tag": "01"}
	// The group-level parameters are part of the cryptographic context, so
	// a changed keySize makes this a different scenario: regrouping alone
	// means moving the identical context between structurally identical
	// groups (here, the same parameters, different group index).
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", source: audit.Source{Name: "src", Version: "1"}, params: map[string]string{"keySize": "16"},
			tests: []map[string]any{tc(7, "invalid", []string{"ModifiedTag"}, ctx)}},
		group{typ: "AeadTest", source: audit.Source{Name: "src", Version: "1"}, params: map[string]string{"keySize": "32"},
			tests: []map[string]any{}},
	)}
	new := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", source: audit.Source{Name: "src", Version: "1"}, params: map[string]string{"keySize": "32"},
			tests: []map[string]any{}},
		group{typ: "AeadTest", source: audit.Source{Name: "src", Version: "1"}, params: map[string]string{"keySize": "16"},
			tests: []map[string]any{tc(7, "invalid", []string{"ModifiedTag"}, ctx)}},
	)}

	rep := runAudit(t, old, new)
	if len(rep.Matches) != 1 {
		t.Fatalf("want 1 match, got %d (gaps=%v)", len(rep.Matches), rep.Gaps)
	}
	m := rep.Matches[0]
	if !m.Regrouped || m.Renumbered || m.ResultChanged {
		t.Errorf("regrouping misclassified: %+v", m)
	}
	if rep.Counts.Administrative != 1 {
		t.Errorf("regrouping should be administrative, counts=%+v", rep.Counts)
	}
}

func TestGroupParameterChangeIsSemantic(t *testing.T) {
	// Same test case fields but a changed group parameter: the scenario
	// itself changed, so the old coverage disappears and new coverage
	// appears rather than being called an administrative regrouping.
	ctx := map[string]any{"key": "aa", "tag": "01"}
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", params: map[string]string{"keySize": "16"},
			tests: []map[string]any{tc(7, "invalid", []string{"ModifiedTag"}, ctx)}},
	)}
	new := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", params: map[string]string{"keySize": "32"},
			tests: []map[string]any{tc(7, "invalid", []string{"ModifiedTag"}, ctx)}},
	)}
	rep := runAudit(t, old, new)
	if rep.Counts.CoverageRemoved != 1 || rep.Counts.CoverageAdded != 1 || rep.Counts.Equivalent != 0 {
		t.Errorf("group parameter change must appear as coverage change, counts=%+v", rep.Counts)
	}
}

func TestResultChangeWeakenedAndStrengthened(t *testing.T) {
	ctx := map[string]any{"key": "aa", "tag": "01"}
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{
			tc(1, "invalid", []string{"ModifiedTag"}, ctx),
			tc(2, "invalid", nil, map[string]any{"key": "cc"}),
			tc(3, "acceptable", nil, map[string]any{"key": "dd"}),
			tc(4, "valid", nil, map[string]any{"key": "ee"}),
		}},
	)}
	new := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{
			tc(1, "acceptable", []string{"ModifiedTag"}, ctx),  // rejection relaxed
			tc(2, "valid", nil, map[string]any{"key": "cc"}),   // rejection removed
			tc(3, "invalid", nil, map[string]any{"key": "dd"}), // tightened
			tc(4, "invalid", nil, map[string]any{"key": "ee"}), // tightened
		}},
	)}

	rep := runAudit(t, old, new)
	if rep.Counts.ResultChanged != 4 || rep.Counts.Weakened != 2 || rep.Counts.Strengthened != 2 {
		t.Fatalf("unexpected result-change counts: %+v", rep.Counts)
	}
	byOld := map[int]audit.EquivalentMatch{}
	for _, m := range rep.Matches {
		byOld[m.Old.Location.TcID] = m
	}
	if byOld[1].Weakened != "weaker" || byOld[2].Weakened != "weaker" {
		t.Errorf("invalid->acceptable/valid not marked weaker: %+v %+v", byOld[1], byOld[2])
	}
	if byOld[3].Weakened != "stronger" || byOld[4].Weakened != "stronger" {
		t.Errorf("tightening not marked stronger: %+v %+v", byOld[3], byOld[4])
	}
	for id, m := range byOld {
		if m.OldResult == "" || m.NewResult == "" || m.OldResult == m.NewResult {
			t.Errorf("tc %d missing before/after results: %+v", id, m)
		}
	}
}

func TestAttackCoverageRemovedAndAdded(t *testing.T) {
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{
			tc(1, "invalid", []string{"Bleichenbacher"}, map[string]any{"key": "aa"}),
			tc(2, "valid", nil, map[string]any{"key": "bb"}),
		}},
	)}
	new := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{
			tc(1, "valid", nil, map[string]any{"key": "bb"}),
			tc(3, "valid", nil, map[string]any{"key": "cc"}),
		}},
	)}

	rep := runAudit(t, old, new)
	if rep.Counts.CoverageRemoved != 1 || rep.Counts.CoverageAdded != 1 {
		t.Fatalf("coverage counts wrong: %+v", rep.Counts)
	}
	var removed, added []string
	for _, c := range rep.Coverage {
		if c.Missing {
			removed = append(removed, c.Location.File+":tc"+itoa(c.Location.TcID))
		} else {
			added = append(added, c.Location.File+":tc"+itoa(c.Location.TcID))
		}
	}
	if !reflect.DeepEqual(removed, []string{"f_test.json:tc1"}) ||
		!reflect.DeepEqual(added, []string{"f_test.json:tc3"}) {
		t.Errorf("coverage locations wrong: removed=%v added=%v", removed, added)
	}
	// The removed record's attack flag must survive in the finding.
	if rep.Coverage[0].Missing && !contains(rep.Coverage[0].Flags, "Bleichenbacher") {
		t.Errorf("removed record lost its attack flag: %+v", rep.Coverage[0])
	}
}

func TestWholeFileAppearsAndDisappears(t *testing.T) {
	old := map[string]string{"a_test.json": vectorFile(group{
		typ: "AeadTest",
		tests: []map[string]any{
			tc(1, "invalid", []string{"Twist"}, map[string]any{"x": "01"}),
		},
	})}
	new := map[string]string{"b_test.json": vectorFile(group{
		typ: "AeadTest",
		tests: []map[string]any{
			tc(1, "valid", nil, map[string]any{"x": "02"}),
		},
	})}
	rep := runAudit(t, old, new)
	if rep.Counts.CoverageRemoved != 1 || rep.Counts.CoverageAdded != 1 {
		t.Fatalf("whole-file coverage counts wrong: %+v", rep.Counts)
	}
	if rep.Coverage[0].Location.File != "a_test.json" || !rep.Coverage[0].Missing {
		t.Errorf("missing file not reported with its old location: %+v", rep.Coverage[0])
	}
}

func TestDuplicateRecordsDoNotMaskLoss(t *testing.T) {
	// Two identical attack records exist in the old corpus; the new one
	// keeps only one. The lost duplicate must still appear as coverage loss.
	dup := tc(1, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa"})
	dup2 := tc(2, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa"})
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{dup, dup2}},
	)}
	new := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", tests: []map[string]any{tc(9, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa"})}},
	)}

	rep := runAudit(t, old, new)
	if len(rep.Ambiguous) != 1 {
		t.Fatalf("want 1 ambiguous context, got %d", len(rep.Ambiguous))
	}
	ac := rep.Ambiguous[0]
	if len(ac.Old) != 2 || len(ac.New) != 1 {
		t.Fatalf("ambiguous context must list every record: %+v", ac)
	}
	// Every old record, including the unmatched duplicate, stays visible.
	oldIDs := []int{ac.Old[0].Location.TcID, ac.Old[1].Location.TcID}
	sort.Ints(oldIDs)
	if !reflect.DeepEqual(oldIDs, []int{1, 2}) {
		t.Errorf("duplicate record hidden: %v", oldIDs)
	}
	if rep.Counts.AmbiguousRecords != 3 {
		t.Errorf("ambiguous record count wrong: %+v", rep.Counts)
	}
}

func TestUniformDuplicatesPairPositionallyAndAreMarked(t *testing.T) {
	// Same number of identical-context duplicates on both sides, all with
	// one uniform result: pairing is deterministic but must self-declare as
	// non-unique, so nobody mistakes it for a correspondence established by
	// identity.
	mk := func(ids []int) map[string]string {
		tests := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			tests = append(tests, tc(id, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa"}))
		}
		return map[string]string{"f_test.json": vectorFile(group{typ: "AeadTest", tests: tests})}
	}
	rep := runAudit(t, mk([]int{1, 2}), mk([]int{10, 20}))
	if len(rep.Ambiguous) != 0 || len(rep.Matches) != 2 {
		t.Fatalf("uniform duplicates should pair positionally: matches=%d ambiguous=%d", len(rep.Matches), len(rep.Ambiguous))
	}
	for _, m := range rep.Matches {
		if !m.DuplicateContext || !m.Renumbered {
			t.Errorf("positional duplicate pair must be marked non-unique and renumbered: %+v", m)
		}
	}
	if rep.Counts.CoverageRemoved != 0 || rep.Counts.AmbiguousRecords != 0 {
		t.Errorf("uniform duplicates must not imply loss or ambiguity: %+v", rep.Counts)
	}
}

func TestDifferentResultsOnSameContextAreAmbiguous(t *testing.T) {
	// Two sources publish different conclusions for the same cryptographic
	// context; an update must not silently pair them into one record.
	old := map[string]string{"f_test.json": vectorFile(
		group{typ: "AeadTest", source: audit.Source{Name: "source-A"}, tests: []map[string]any{
			tc(1, "invalid", []string{"Attack"}, map[string]any{"key": "aa"}),
		}},
		group{typ: "AeadTest", source: audit.Source{Name: "source-B"}, tests: []map[string]any{
			tc(1, "valid", nil, map[string]any{"key": "aa"}),
		}},
	)}
	rep, err := audit.AuditFS(writeCorpus(t, old), writeCorpus(t, old),
		audit.Options{Old: audit.VersionRef{Label: "v0"}, New: audit.VersionRef{Label: "v1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Ambiguous) != 1 {
		t.Fatalf("want ambiguous context for conflicting conclusions, got %d contexts", len(rep.Ambiguous))
	}
	ac := rep.Ambiguous[0]
	if !reflect.DeepEqual(ac.DistinctResults, []string{"invalid", "valid"}) {
		t.Errorf("distinct results not captured: %v", ac.DistinctResults)
	}
	if len(ac.Old) != 2 {
		t.Errorf("both conflicting records must be listed, got %d", len(ac.Old))
	}
	if sources := []string{ac.Old[0].Location.Source.Name, ac.Old[1].Location.Source.Name}; sources[0] == sources[1] {
		t.Errorf("source provenance collapsed: %v", sources)
	}
}

func TestAuditGapsDoNotBlockOtherFindings(t *testing.T) {
	good := vectorFile(group{typ: "AeadTest", tests: []map[string]any{
		tc(1, "invalid", []string{"ModifiedTag"}, map[string]any{"key": "aa"}),
	}})
	// Same good file in the new version plus a malformed file and a test
	// case with an uninterpretable result.
	broken := `{"algorithm":"X","testGroups":[{"type":"AeadTest","tests":[` +
		`{"tcId":5,"result":"banana","key":"ff"}` +
		`]}]}`
	newFiles := map[string]string{
		"good_test.json":   good,
		"broken_test.json": broken,
	}
	oldFiles := map[string]string{"good_test.json": good}

	rep := runAudit(t, oldFiles, newFiles)
	if len(rep.Matches) != 1 {
		t.Errorf("decidable match must still be delivered alongside gaps: %d matches", len(rep.Matches))
	}
	if len(rep.Gaps) != 1 {
		t.Fatalf("want exactly 1 audit gap, got %d: %+v", len(rep.Gaps), rep.Gaps)
	}
	gap := rep.Gaps[0]
	if gap.File != "broken_test.json" || gap.Location == nil || gap.Location.TcID != 5 {
		t.Errorf("gap lacks precise provenance: %+v", gap)
	}
	if !strings.Contains(gap.Reason, "result") {
		t.Errorf("gap reason should name the problem: %q", gap.Reason)
	}
}

func TestUnparseableFileIsGapOnly(t *testing.T) {
	old := map[string]string{"ok_test.json": vectorFile(group{tests: []map[string]any{
		tc(1, "valid", nil, map[string]any{"k": "1"}),
	}})}
	new := map[string]string{
		"ok_test.json":   old["ok_test.json"],
		"junk_test.json": "{not json",
	}
	rep := runAudit(t, old, new)
	found := false
	for _, g := range rep.Gaps {
		if g.File == "junk_test.json" && strings.Contains(g.Reason, "JSON") && g.Detail != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("unparseable file not recorded as gap with detail: %+v", rep.Gaps)
	}
	if rep.Counts.Equivalent != 1 {
		t.Errorf("other files must still audit: %+v", rep.Counts)
	}
}

func TestFlagChangesReported(t *testing.T) {
	ctx := map[string]any{"key": "aa"}
	old := map[string]string{"f_test.json": vectorFile(group{tests: []map[string]any{
		tc(1, "invalid", []string{"ModifiedTag", "OldAttack"}, ctx),
	}})}
	new := map[string]string{"f_test.json": vectorFile(group{tests: []map[string]any{
		tc(1, "invalid", []string{"ModifiedTag", "NewAttack"}, ctx),
	}})}
	rep := runAudit(t, old, new)
	if rep.Counts.FlagChanged != 1 || len(rep.Matches) != 1 {
		t.Fatalf("flag change counts wrong: %+v", rep.Counts)
	}
	m := rep.Matches[0]
	if !reflect.DeepEqual(m.FlagsAdded, []string{"NewAttack"}) ||
		!reflect.DeepEqual(m.FlagsRemoved, []string{"OldAttack"}) {
		t.Errorf("flag diff wrong: +%v -%v", m.FlagsAdded, m.FlagsRemoved)
	}
	if m.ResultChanged {
		t.Errorf("flag-only change must not claim a result change")
	}
}

func TestCanonicalizationIgnoresKeyOrderAndNumberForm(t *testing.T) {
	// Same content, different JSON key order and whitespace; numbers must
	// compare by lexical value rather than float approximation.
	oldJSON := `{"algorithm":"T","testGroups":[{"type":"A","keySize":16,"source":{"name":"s"},"tests":[
		{"tcId":1,"result":"valid","a":"x","b":25000000000000000000,"nested":{"z":1,"a":[3,2,1]}}]}]}`
	newJSON := `{"testGroups":[{"tests":[
		{"b":25000000000000000000,"nested":{"a":[3,2,1],"z":1},"result":"valid","tcId":42,"a":"x"}],
		"source":{"name":"s"},"keySize":16,"type":"A"}],"algorithm":"T"}`
	rep := runAudit(t,
		map[string]string{"f_test.json": oldJSON},
		map[string]string{"f_test.json": newJSON})
	if len(rep.Matches) != 1 {
		t.Fatalf("canonicalization failed to match reordered JSON, matches=%d gaps=%v", len(rep.Matches), rep.Gaps)
	}
	if !rep.Matches[0].Renumbered || rep.Matches[0].ResultChanged {
		t.Errorf("reordering misclassified: %+v", rep.Matches[0])
	}
}

func TestCommentOnlyChangeIsNotAdministrative(t *testing.T) {
	old := map[string]string{"f_test.json": vectorFile(group{tests: []map[string]any{
		tc(1, "valid", nil, map[string]any{"key": "aa"}),
	}})}
	withComment := tc(1, "valid", nil, map[string]any{"key": "aa"})
	withComment["comment"] = "updated note"
	new := map[string]string{"f_test.json": vectorFile(group{tests: []map[string]any{withComment}})}

	rep := runAudit(t, old, new)
	if len(rep.Matches) != 1 || !rep.Matches[0].CommentChanged {
		t.Fatalf("comment change not detected: %+v", rep.Matches)
	}
	if rep.Counts.Administrative != 0 || rep.Counts.ResultChanged != 0 {
		t.Errorf("comment-only change is neither administrative nor semantic-result: %+v", rep.Counts)
	}
}

func TestAuditIsReadOnly(t *testing.T) {
	oldJSON := vectorFile(group{tests: []map[string]any{
		tc(1, "invalid", []string{"X"}, map[string]any{"key": "aa"}),
	}})
	dir := t.TempDir()
	path := filepath.Join(dir, "f_test.json")
	if err := writeFile(path, oldJSON); err != nil {
		t.Fatal(err)
	}
	newDir := t.TempDir()
	newPath := filepath.Join(newDir, "f_test.json")
	if err := writeFile(newPath, oldJSON); err != nil {
		t.Fatal(err)
	}

	if _, err := audit.AuditFS(openDir(t, dir), openDir(t, newDir), audit.Options{}); err != nil {
		t.Fatal(err)
	}
	got, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != oldJSON {
		t.Error("audit modified the old version on disk")
	}
	gotNew, err := readFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotNew != oldJSON {
		t.Error("audit modified the new version on disk")
	}
}

func TestSelfComparisonOfRealCorpus(t *testing.T) {
	// Auditing the committed corpus against itself must find no semantic
	// changes, no coverage loss and no gaps: every record matches itself.
	root := repoRoot(t)
	fsys := openDir(t, filepath.Join(root, "testvectors_v1"))
	rep, err := audit.AuditFS(fsys, fsys, audit.Options{
		Old: audit.VersionRef{Label: "self"}, New: audit.VersionRef{Label: "self"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Gaps) != 0 {
		t.Errorf("real corpus produced audit gaps: %+v", rep.Gaps[:min(3, len(rep.Gaps))])
	}
	if rep.Counts.CoverageRemoved != 0 || rep.Counts.CoverageAdded != 0 ||
		rep.Counts.ResultChanged != 0 {
		t.Errorf("self-comparison must find no coverage loss or result changes, counts=%+v", rep.Counts)
	}
	if rep.Counts.OldRecords != rep.Counts.NewRecords || rep.Counts.OldRecords == 0 {
		t.Errorf("record totals wrong: %+v", rep.Counts)
	}
	// Every record is accounted for exactly once, either as an equivalent
	// pair or inside an explicitly reported ambiguous context.
	accounted := rep.Counts.Equivalent + rep.Counts.AmbiguousRecords/2
	if accounted != rep.Counts.OldRecords {
		t.Errorf("records not fully accounted for: matched=%d ambiguousSides=%d total=%d",
			rep.Counts.Equivalent, rep.Counts.AmbiguousRecords, rep.Counts.OldRecords)
	}
	// The real corpus contains contexts whose duplicate records disagree on
	// the expected result (for example invalid vs acceptable ECDH curves).
	// Those must surface as ambiguity with both conclusions listed, rather
	// than being silently paired into one record.
	for _, ac := range rep.Ambiguous {
		if len(ac.DistinctResults) < 2 {
			t.Errorf("self-comparison ambiguity should only arise from conflicting conclusions: %+v", ac)
		}
	}
}
