//go:build go1.27

package vectorgen_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

// Evidence-preserving merge tests. These exercise the HKDF profile, whose
// cryptographic input is the tuple (ikm, salt, info, size) and whose claims
// are (okm, result, flags).
//
// Two test inputs are used throughout:
//
//	inputX: ikm=aaaa salt=bbbb info=cccc size=16
//	inputY: ikm=dddd salt=bbbb info=cccc size=16
//
// K1 and K2 are distinct, equally valid 16-byte okm values.
const (
	hkdfSchema = "hkdf_test_schema_v1.json"
	k1         = "000102030405060708090a0b0c0d0e0f"
	k2         = "0f0e0d0c0b0a09080706050403020100"
)

// hkdfTest builds one HkdfTest vector with the given fields.
func hkdfTest(tcID int, ikm, okm, result string, flags []string) jsontext.Value {
	t := hkdfTestNoID(ikm, okm, result, flags)
	if tcID > 0 {
		t = bytes.Replace(t, []byte("{"), []byte(`{"tcId": `+itoa(tcID)+", "), 1)
	}
	return t
}

// hkdfTestNoID builds an envelope-style test (no tcId; the tool assigns it).
func hkdfTestNoID(ikm, okm, result string, flags []string) jsontext.Value {
	if flags == nil {
		flags = []string{}
	}
	flagJSON := "["
	for i, f := range flags {
		if i > 0 {
			flagJSON += ", "
		}
		flagJSON += `"` + f + `"`
	}
	flagJSON += "]"
	return jsontext.Value(`{
  "comment": "",
  "ikm": "` + ikm + `",
  "salt": "bbbb",
  "info": "cccc",
  "size": 16,
  "okm": "` + okm + `",
  "result": "` + result + `",
  "flags": ` + flagJSON + `
}`)
}

func inputX(okm, result string, flags []string) jsontext.Value {
	return hkdfTestNoID("aaaa", okm, result, flags)
}

func inputY(okm, result string, flags []string) jsontext.Value {
	return hkdfTestNoID("dddd", okm, result, flags)
}

// hkdfGroupTemplate is an envelope group template for the given source.
func hkdfGroupTemplate(name, version string) jsontext.Value {
	return jsontext.Value(`{
  "type": "HkdfTest",
  "source": {"name": "` + name + `", "version": "` + version + `"},
  "keySize": 128
}`)
}

// writeHkdfFile writes a minimal valid two-source HKDF vector file and
// returns its path. Group src/a holds the given numbered tests; src/b is
// omitted when its tests are nil.
func writeHkdfFile(t *testing.T, aTests, bTests []jsontext.Value) string {
	t.Helper()
	groups := []map[string]any{
		{
			"type":    "HkdfTest",
			"source":  map[string]string{"name": "src/a", "version": "1"},
			"keySize": 128,
			"tests":   rawList(aTests),
		},
	}
	if bTests != nil {
		groups = append(groups, map[string]any{
			"type":    "HkdfTest",
			"source":  map[string]string{"name": "src/b", "version": "1"},
			"keySize": 128,
			"tests":   rawList(bTests),
		})
	}
	total := len(aTests) + len(bTests)
	doc := map[string]any{
		"algorithm":     "HKDF-SHA-256",
		"schema":        hkdfSchema,
		"numberOfTests": total,
		"header":        []string{"synthetic evidence tests"},
		"notes":         map[string]any{},
		"testGroups":    groups,
	}
	return writeJSONFile(t, "hkdf_synthetic_test.json", doc)
}

// rawList re-wraps raw JSON values through encoding so map-based builders can
// embed them verbatim.
func rawList(vals []jsontext.Value) []any {
	out := make([]any, len(vals))
	for i, v := range vals {
		var decoded any
		if err := jsonUnmarshal(v, &decoded); err != nil {
			panic(err)
		}
		out[i] = decoded
	}
	return out
}

// TestEvidenceAddSkipsEquivalentDuplicate verifies that re-importing the same
// cryptographic input with identical claims manufactures no new evidence: the
// duplicate is reported and skipped, and the file is untouched.
func TestEvidenceAddSkipsEquivalentDuplicate(t *testing.T) {
	existing := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal"})
	target := writeHkdfFile(t, []jsontext.Value{existing}, nil)
	before := readFile(t, target)

	env := vectorgen.AddEnvelope{
		IntoGroup: "src/a",
		Tests:     []jsontext.Value{inputX(k1, "valid", []string{"Normal"})},
	}
	report, err := vectorgen.Add(target, env, vectorgen.Options{})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if len(report.Skipped) != 1 || len(report.Added) != 0 {
		t.Fatalf("report = %+v, want one skipped, zero added", report)
	}
	if report.Skipped[0].ExistingSource != "src/a@1" || report.Skipped[0].ExistingTcId != 1 {
		t.Errorf("skip trace = %+v, want src/a@1 tcId 1", report.Skipped[0])
	}
	if got := readFile(t, target); !bytes.Equal(got, before) {
		t.Errorf("file changed on pure duplicate import")
	}

	// Same batch presented as a brand-new group: nothing is appended and no
	// empty duplicate group is created.
	env2 := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/c", "1"),
		Tests:         []jsontext.Value{inputX(k1, "valid", []string{"Normal"})},
	}
	report2, err := vectorgen.Add(target, env2, vectorgen.Options{})
	if err != nil {
		t.Fatalf("Add all-duplicate group: %v", err)
	}
	if len(report2.Added) != 0 || len(report2.Skipped) != 1 {
		t.Fatalf("report2 = %+v", wantOneSkipped(report2))
	}
	if got := readFile(t, target); !bytes.Equal(got, before) {
		t.Errorf("all-duplicate group append modified the file")
	}

	// Notes riding along with an all-duplicate group must still be merged.
	env3 := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/c", "1"),
		Tests:         []jsontext.Value{inputX(k1, "valid", []string{"Normal"})},
		Notes: mustRawObject(t, map[string]any{
			"EmptySalt": map[string]any{
				"bugType":     "FUNCTIONALITY",
				"description": "An empty salt is a valid input for HKDF.",
			},
		}),
	}
	if _, err := vectorgen.Add(target, env3, vectorgen.Options{}); err != nil {
		t.Fatalf("notes on all-duplicate group: %v", err)
	}
	got := decodeFile(t, target)
	notes := got["notes"].(map[string]any)
	if _, ok := notes["EmptySalt"]; !ok {
		t.Errorf("envelope notes not merged on all-duplicate import: %v", notes)
	}
}

func wantOneSkipped(r vectorgen.MergeReport) string {
	return "want one skipped and zero added, got " + itoa(len(r.Skipped)) + " skipped, " + itoa(len(r.Added)) + " added"
}

// TestEvidenceAddRetainsAllSources confirms an equivalent record from a
// second, distinct source is preserved on both sides: the existing record
// stays, and only genuinely new inputs from the incoming source are written.
func TestEvidenceAddRetainsAllSources(t *testing.T) {
	existing := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal"})
	target := writeHkdfFile(t, []jsontext.Value{existing}, nil)

	// src/b re-derives X with identical claims (corroboration) and adds the
	// independent input Y.
	env := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/b", "1"),
		Tests: []jsontext.Value{
			inputX(k1, "valid", []string{"Normal"}),
			inputY(k1, "valid", []string{"Normal"}),
		},
	}
	report, err := vectorgen.Add(target, env, vectorgen.Options{})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if len(report.Skipped) != 1 || report.Skipped[0].ExistingSource != "src/a@1" {
		t.Fatalf("expected src/b's X to skip against src/a@1, got %+v", report.Skipped)
	}
	if len(report.Added) != 1 {
		t.Fatalf("expected only Y added, got %d", len(report.Added))
	}

	got := decodeFile(t, target)
	if len(got["testGroups"].([]any)) != 2 {
		t.Fatalf("expected two groups, got %d", len(got["testGroups"].([]any)))
	}
	newGroup := got["testGroups"].([]any)[1].(map[string]any)
	if newGroup["source"].(map[string]any)["name"] != "src/b" {
		t.Errorf("new group source = %v", newGroup["source"])
	}
	tests := newGroup["tests"].([]any)
	if len(tests) != 1 {
		t.Fatalf("src/b group should contain only the new input Y, got %d tests", len(tests))
	}
	if tests[0].(map[string]any)["ikm"] != "dddd" {
		t.Errorf("surviving test = %v, want input Y (ikm dddd)", tests[0])
	}
	// The original source's record is untouched.
	first := got["testGroups"].([]any)[0].(map[string]any)
	oldTest := first["tests"].([]any)[0].(map[string]any)
	if oldTest["tcId"].(float64) != 1 || oldTest["okm"] != k1 {
		t.Errorf("src/a record mutated: %v", oldTest)
	}
}

// TestEvidenceAddRejectsContradiction drives the core conflict rule: the same
// input with disagreeing claims aborts the write with a traceable error and
// never picks a winner.
func TestEvidenceAddRejectsContradiction(t *testing.T) {
	existing := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal"})
	target := writeHkdfFile(t, []jsontext.Value{existing}, nil)
	before := readFile(t, target)

	env := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/b", "1"),
		Tests:         []jsontext.Value{inputX(k2, "valid", []string{"Normal"})},
	}
	_, err := vectorgen.Add(target, env, vectorgen.Options{})
	var conflict *vectorgen.EvidenceConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected EvidenceConflictError, got %v", err)
	}
	if len(conflict.Conflicts) != 1 {
		t.Fatalf("want one conflict, got %d", len(conflict.Conflicts))
	}
	c := conflict.Conflicts[0]
	if !bytes.Contains([]byte(c.Identity), []byte(`"ikm":"aaaa"`)) ||
		!bytes.Contains([]byte(c.Identity), []byte(`"size":16`)) {
		t.Errorf("conflict identity not the derivation tuple: %s", c.Identity)
	}
	var sources []string
	for _, r := range c.Records {
		sources = append(sources, r.Source)
		if !bytes.Contains([]byte(r.Claims), []byte(`"okm":`)) {
			t.Errorf("record claims not traceable: %s", r.Claims)
		}
	}
	if len(sources) != 2 || sources[0] != "src/a@1" || sources[1] != "src/b@1" {
		t.Errorf("conflict records = %v, want src/a@1 and src/b@1", sources)
	}
	if c.Records[0].TcId != 1 {
		t.Errorf("existing record tcId = %d, want 1", c.Records[0].TcId)
	}
	msg := err.Error()
	for _, want := range []string{"src/a@1", "src/b@1", k1, k2, "aaaa"} {
		if !bytes.Contains([]byte(msg), []byte(want)) {
			t.Errorf("error message missing %q:\n%s", want, msg)
		}
	}

	// No write, no .rej sidecar, original byte-identical.
	if got := readFile(t, target); !bytes.Equal(got, before) {
		t.Errorf("conflict modified the target file")
	}
	if _, err := os.Stat(target + ".rej"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf(".rej file written for conflict: %v", err)
	}

	// A contradiction expressed via result/flags is detected identically.
	env2 := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/b", "1"),
		Tests:         []jsontext.Value{inputX(k1, "invalid", []string{"Normal"})},
	}
	_, err = vectorgen.Add(target, env2, vectorgen.Options{})
	if !errors.As(err, &conflict) {
		t.Fatalf("result mismatch should conflict, got %v", err)
	}
}

// TestEvidenceClaimEquivalenceDetails pins the comparison semantics: flags
// are order-insensitive sets, free-form comments do not matter, and any
// okm/result difference conflicts.
func TestEvidenceClaimEquivalenceDetails(t *testing.T) {
	existing := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal", "EmptySalt"})
	target := writeHkdfFile(t, []jsontext.Value{existing}, nil)

	// Same claims, flags reordered, different comment prose: equivalent.
	withComment := bytes.Replace(inputX(k1, "valid", []string{"EmptySalt", "Normal"}),
		[]byte(`"comment": ""`), []byte(`"comment": "regenerator run 2"`), 1)
	env := vectorgen.AddEnvelope{IntoGroup: "src/a", Tests: []jsontext.Value{withComment}}
	report, err := vectorgen.Add(target, env, vectorgen.Options{})
	if err != nil {
		t.Fatalf("reordered flags / changed comment should be equivalent: %v", err)
	}
	if len(report.Skipped) != 1 {
		t.Fatalf("want skip, got %+v", report)
	}

	// A differing flag is a real contradiction.
	env2 := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/b", "1"),
		Tests:         []jsontext.Value{inputX(k1, "valid", []string{"Normal"})},
	}
	if _, err := vectorgen.Add(target, env2, vectorgen.Options{}); err == nil {
		t.Fatal("flag-set difference must conflict")
	}
}

// TestEvidenceNewFileBatchRules checks within-envelope handling when there is
// no prior file at all: internal duplicates collapse, internal contradictions
// abort and leave no file behind.
func TestEvidenceNewFileBatchRules(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "hkdf_brand_new_test.json")

	env := vectorgen.AddEnvelope{
		Algorithm:     "HKDF-SHA-256",
		Schema:        hkdfSchema,
		Header:        []string{"new"},
		GroupTemplate: hkdfGroupTemplate("src/a", "1"),
		Tests: []jsontext.Value{
			inputX(k1, "valid", []string{"Normal"}),
			inputX(k1, "valid", []string{"Normal"}),
			inputY(k1, "valid", []string{"Normal"}),
		},
	}
	report, err := vectorgen.Add(target, env, vectorgen.Options{})
	if err != nil {
		t.Fatalf("Add new file: %v", err)
	}
	if len(report.Added) != 2 || len(report.Skipped) != 1 {
		t.Fatalf("report = %+v, want 2 added 1 skipped", report)
	}
	got := decodeFile(t, target)
	if got["numberOfTests"].(float64) != 2 {
		t.Errorf("numberOfTests = %v, want 2", got["numberOfTests"])
	}

	// Contradictory batch: nothing is written.
	target2 := filepath.Join(dir, "hkdf_conflict_test.json")
	env2 := vectorgen.AddEnvelope{
		Algorithm:     "HKDF-SHA-256",
		Schema:        hkdfSchema,
		GroupTemplate: hkdfGroupTemplate("src/a", "1"),
		Tests: []jsontext.Value{
			inputX(k1, "valid", []string{"Normal"}),
			inputX(k2, "valid", []string{"Normal"}),
		},
	}
	if _, err := vectorgen.Add(target2, env2, vectorgen.Options{}); err == nil {
		t.Fatal("within-batch contradiction must error")
	}
	if _, err := os.Stat(target2); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("conflicted new-file import left a file behind")
	}
}

// TestEvidenceUpdateConflictBackstop verifies that updating one source cannot
// overwrite its way into a contradiction with another source's conclusion,
// and that non-conflicting updates leave the other source fully intact.
func TestEvidenceUpdateConflictBackstop(t *testing.T) {
	a := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal"})
	b := hkdfTest(2, "aaaa", k1, "valid", []string{"Normal"}) // same input, same claims
	target := writeHkdfFile(t, []jsontext.Value{a}, []jsontext.Value{b})
	before := readFile(t, target)

	// Rewriting src/a's okm to K2 contradicts src/b's unchanged K1.
	env := vectorgen.UpdateEnvelope{
		Source: "src/a",
		Patches: []jsontext.Value{
			jsontext.Value(`{"tcId": 1, "okm": "` + k2 + `"}`),
		},
		Overwrite: true,
		Partial:   true,
	}
	err := vectorgen.Update(target, env, vectorgen.Options{})
	var conflict *vectorgen.EvidenceConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if got := readFile(t, target); !bytes.Equal(got, before) {
		t.Errorf("update conflict modified the file")
	}

	// An update that keeps the shared claim consistent succeeds; src/b's
	// bytes are not touched.
	env2 := vectorgen.UpdateEnvelope{
		Source:    "src/a",
		Patches:   []jsontext.Value{jsontext.Value(`{"tcId": 1, "comment": "reviewed"}`)},
		Overwrite: true,
		Partial:   true,
	}
	if err := vectorgen.Update(target, env2, vectorgen.Options{}); err != nil {
		t.Fatalf("consistent update: %v", err)
	}
	got := decodeFile(t, target)
	groups := got["testGroups"].([]any)
	bGroup := groups[1].(map[string]any)
	bTest := bGroup["tests"].([]any)[0].(map[string]any)
	if bTest["comment"] != "" || bTest["okm"] != k1 || bTest["tcId"].(float64) != 2 {
		t.Errorf("src/b record mutated by src/a update: %v", bTest)
	}
}

// TestEvidenceReplaceRules covers regeneration: the replaced group's stale
// records do not veto the new batch, other sources are protected, and the
// same evidence rules apply inside the batch and against sibling groups.
func TestEvidenceReplaceRules(t *testing.T) {
	// src/a owns X (to be regenerated); src/b independently owns Z.
	a := hkdfTest(1, "aaaa", k1, "valid", []string{"Normal"})
	b := hkdfTest(2, "dddd", k1, "valid", []string{"Normal"})
	target := writeHkdfFile(t, []jsontext.Value{a}, []jsontext.Value{b})

	// Regeneration corrects X's okm (allowed: the old src/a record is being
	// replaced, not contradicted by a surviving source), and independently
	// re-derives Z (equivalent to src/b -> dropped from the new group).
	env := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/a", "2"),
		Tests: []jsontext.Value{
			inputX(k2, "valid", []string{"Normal"}),
			inputY(k1, "valid", []string{"Normal"}),
		},
	}
	report, err := vectorgen.Replace(target, env,
		vectorgen.ParseSourceFilter("src/a@1"), vectorgen.Options{})
	if err != nil {
		t.Fatalf("Replace: %v", err)
	}
	if len(report.Added) != 1 || len(report.Skipped) != 1 {
		t.Fatalf("report = %+v, want X kept, Z skipped against src/b", report)
	}
	got := decodeFile(t, target)
	groups := got["testGroups"].([]any)
	if len(groups) != 2 {
		t.Fatalf("group count changed: %d", len(groups))
	}
	newA := groups[0].(map[string]any)
	if newA["source"].(map[string]any)["version"] != "2" {
		t.Errorf("replacement group not at original position: %v", newA["source"])
	}
	aTests := newA["tests"].([]any)
	if len(aTests) != 1 || aTests[0].(map[string]any)["okm"] != k2 {
		t.Errorf("new src/a group = %v", aTests)
	}
	// src/b survives untouched with its original conclusion and tcId.
	bTests := groups[1].(map[string]any)["tests"].([]any)
	if bTests[0].(map[string]any)["tcId"].(float64) != 2 ||
		bTests[0].(map[string]any)["okm"] != k1 {
		t.Errorf("src/b record mutated: %v", bTests[0])
	}

	// A replacement contradicting a sibling source fails atomically.
	snapshot := readFile(t, target)
	env2 := vectorgen.AddEnvelope{
		GroupTemplate: hkdfGroupTemplate("src/a", "3"),
		Tests:         []jsontext.Value{inputY(k2, "valid", []string{"Normal"})},
	}
	if _, err := vectorgen.Replace(target, env2,
		vectorgen.ParseSourceFilter("src/a@2"), vectorgen.Options{}); err == nil {
		t.Fatal("replace contradicting src/b must fail")
	}
	if now := readFile(t, target); !bytes.Equal(now, snapshot) {
		t.Errorf("failed replace must be atomic: file changed despite the error")
	}
}

// TestEvidenceNonProfileSchemasUnaffected proves schemas without an evidence
// profile keep the historical append-everything behavior.
func TestEvidenceNonProfileSchemasUnaffected(t *testing.T) {
	before, err := os.ReadFile("testdata/update_rewrite/before.json")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target.json")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	env := vectorgen.AddEnvelope{
		GroupTemplate: jsontext.Value(`{"type": "RewriteTest", "source": {"name": "test/rewrite", "version": "2"}}`),
		Tests: []jsontext.Value{
			jsontext.Value(`{"value": "before"}`),
			jsontext.Value(`{"value": "before"}`),
		},
	}
	report, err := vectorgen.Add(target, env, vectorgen.Options{SchemasFS: os.DirFS("testdata/update_rewrite")})
	if err != nil {
		t.Fatalf("non-profile Add: %v", err)
	}
	if len(report.Added) != 2 || len(report.Skipped) != 0 {
		t.Fatalf("non-profile schema must not dedupe, got %+v", report)
	}
}

// --- small local helpers (kept here to avoid touching shared test utils) ---

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeJSONFile(t *testing.T, name string, doc map[string]any) string {
	t.Helper()
	// Encode through the canonical formatter so the on-disk baseline matches
	// what the tool itself writes.
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	formatted, err := vectorgen.FormatBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, formatted, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func decodeFile(t *testing.T, path string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(readFile(t, path), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func jsonUnmarshal(raw jsontext.Value, v any) error {
	return json.Unmarshal(raw, v)
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

// mustRawObject encodes a generic map as an ordered RawObject.
func mustRawObject(t *testing.T, v map[string]any) vectorgen.RawObject {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var obj vectorgen.RawObject
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}
