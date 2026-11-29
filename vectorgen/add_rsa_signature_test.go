//go:build go1.27

package vectorgen_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

// rsaSignatureFixture mirrors the subset of a PKCS #1 v1.5 signature vector
// file the compatibility tests inspect.
type rsaSignatureFixture struct {
	NumberOfTests int `json:"numberOfTests"`
	TestGroups    []struct {
		Type   string `json:"type"`
		Source struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"source"`
		KeySize int    `json:"keySize"`
		Sha     string `json:"sha"`
		Tests   []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Msg     string   `json:"msg"`
			Sig     string   `json:"sig"`
			Result  string   `json:"result"`
			Flags   []string `json:"flags"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func loadRSASignatureFixture(t *testing.T, path string) rsaSignatureFixture {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f rsaSignatureFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("decoding %s: %v", path, err)
	}
	return f
}

// stageRSASignatureCorpus copies the fixture corpus into a temp directory and
// returns its path.
func stageRSASignatureCorpus(t *testing.T) string {
	t.Helper()
	before, err := os.ReadFile("testdata/add_rsa_signature/before.json")
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "rsa_signature_2048_sha256_test.json")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	return target
}

func loadAddEnvelope(t *testing.T, path string) vectorgen.AddEnvelope {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env vectorgen.AddEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("parsing envelope %s: %v", path, err)
	}
	return env
}

// TestAddRSASignatureCompatibleGroup verifies the happy path of the import
// boundary: a group whose scheme and cryptographic parameters match the
// corpus is appended, continuing the file's tcId numbering and carrying its
// own source, and the resulting file remains schema-valid.
//
// The envelope deliberately includes a structurally valid but cryptographically
// unacceptable signature ("00"). That sample is negative evidence: it must be
// accepted and stored, because corpus structural validity and signature
// acceptability are different properties.
func TestAddRSASignatureCompatibleGroup(t *testing.T) {
	target := stageRSASignatureCorpus(t)
	before := loadRSASignatureFixture(t, target)
	env := loadAddEnvelope(t, "testdata/add_rsa_signature/envelope_compatible.json")

	if err := vectorgen.Add(target, env, vectorgen.Options{}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	after := loadRSASignatureFixture(t, target)
	if len(after.TestGroups) != len(before.TestGroups)+1 {
		t.Fatalf("group count = %d, want %d", len(after.TestGroups), len(before.TestGroups)+1)
	}

	// The original groups are untouched.
	for i := range before.TestGroups {
		if after.TestGroups[i].Source != before.TestGroups[i].Source {
			t.Errorf("group %d: source changed from %+v to %+v", i, before.TestGroups[i].Source, after.TestGroups[i].Source)
		}
	}

	added := after.TestGroups[len(after.TestGroups)-1]
	if added.Source.Name != "github/example/rsa-edge-cases" || added.Source.Version != "1.0" {
		t.Errorf("added group source = %+v, want the envelope's source", added.Source)
	}
	if added.Type != "RsassaPkcs1Verify" || added.Sha != "SHA-256" || added.KeySize != 2048 {
		t.Errorf("added group scheme = type %q sha %q keySize %d, want the corpus scheme", added.Type, added.Sha, added.KeySize)
	}

	// Numbering continues from the file's last tcId (4), and numberOfTests
	// reflects the total.
	if len(added.Tests) != 2 {
		t.Fatalf("added group has %d tests, want 2", len(added.Tests))
	}
	if added.Tests[0].TcID != 5 || added.Tests[1].TcID != 6 {
		t.Errorf("added tcIds = %d,%d, want 5,6", added.Tests[0].TcID, added.Tests[1].TcID)
	}
	if after.NumberOfTests != 6 {
		t.Errorf("numberOfTests = %d, want 6", after.NumberOfTests)
	}

	// The malformed signature is preserved verbatim as negative evidence.
	if added.Tests[1].Sig != "00" || added.Tests[1].Result != "invalid" {
		t.Errorf("negative sample = sig %q result %q, want sig \"00\" result \"invalid\"", added.Tests[1].Sig, added.Tests[1].Result)
	}
	if len(added.Tests[1].Flags) == 0 || added.Tests[1].Flags[0] != "InvalidSignature" {
		t.Errorf("negative sample flags = %v, want [InvalidSignature]", added.Tests[1].Flags)
	}

	if err := vectorgen.LintBytes(mustReadFile(t, target), nil); err != nil {
		t.Errorf("compatible import produced an invalid corpus: %v", err)
	}
}

// TestAddRSASignatureRejectsConflictingParameters asserts that a group whose
// declared scheme or cryptographic parameters conflict with the file's
// declared scheme is rejected, and that the original file is preserved intact.
func TestAddRSASignatureRejectsConflictingParameters(t *testing.T) {
	cases := []struct {
		envelope string
		wantErr  []string
	}{
		{"envelope_wrong_sha.json", []string{"sha", "SHA-256", "SHA-1"}},
		{"envelope_wrong_keysize.json", []string{"keySize", "2048", "3072"}},
		{"envelope_wrong_scheme.json", []string{"type", "RsassaPkcs1Verify", "RsassaPssWithParametersVerify"}},
		{"envelope_extra_mgf.json", []string{"mgf", "absent", "MGF1"}},
	}
	for _, tc := range cases {
		t.Run(tc.envelope, func(t *testing.T) {
			original := mustReadFile(t, "testdata/add_rsa_signature/before.json")
			target := filepath.Join(t.TempDir(), "target.json")
			if err := os.WriteFile(target, original, 0o644); err != nil {
				t.Fatal(err)
			}
			env := loadAddEnvelope(t, filepath.Join("testdata/add_rsa_signature", tc.envelope))

			err := vectorgen.Add(target, env, vectorgen.Options{})
			if err == nil {
				t.Fatal("expected conflicting-parameter import to be rejected, got nil")
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to mention %q", err, want)
				}
			}

			// The original corpus is intact.
			if got := mustReadFile(t, target); !bytes.Equal(got, original) {
				t.Error("original corpus was modified by a rejected import")
			}
			// No .rej candidate is produced: the conflict is caught before
			// building a candidate, so there is nothing to inspect.
			if _, statErr := os.Stat(target + ".rej"); !os.IsNotExist(statErr) {
				t.Errorf("unexpected .rej file for a pre-write rejection: %v", statErr)
			}
		})
	}
}

// TestAddRSASignatureAllowsVaryingParameters checks that the boundary is
// data-driven rather than a blanket hash/keysize lock: the "misc" signature
// files legitimately vary sha, mgfSha and sLen across groups. A new group that
// differs on a parameter the corpus already varies must be accepted, while a
// parameter every group agrees on (keySize) is still enforced.
func TestAddRSASignatureAllowsVaryingParameters(t *testing.T) {
	original := mustReadFile(t, "../testvectors_v1/rsa_pss_misc_test.json")
	var file struct {
		TestGroups []jsontext.Value `json:"testGroups"`
	}
	if err := json.Unmarshal(original, &file); err != nil {
		t.Fatal(err)
	}
	// groupMeta returns the first group's fields minus its tests array.
	var firstGroup vectorgen.RawObject
	if err := json.Unmarshal(file.TestGroups[0], &firstGroup); err != nil {
		t.Fatal(err)
	}
	groupMeta := func() vectorgen.RawObject {
		var meta vectorgen.RawObject
		for _, m := range firstGroup {
			if m.Name == "tests" {
				continue
			}
			meta = append(meta, m)
		}
		return meta
	}
	tmpl := groupMeta()
	tmpl = tmpl.Set("source", jsontext.Value(`{"name": "test/misc-compat", "version": "1.0"}`))
	// sLen 28 is present in the misc corpus; sha SHA-1 likewise. Keeping the
	// first group's values therefore exercises "differs from this group but is
	// attested elsewhere" rather than a novel value.
	tmplVal, err := json.Marshal(&tmpl)
	if err != nil {
		t.Fatal(err)
	}
	tests := []jsontext.Value{jsontext.Value(`{"comment": "x", "flags": [], "msg": "00", "sig": "00", "result": "invalid"}`)}

	run := func(t *testing.T, template jsontext.Value) error {
		t.Helper()
		target := filepath.Join(t.TempDir(), "misc.json")
		if err := os.WriteFile(target, original, 0o644); err != nil {
			t.Fatal(err)
		}
		return vectorgen.Add(target, vectorgen.AddEnvelope{GroupTemplate: template, Tests: tests}, vectorgen.Options{})
	}

	if err := run(t, tmplVal); err != nil {
		t.Fatalf("group matching the corpus's varying parameters was rejected: %v", err)
	}

	// A keySize the corpus never uses is a genuine conflict.
	badTmpl := groupMeta()
	badTmpl = badTmpl.Set("source", jsontext.Value(`{"name": "test/misc-bad", "version": "1.0"}`))
	badTmpl = badTmpl.Set("keySize", jsontext.Value(`3072`))
	badVal, err := json.Marshal(&badTmpl)
	if err != nil {
		t.Fatal(err)
	}
	err = run(t, badVal)
	if err == nil {
		t.Fatal("expected keySize conflict to be rejected, got nil")
	}
	if !strings.Contains(err.Error(), "keySize") {
		t.Errorf("error = %v, want it to mention keySize", err)
	}
}

// TestReplaceRSASignatureChecksCompatibility asserts that Replace enforces the
// same boundary against the groups that remain, so a replacement cannot
// smuggle a different scheme into an otherwise uniform corpus.
func TestReplaceRSASignatureChecksCompatibility(t *testing.T) {
	filter := vectorgen.SourceFilter{Name: "github/example/second-key", Version: "1.0"}

	t.Run("compatible replacement accepted", func(t *testing.T) {
		original := mustReadFile(t, "testdata/add_rsa_signature/before.json")
		target := filepath.Join(t.TempDir(), "target.json")
		if err := os.WriteFile(target, original, 0o644); err != nil {
			t.Fatal(err)
		}
		env := loadAddEnvelope(t, "testdata/add_rsa_signature/replace_ok.json")

		if err := vectorgen.Replace(target, env, filter, vectorgen.Options{}); err != nil {
			t.Fatalf("Replace with matching scheme: %v", err)
		}
		after := loadRSASignatureFixture(t, target)
		if len(after.TestGroups) != 2 {
			t.Fatalf("group count = %d, want 2", len(after.TestGroups))
		}
		replaced := after.TestGroups[1]
		if replaced.Source.Version != "2.0" || replaced.Sha != "SHA-256" {
			t.Errorf("replaced group = %+v, want version 2.0 and sha SHA-256", replaced)
		}
	})

	t.Run("conflicting replacement rejected", func(t *testing.T) {
		original := mustReadFile(t, "testdata/add_rsa_signature/before.json")
		target := filepath.Join(t.TempDir(), "target.json")
		if err := os.WriteFile(target, original, 0o644); err != nil {
			t.Fatal(err)
		}
		env := loadAddEnvelope(t, "testdata/add_rsa_signature/replace_conflict.json")

		err := vectorgen.Replace(target, env, filter, vectorgen.Options{})
		if err == nil {
			t.Fatal("expected replacement with a conflicting scheme to be rejected, got nil")
		}
		if !strings.Contains(err.Error(), "sha") {
			t.Errorf("error = %v, want it to mention sha", err)
		}
		if got := mustReadFile(t, target); !bytes.Equal(got, original) {
			t.Error("original corpus was modified by a rejected replacement")
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
