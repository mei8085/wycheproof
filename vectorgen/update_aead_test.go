//go:build go1.27

package vectorgen_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

// aeadTestVector mirrors the AeadTestVector shape of aead_test_schema_v1.json
// for the CHACHA20-POLY1305 corpus.
type aeadTestVector struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Key     string   `json:"key"`
	IV      string   `json:"iv"`
	AAD     string   `json:"aad"`
	Msg     string   `json:"msg"`
	CT      string   `json:"ct"`
	Tag     string   `json:"tag"`
	Result  string   `json:"result"`
	Flags   []string `json:"flags"`
}

// authMaterial returns the parts of the vector that bind the expected
// authentication outcome to the recorded message and key material: everything
// except the explanatory comment.
func authMaterial(v aeadTestVector) aeadTestVector {
	v.Comment = ""
	return v
}

// loadAeadVectors decodes the vector file at path into a tcId-keyed map.
func loadAeadVectors(t *testing.T, path string) map[int]aeadTestVector {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		TestGroups []struct {
			Tests []aeadTestVector `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("decoding %s: %v", path, err)
	}
	out := map[int]aeadTestVector{}
	for _, g := range file.TestGroups {
		for _, tv := range g.Tests {
			if _, dup := out[tv.TcID]; dup {
				t.Fatalf("duplicate tcId %d in %s", tv.TcID, path)
			}
			out[tv.TcID] = tv
		}
	}
	return out
}

// stageChaCha20Corpus copies the CHACHA20-POLY1305 fixture into a temp
// directory and returns the target path along with the fixture directory
// (which also holds the AEAD schema files used for validation).
func stageChaCha20Corpus(t *testing.T) (target, dir string) {
	t.Helper()
	dir = "testdata/update_chacha20_poly1305"
	before, err := os.ReadFile(filepath.Join(dir, "before.json"))
	if err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(t.TempDir(), "chacha20_poly1305_test.json")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	return target, dir
}

// TestUpdateAeadCommentRevisionPreservesAuthMaterial revises only the
// explanatory comment of every test in the source's group. The ciphertext and
// authentication-related bytes (key, iv, aad, msg, ct, tag) and the expected
// result of each test must keep their original meaning: an expected
// authentication failure stays attached to the same recorded message and
// authentication material.
func TestUpdateAeadCommentRevisionPreservesAuthMaterial(t *testing.T) {
	target, dir := stageChaCha20Corpus(t)
	before := loadAeadVectors(t, target)

	env := vectorgen.UpdateEnvelope{
		Source: "google-wycheproof@0.9rc5",
		Patches: []jsontext.Value{
			jsontext.Value(`{"tcId": 1, "comment": "RFC 7539 (revised wording)"}`),
			jsontext.Value(`{"tcId": 146, "comment": "ModifiedTag: bit 0 flipped in tag"}`),
			jsontext.Value(`{"tcId": 147, "comment": "ModifiedTag: bit 1 flipped in tag"}`),
		},
		Overwrite: true, // comment already exists on every test
	}
	opts := vectorgen.Options{SchemasFS: os.DirFS(dir)}
	if err := vectorgen.Update(target, env, opts); err != nil {
		t.Fatalf("Update: %v", err)
	}

	after := loadAeadVectors(t, target)
	if len(after) != len(before) {
		t.Fatalf("test count changed: before %d, after %d", len(before), len(after))
	}
	for tcId, want := range before {
		got, ok := after[tcId]
		if !ok {
			t.Errorf("tcId %d missing after update", tcId)
			continue
		}
		if !reflect.DeepEqual(authMaterial(got), authMaterial(want)) {
			t.Errorf("tcId %d: authentication material changed by comment revision:\nbefore: %+v\nafter:  %+v", tcId, authMaterial(want), authMaterial(got))
		}
	}

	// The comments themselves must carry the new wording.
	wantComments := map[int]string{
		1:   "RFC 7539 (revised wording)",
		146: "ModifiedTag: bit 0 flipped in tag",
		147: "ModifiedTag: bit 1 flipped in tag",
	}
	for tcId, want := range wantComments {
		if got := after[tcId].Comment; got != want {
			t.Errorf("tcId %d: comment = %q, want %q", tcId, got, want)
		}
	}

	// The recorded authentication failures must still be expected failures
	// for the same tag bytes.
	for _, tcId := range []int{146, 147} {
		if after[tcId].Result != "invalid" {
			t.Errorf("tcId %d: result = %q, want invalid (authentication failure expectation lost)", tcId, after[tcId].Result)
		}
		if after[tcId].Tag != before[tcId].Tag || after[tcId].CT != before[tcId].CT {
			t.Errorf("tcId %d: ct/tag bytes changed by comment revision", tcId)
		}
	}
}

// TestUpdateAeadCryptoOverwriteAffectsOnlyPatchedSamples covers the
// generator-fix use case: an overwrite-authorized revision of cryptographic
// inputs (msg/ct/tag) must rewrite only the designated samples. Every other
// test in the corpus — including the other recorded authentication failures —
// is security evidence that must remain untouched.
func TestUpdateAeadCryptoOverwriteAffectsOnlyPatchedSamples(t *testing.T) {
	target, dir := stageChaCha20Corpus(t)
	before := loadAeadVectors(t, target)

	env := vectorgen.UpdateEnvelope{
		Source: "google-wycheproof@0.9rc5",
		Patches: []jsontext.Value{
			jsontext.Value(`{"tcId": 146, "msg": "00", "ct": "af", "tag": "e39f4d54c21e60a1e5d4f0e1e0c6c8a9"}`),
		},
		Overwrite: true,
		Partial:   true, // only tcId 146 is being regenerated
	}
	opts := vectorgen.Options{SchemasFS: os.DirFS(dir)}
	if err := vectorgen.Update(target, env, opts); err != nil {
		t.Fatalf("Update: %v", err)
	}

	after := loadAeadVectors(t, target)

	// The patched sample carries the new cryptographic inputs; its expected
	// result is untouched by the patch and must survive as recorded.
	got := after[146]
	if got.Msg != "00" || got.CT != "af" || got.Tag != "e39f4d54c21e60a1e5d4f0e1e0c6c8a9" {
		t.Errorf("tcId 146: patched crypto inputs not applied: %+v", got)
	}
	if got.Result != before[146].Result {
		t.Errorf("tcId 146: result changed from %q to %q though patch did not name it", before[146].Result, got.Result)
	}
	if got.Key != before[146].Key || got.IV != before[146].IV || got.AAD != before[146].AAD {
		t.Errorf("tcId 146: key/iv/aad changed though patch did not name them")
	}

	// All other samples must be byte-for-byte identical in every field.
	for _, tcId := range []int{1, 147} {
		if !reflect.DeepEqual(after[tcId], before[tcId]) {
			t.Errorf("tcId %d: unpatched sample changed:\nbefore: %+v\nafter:  %+v", tcId, before[tcId], after[tcId])
		}
	}
}

// TestUpdateAeadRejectedRevisionKeepsAuthConclusions asserts that when a
// revision is rejected by the patch contract, the corpus on disk keeps its
// original authentication conclusions: the file is byte-identical and every
// expected authentication failure is still recorded as such.
func TestUpdateAeadRejectedRevisionKeepsAuthConclusions(t *testing.T) {
	dir := "testdata/update_chacha20_poly1305"
	beforeBytes, err := os.ReadFile(filepath.Join(dir, "before.json"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		env     vectorgen.UpdateEnvelope
		wantErr string
	}{
		{
			// Flipping an expected authentication failure to "valid"
			// rewrites an existing field and must be rejected without
			// --overwrite.
			name: "result flip requires overwrite",
			env: vectorgen.UpdateEnvelope{
				Source: "google-wycheproof@0.9rc5",
				Patches: []jsontext.Value{
					jsontext.Value(`{"tcId": 146, "result": "valid"}`),
				},
				Partial: true,
			},
			wantErr: "--overwrite",
		},
		{
			// Rewriting tag bytes is a cryptographic change and likewise
			// requires explicit authorization.
			name: "tag rewrite requires overwrite",
			env: vectorgen.UpdateEnvelope{
				Source: "google-wycheproof@0.9rc5",
				Patches: []jsontext.Value{
					jsontext.Value(`{"tcId": 1, "tag": "00000000000000000000000000000000"}`),
				},
				Partial: true,
			},
			wantErr: "--overwrite",
		},
		{
			// A patch naming a sample the source's group does not contain
			// must be rejected rather than silently dropped.
			name: "unknown tcId rejected",
			env: vectorgen.UpdateEnvelope{
				Source: "google-wycheproof@0.9rc5",
				Patches: []jsontext.Value{
					jsontext.Value(`{"tcId": 999, "comment": "no such sample"}`),
				},
				Partial: true,
			},
			wantErr: "999",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "chacha20_poly1305_test.json")
			if err := os.WriteFile(target, beforeBytes, 0o644); err != nil {
				t.Fatal(err)
			}

			opts := vectorgen.Options{SchemasFS: os.DirFS(dir)}
			err := vectorgen.Update(target, tc.env, opts)
			if err == nil {
				t.Fatal("expected revision to be rejected, got nil error")
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tc.wantErr)) {
				t.Errorf("error = %v, want it to mention %q", err, tc.wantErr)
			}

			// The corpus must be byte-identical after rejection.
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, beforeBytes) {
				t.Error("corpus modified despite rejected revision")
			}

			// The recorded authentication conclusions are intact.
			vecs := loadAeadVectors(t, target)
			for _, tcId := range []int{146, 147} {
				if vecs[tcId].Result != "invalid" {
					t.Errorf("tcId %d: result = %q after rejection, want invalid", tcId, vecs[tcId].Result)
				}
			}
			if vecs[1].Result != "valid" {
				t.Errorf("tcId 1: result = %q after rejection, want valid", vecs[1].Result)
			}
		})
	}
}
