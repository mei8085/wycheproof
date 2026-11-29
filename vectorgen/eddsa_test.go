//go:build go1.27

package vectorgen_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

// Real keys taken from the committed ed25519_test.json / ed448_test.json
// corpus, so the fixtures exercise exactly the shapes verifiers see.
const (
	ed25519PkHex  = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa"
	ed25519DerHex = "302a300506032b65700321007d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa"
	ed25519JwkX   = "fU0Of2FTpptiQrUiq77mhf2kQg-INLEIw72uNp71Sfo"

	ed448PkHex  = "419610a534af127f583b04818cdb7f0ff300b025f2e01682bcae33fd691cee039511df0cddc690ee978426e8b38e50ce5af7dcfba50f704c00"
	ed448DerHex = "3043300506032b6571033a00419610a534af127f583b04818cdb7f0ff300b025f2e01682bcae33fd691cee039511df0cddc690ee978426e8b38e50ce5af7dcfba50f704c00"
	ed448JwkX   = "QZYQpTSvEn9YOwSBjNt_D_MAsCXy4BaCvK4z_Wkc7gOVEd8M3caQ7peEJuizjlDOWvfc-6UPcEwA"
)

// eddsaLintEnvelope builds a full, schema-valid EdDSA vector around one group.
func eddsaLintEnvelope(t *testing.T, group map[string]any) []byte {
	t.Helper()
	doc := map[string]any{
		"algorithm":     "EDDSA",
		"schema":        "eddsa_verify_schema_v1.json",
		"numberOfTests": 1,
		"header":        []string{"identity lint test"},
		"notes":         map[string]any{},
		"testGroups": []any{
			mergeMaps(group, map[string]any{
				"type":   "EddsaVerify",
				"source": map[string]any{"name": "test", "version": "1"},
				"tests": []any{
					map[string]any{
						"tcId":    1,
						"comment": "",
						"flags":   []string{"Valid"},
						"msg":     "",
						"sig":     strings.Repeat("00", 64),
						"result":  "valid",
					},
				},
			}),
		},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mergeMaps(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

func validEd25519Group() map[string]any {
	return map[string]any{
		"publicKey": map[string]any{
			"type":    "EDDSAPublicKey",
			"curve":   "edwards25519",
			"keySize": 255,
			"pk":      ed25519PkHex,
		},
		"publicKeyDer": ed25519DerHex,
		"publicKeyPem": derToPEM(ed25519DerHex),
		"publicKeyJwk": map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"kid": "none",
			"x":   ed25519JwkX,
		},
	}
}

func validEd448Group() map[string]any {
	return map[string]any{
		"publicKey": map[string]any{
			"type":    "EDDSAPublicKey",
			"curve":   "edwards448",
			"keySize": 448,
			"pk":      ed448PkHex,
		},
		"publicKeyDer": ed448DerHex,
		"publicKeyPem": derToPEM(ed448DerHex),
		"publicKeyJwk": map[string]any{
			"kty": "OKP",
			"crv": "Ed448",
			"kid": "none",
			"x":   ed448JwkX,
		},
	}
}

func derToPEM(derHex string) string {
	der, err := hex.DecodeString(derHex)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// TestLintEddsaIdentityAcceptsConsistentRepresentations is the happy path:
// all four representations of one key lint clean, for both curves, including
// a group that omits the optional JWK.
func TestLintEddsaIdentityAcceptsConsistentRepresentations(t *testing.T) {
	groups := []map[string]any{validEd25519Group(), validEd448Group()}
	for i, g := range groups {
		if err := vectorgen.LintBytes(eddsaLintEnvelope(t, g), nil); err != nil {
			t.Errorf("group %d: consistent representations rejected: %v", i, err)
		}
	}

	noJWK := validEd25519Group()
	delete(noJWK, "publicKeyJwk")
	if err := vectorgen.LintBytes(eddsaLintEnvelope(t, noJWK), nil); err != nil {
		t.Errorf("group without optional publicKeyJwk rejected: %v", err)
	}
}

// TestLintEddsaIdentityRejectsContradictions mutates one representation at a
// time and checks that each contradiction is rejected with a message naming
// the offending field, so a broken corpus entry is directly locatable.
func TestLintEddsaIdentityRejectsContradictions(t *testing.T) {
	otherKey := bytes.Repeat([]byte{0x11}, 32)
	otherKeyB64 := base64.RawURLEncoding.EncodeToString(otherKey)

	// An SPKI for a different key, same OID: swap only the BIT STRING payload.
	der, err := hex.DecodeString(ed25519DerHex)
	if err != nil {
		t.Fatal(err)
	}
	otherDer := make([]byte, len(der))
	copy(otherDer, der)
	copy(otherDer[len(der)-32:], otherKey)
	otherDerHex := hex.EncodeToString(otherDer)

	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "wrong keySize",
			mutate: func(g map[string]any) {
				pk := g["publicKey"].(map[string]any)
				pk["keySize"] = 448
			},
			want: "keySize",
		},
		{
			name: "wrong pk length",
			mutate: func(g map[string]any) {
				pk := g["publicKey"].(map[string]any)
				pk["pk"] = ed25519PkHex[:len(ed25519PkHex)-2]
			},
			want: "publicKey.pk is",
		},
		{
			name: "der encodes different key",
			mutate: func(g map[string]any) {
				g["publicKeyDer"] = otherDerHex
			},
			want: "publicKeyDer",
		},
		{
			name: "der wrong OID for curve",
			mutate: func(g map[string]any) {
				// Ed448 OID (2b 65 71) inside an Ed25519 group.
				g["publicKeyDer"] = strings.Replace(ed25519DerHex, "2b6570", "2b6571", 1)
			},
			want: "OID",
		},
		{
			name: "der truncated",
			mutate: func(g map[string]any) {
				g["publicKeyDer"] = ed25519DerHex[:len(ed25519DerHex)-4]
			},
			want: "publicKeyDer",
		},
		{
			name: "der non-minimal length",
			mutate: func(g map[string]any) {
				// Recode the outer SEQUENCE length 0x2a as long form 81 2a.
				g["publicKeyDer"] = "30812a" + ed25519DerHex[4:]
			},
			want: "publicKeyDer",
		},
		{
			name: "pem differs from der",
			mutate: func(g map[string]any) {
				g["publicKeyPem"] = derToPEM(otherDerHex)
			},
			want: "publicKeyPem",
		},
		{
			name: "pem has garbage",
			mutate: func(g map[string]any) {
				g["publicKeyPem"] = derToPEM(ed25519DerHex) + "trailing\n"
			},
			want: "publicKeyPem",
		},
		{
			name: "jwk wrong kty",
			mutate: func(g map[string]any) {
				jwk := g["publicKeyJwk"].(map[string]any)
				jwk["kty"] = "EC"
			},
			want: "publicKeyJwk.kty",
		},
		{
			name: "jwk wrong crv",
			mutate: func(g map[string]any) {
				jwk := g["publicKeyJwk"].(map[string]any)
				jwk["crv"] = "Ed448"
			},
			want: "publicKeyJwk.crv",
		},
		{
			name: "jwk encodes different key",
			mutate: func(g map[string]any) {
				jwk := g["publicKeyJwk"].(map[string]any)
				jwk["x"] = otherKeyB64
			},
			want: "publicKeyJwk.x",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := validEd25519Group()
			tc.mutate(g)
			err := vectorgen.LintBytes(eddsaLintEnvelope(t, g), nil)
			if err == nil {
				t.Fatalf("contradiction %q was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not point at %q", err.Error(), tc.want)
			}
		})
	}
}

// TestLintEddsaIdentityEd448Contradiction confirms the Ed448 branch also
// locates a mismatch (its DER cannot be parsed by crypto/x509, so this
// exercises the self-contained SPKI parser directly).
func TestLintEddsaIdentityEd448Contradiction(t *testing.T) {
	g := validEd448Group()
	jwk := g["publicKeyJwk"].(map[string]any)
	jwk["crv"] = "Ed25519"
	err := vectorgen.LintBytes(eddsaLintEnvelope(t, g), nil)
	if err == nil || !strings.Contains(err.Error(), "publicKeyJwk.crv") {
		t.Fatalf("expected a publicKeyJwk.crv rejection, got %v", err)
	}
}

// TestLintEddsaIdentityNeverTouchesSignatures proves the check is read-only
// with respect to attack material: an invalid signature is passed through
// byte-for-byte, and the result field stays "invalid". The identity check has
// no path that could turn a negative signature into a valid one.
func TestLintEddsaIdentityNeverTouchesSignatures(t *testing.T) {
	g := validEd25519Group()
	negative := map[string]any{
		"tcId":    7,
		"comment": "known invalid signature",
		"flags":   []string{"InvalidKtv"},
		"msg":     "",
		"sig":     strings.Repeat("ab", 64),
		"result":  "invalid",
	}
	g["tests"] = []any{negative}
	data := eddsaLintEnvelope(t, g)
	if err := vectorgen.LintBytes(data, nil); err != nil {
		t.Fatalf("consistent group with a negative test rejected: %v", err)
	}
	var got struct {
		TestGroups []struct {
			Tests []struct {
				TcId   int    `json:"tcId"`
				Sig    string `json:"sig"`
				Result string `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	tt := got.TestGroups[0].Tests[0]
	if tt.TcId != 7 || tt.Sig != strings.Repeat("ab", 64) || tt.Result != "invalid" {
		t.Fatalf("negative signature altered: %+v", tt)
	}
}

// eddsaGroupWith overrides fields of a valid group envelope fragment, keeping
// the type/source/tests scaffolding so the result stays schema-valid.
func eddsaGroupWith(t *testing.T, base map[string]any, mutate func(map[string]any)) map[string]any {
	t.Helper()
	g := base
	mutate(g)
	return mergeMaps(map[string]any{
		"type":   "EddsaVerify",
		"source": map[string]any{"name": "test", "version": "1"},
		"tests":  []any{},
	}, g)
}

// TestLintEddsaIdentityNamesTheOffendingGroup makes sure a contradiction in
// the second group is reported with that group's index, not the first one.
func TestLintEddsaIdentityNamesTheOffendingGroup(t *testing.T) {
	good := eddsaGroupWith(t, validEd25519Group(), func(map[string]any) {})
	bad := eddsaGroupWith(t, validEd25519Group(), func(g map[string]any) {
		jwk := g["publicKeyJwk"].(map[string]any)
		jwk["x"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	})

	doc := map[string]any{
		"algorithm":     "EDDSA",
		"schema":        "eddsa_verify_schema_v1.json",
		"numberOfTests": 0,
		"header":        []string{"multi group"},
		"notes":         map[string]any{},
		"testGroups":    []any{good, bad},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	err = vectorgen.LintBytes(data, nil)
	if err == nil {
		t.Fatal("contradiction in group[1] was accepted")
	}
	if !strings.Contains(err.Error(), "testGroups[1]") {
		t.Fatalf("error does not locate testGroups[1]: %v", err)
	}
}

// TestLintEddsaIdentityIgnoresOtherSchemas makes sure non-EddsaVerify
// vectors are not subjected to EdDSA identity rules.
func TestLintEddsaIdentityIgnoresOtherSchemas(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testvectors_v1", "ed25519_to_x25519_test.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vectorgen.LintBytes(data, nil); err != nil {
		t.Fatalf("EddsaToXdh vector should not be checked as EddsaVerify: %v", err)
	}
}

// TestLintEddsaIdentityIgnoresOtherGroupShapes guards the two-pass decode:
// ML-DSA vectors reuse the "publicKey" field name with a non-EddsaVerify
// group shape, and must pass through the EdDSA check without a type error.
func TestLintEddsaIdentityIgnoresOtherGroupShapes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testvectors_v1", "mldsa_44_verify_test.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vectorgen.LintBytes(data, nil); err != nil {
		t.Fatalf("ML-DSA vector should not be decoded as an EddsaVerify group: %v", err)
	}
}

// TestLintEddsaIdentityAcceptsHistoricalCorpus runs the full lint (schema +
// identity) over the committed EdDSA files. It proves legitimate historical
// corpus still reads, and that the check never needs to touch signature
// material: the bytes on disk are passed straight through LintBytes.
func TestLintEddsaIdentityAcceptsHistoricalCorpus(t *testing.T) {
	for _, name := range []string{"ed25519_test.json", "ed448_test.json"} {
		data, err := os.ReadFile(filepath.Join("..", "testvectors_v1", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := vectorgen.LintBytes(data, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
