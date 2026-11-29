package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The twistcheck tool answers one question: given the public key encoding of
// an XDH test vector, does the encoded field element lie on the twist of the
// curve, and is the vector's flag/result metadata consistent with that? The
// tests below pin that mapping to the conventions used by the repository's
// X25519 and X448 corpora, and check the properties the tool must uphold:
//
//   - the classification for a supported encoding follows from the curve
//     equation over the field, not from the container format;
//   - classifying a key does not modify the caller's bytes, and repeated
//     calls agree;
//   - format errors (undecodable encodings, unknown curves, unexpected
//     lengths) are reported or skipped deliberately and separately from the
//     mathematical classification, so a pass or failure has a full reason.

const corpusDir = "../../testvectors_v1"

// corpusFiles mirrors the default set checked by main. It is derived from
// defaultVectorFiles so a new file cannot be added to the tool without also
// being exercised here.
var corpusFiles = func() []string {
	var names []string
	for _, path := range defaultVectorFiles {
		names = append(names, filepath.Base(path))
	}
	return names
}()

func corpusPath(name string) string { return filepath.Join(corpusDir, name) }

// loadVector reads and parses a corpus file into the tool's own types.
func loadVector(t *testing.T, path string) TestVector {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var vectors TestVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	return vectors
}

// indexedTest pairs a corpus test case with the group it came from.
type indexedTest struct {
	curve string
	tc    TestCase
}

func indexCorpus(t *testing.T, name string) map[int]indexedTest {
	t.Helper()
	vectors := loadVector(t, corpusPath(name))
	out := make(map[int]indexedTest)
	for _, group := range vectors.TestGroups {
		for _, tc := range group.Tests {
			out[tc.TcId] = indexedTest{curve: group.Curve, tc: tc}
		}
	}
	return out
}

func hasFlag(tc TestCase, flag string) bool {
	return slices.Contains(tc.Flags, flag)
}

func fieldSize(curve string) int {
	if curve == "curve448" {
		return 56
	}
	return 32
}

// TestIsPointOnTwist25519 pins the Curve25519 classification for small,
// boundary, and non-canonical field elements. Expectations follow the curve
// equation y² = x³ + 486662x² + x over p = 2^255 - 19, with the encoded
// element normalized as RFC 7748 does: reduce mod 2^255 (which ignores the
// top bit) and then work mod p. A point is on the twist when the right-hand
// side is not a square.
func TestIsPointOnTwist25519(t *testing.T) {
	p := newP255()
	cases := []struct {
		name    string
		public  string // hex, little-endian, 32 bytes
		want    bool
		wantErr bool
	}{
		// Small values: 0, 1 and the base point 9 are on the curve; 2 is not.
		{name: "zero", public: hexLE(0, 32), want: false},
		{name: "one", public: hexLE(1, 32), want: false},
		{name: "two on twist", public: hexLE(2, 32), want: true},
		{name: "base point 9", public: hexLE(9, 32), want: false},
		// p-1 ≡ -1; the corpus carries this (and its high-bit variant, tcId 68)
		// as a low-order encoding on the twist.
		{name: "p-1 on twist", public: hexLEInt(new(big.Int).Sub(p, big.NewInt(1)), 32), want: true},
		// Non-canonical encodings reduce mod p: p -> 0, p+1 -> 1, p+2 -> 2.
		{name: "p reduces to zero", public: hexLEInt(p, 32), want: false},
		{name: "p+1 reduces to one", public: hexLEInt(new(big.Int).Add(p, big.NewInt(1)), 32), want: false},
		{name: "p+2 reduces to two", public: hexLEInt(new(big.Int).Add(p, big.NewInt(2)), 32), want: true},
		// Bit 255 is masked before interpretation.
		{name: "high bit ignored on 9", public: hexLEInt(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(9)), 32), want: false},
		{name: "high bit ignored on p-1", public: hexLEInt(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 255), new(big.Int).Sub(p, big.NewInt(1))), 32), want: true},
		// Repository corpus anchors, byte-for-byte as stored in the hex,
		// PEM, and JWK files.
		{name: "corpus tcId 1 normal", public: "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829", want: false},
		{name: "corpus tcId 2 twist", public: "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733", want: true},
		{name: "corpus tcId 101 twist", public: "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a413", want: true},
		{name: "corpus tcId 68 non-canonical twist", public: "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", want: true},
		{name: "corpus tcId 84 non-canonical zero", public: "0000000000000000000000000000000000000000000000000000000000000080", want: false},
		// Anything but the 32-byte encoding is rejected, not classified.
		{name: "31 bytes", public: strings.Repeat("00", 31), wantErr: true},
		{name: "33 bytes", public: strings.Repeat("00", 33), wantErr: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, err := hex.DecodeString(c.public)
			if err != nil {
				t.Fatalf("bad fixture: %v", err)
			}
			got, err := isPointOnTwist25519(key)
			if c.wantErr {
				if err == nil {
					t.Fatalf("got (%v, nil), want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("onTwist = %v, want %v", got, c.want)
			}
		})
	}
}

// TestIsPointOnTwist448 pins the Curve448 classification. Curve448 field
// elements are 56-byte little-endian integers reduced mod
// p = 2^448 - 2^224 - 1; the right-hand side is x³ + 156326x² + x.
func TestIsPointOnTwist448(t *testing.T) {
	p := newP448()
	cases := []struct {
		name    string
		public  string // hex, little-endian, 56 bytes
		want    bool
		wantErr bool
	}{
		{name: "zero", public: hexLE(0, 56), want: false},
		{name: "one on twist", public: hexLE(1, 56), want: true},
		{name: "two", public: hexLE(2, 56), want: false},
		{name: "base point 5", public: hexLE(5, 56), want: false},
		{name: "p-1", public: hexLEInt(new(big.Int).Sub(p, big.NewInt(1)), 56), want: false},
		// Non-canonical encodings reduce mod p.
		{name: "p reduces to zero", public: hexLEInt(p, 56), want: false},
		{name: "p+1 reduces to one", public: hexLEInt(new(big.Int).Add(p, big.NewInt(1)), 56), want: true},
		{name: "p+2 reduces to two", public: hexLEInt(new(big.Int).Add(p, big.NewInt(2)), 56), want: false},
		// Repository corpus anchors.
		{name: "corpus tcId 1 normal", public: "f8073fc01c8358362c08740c914b419847ef1e409f4e40d9440febc26f00551adb1c37c6c2a87d8283b8cb453e928a0d42793f72894e0f81", want: false},
		{name: "corpus tcId 2 twist", public: "f8d9144304bd8c4d1fa68957026fc5c1b75020365b0991d2eb1541a4dfa3f15e7a70285cd3828b529bece021d3e03a415e4f8c02eb89ef19", want: true},
		{name: "corpus tcId 32 zero", public: hexLE(0, 56), want: false},
		{name: "corpus tcId 71 p+1", public: "00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff", want: true},
		{name: "corpus tcId 72 p+2", public: "01000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff", want: false},
		// Curve448 keys are exactly 56 bytes; the corpus' 57-byte
		// PublicKeyTooLong cases are a format concern and must not be
		// interpreted as a field element.
		{name: "corpus tcId 76 too long", public: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", wantErr: true},
		{name: "55 bytes", public: strings.Repeat("00", 55), wantErr: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, err := hex.DecodeString(c.public)
			if err != nil {
				t.Fatalf("bad fixture: %v", err)
			}
			got, err := isPointOnTwist448(key)
			if c.wantErr {
				if err == nil {
					t.Fatalf("got (%v, nil), want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("onTwist = %v, want %v", got, c.want)
			}
		})
	}
}

// TestIsPointOnTwistKnownCurves checks the dispatcher accepts exactly the
// curve names used by the corpus and reports the rest.
func TestIsPointOnTwistKnownCurves(t *testing.T) {
	for _, curve := range []string{"curve25519", "curve448"} {
		if _, err := isPointOnTwist(make([]byte, fieldSize(curve)), curve); err != nil {
			t.Errorf("%s: unexpected error: %v", curve, err)
		}
	}
	for _, curve := range []string{"", "Curve25519", "ed25519", "curve1337"} {
		if _, err := isPointOnTwist(make([]byte, 32), curve); err == nil {
			t.Errorf("%q: got nil error, want unknown-curve error", curve)
		}
	}
}

// TestClassificationDoesNotMutateInput guards the input-material invariant:
// classifying a key leaves the caller's bytes as they were, and the result is
// stable across repeated calls. Curve448 encodes little-endian while big.Int
// is big-endian, so an in-place reversal would make the second call answer a
// different question about a silently modified input.
func TestClassificationDoesNotMutateInput(t *testing.T) {
	checked := 0
	for _, name := range corpusFiles {
		for tcID, entry := range indexCorpus(t, name) {
			if hasFlag(entry.tc, "InvalidPublic") {
				continue
			}
			key, err := extractPublicKey(entry.tc.Public)
			if err != nil {
				continue // undecodable encodings are covered elsewhere
			}
			if len(key) != fieldSize(entry.curve) {
				continue // length is a format concern
			}
			checked++

			before := slices.Clone(key)
			first, err := isPointOnTwist(key, entry.curve)
			if err != nil {
				t.Fatalf("%s tcId %d: unexpected error: %v", name, tcID, err)
			}
			if !slices.Equal(key, before) {
				t.Errorf("%s tcId %d: public key bytes were modified in place", name, tcID)
			}
			second, err := isPointOnTwist(key, entry.curve)
			if err != nil {
				t.Fatalf("%s tcId %d: unexpected error on second call: %v", name, tcID, err)
			}
			if first != second {
				t.Errorf("%s tcId %d: classification changed across calls: %v then %v", name, tcID, first, second)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no corpus keys were classified")
	}
}

// TestCorpusClassificationMatchesFlags runs the whole checker over the corpus
// the tool is responsible for. A clean result means every point's
// mathematical classification matches its Twist flag, and every twist point's
// result is "acceptable" per the XDH convention.
func TestCorpusClassificationMatchesFlags(t *testing.T) {
	for _, name := range corpusFiles {
		t.Run(name, func(t *testing.T) {
			if got := checkVectorFile(corpusPath(name)); got != 0 {
				t.Errorf("checkVectorFile(%s) = %d errors, want 0", name, got)
			}
		})
	}
}

// TestCorpusExpectedClassifications pins individual corpus vectors to their
// mathematical classification independently of checkVectorFile, and checks
// that the vector metadata agrees. These are spot checks of the "public
// encoding -> attack class" mapping downstream consumers rely on.
func TestCorpusExpectedClassifications(t *testing.T) {
	cases := []struct {
		file  string
		tcID  int
		twist bool
	}{
		{"x25519_test.json", 1, false},  // normal case
		{"x25519_test.json", 2, true},   // public key on twist
		{"x25519_test.json", 32, false}, // public key = 0
		{"x25519_test.json", 68, true},  // non-canonical low-order point on twist
		{"x25519_test.json", 84, false}, // 2^255 reduces to zero
		{"x25519_test.json", 101, true}, // RFC 7748 known-answer twist point
		{"x448_test.json", 1, false},    // normal case
		{"x448_test.json", 2, true},     // public key on twist
		{"x448_test.json", 32, false},   // public key = 0
		{"x448_test.json", 71, true},    // p+1 reduces to one, on twist
		{"x448_test.json", 72, false},   // p+2 reduces to two
		{"x448_test.json", 101, false},  // special case public key
	}

	for _, c := range cases {
		t.Run(fmt.Sprintf("%s/tcId %d", c.file, c.tcID), func(t *testing.T) {
			entry, ok := indexCorpus(t, c.file)[c.tcID]
			if !ok {
				t.Fatalf("tcId %d missing from %s", c.tcID, c.file)
			}
			key, err := extractPublicKey(entry.tc.Public)
			if err != nil {
				t.Fatalf("decoding public key: %v", err)
			}
			got, err := isPointOnTwist(key, entry.curve)
			if err != nil {
				t.Fatalf("classifying: %v", err)
			}
			if got != c.twist {
				t.Errorf("onTwist = %v, want %v", got, c.twist)
			}
			if got != hasFlag(entry.tc, "Twist") {
				t.Errorf("onTwist = %v but Twist flag = %v", got, hasFlag(entry.tc, "Twist"))
			}
			if got && entry.tc.Result != "acceptable" {
				t.Errorf("twist point has result %q, want %q", entry.tc.Result, "acceptable")
			}
		})
	}
}

// TestExcludedCorpusVectors checks that the vectors the checker deliberately
// does not classify are excluded for a format reason: they are flagged
// InvalidPublic or carry a length flag because the public key is not the
// curve's field size. Their expected result is owned by the encoding tests,
// not by the mathematical classifier.
func TestExcludedCorpusVectors(t *testing.T) {
	excluded := 0
	for _, name := range corpusFiles {
		for tcID, entry := range indexCorpus(t, name) {
			if hasFlag(entry.tc, "InvalidPublic") {
				continue
			}
			key, err := extractPublicKey(entry.tc.Public)
			if err != nil {
				t.Errorf("%s tcId %d: undecodable public key is not flagged InvalidPublic: %v", name, tcID, err)
				continue
			}
			if len(key) == fieldSize(entry.curve) {
				continue
			}
			if !hasFlag(entry.tc, "PublicKeyTooLong") {
				t.Errorf("%s tcId %d: %d-byte key excluded without a length flag", name, tcID, len(key))
			}
			excluded++
		}
	}
	if excluded == 0 {
		t.Fatal("expected the corpus to contain length-excluded public keys")
	}
}

// TestSamePointAcrossRepresentations checks the corpus convention that the
// hex, PEM, and JWK files carry the same points at the same tcIds, and that
// the supported representations of a point produce the same classification.
func TestSamePointAcrossRepresentations(t *testing.T) {
	families := []struct {
		curve string
		files []string
	}{
		{"curve25519", []string{"x25519_test.json", "x25519_pem_test.json", "x25519_jwk_test.json"}},
		{"curve448", []string{"x448_test.json", "x448_pem_test.json", "x448_jwk_test.json"}},
	}

	for _, family := range families {
		indexes := make([]map[int]indexedTest, len(family.files))
		for i, name := range family.files {
			indexes[i] = indexCorpus(t, name)
		}

		for tcID, entry := range indexes[0] {
			t.Run(fmt.Sprintf("%s/tcId %d", family.curve, tcID), func(t *testing.T) {
				var (
					wantBytes  []byte
					wantTwist  bool
					haveExpect bool
				)
				for i, name := range family.files {
					other, ok := indexes[i][tcID]
					if !ok {
						t.Fatalf("tcId %d missing from %s", tcID, name)
					}
					if other.curve != family.curve {
						t.Fatalf("tcId %d in %s has curve %q, want %q", tcID, name, other.curve, family.curve)
					}
					if hasFlag(other.tc, "InvalidPublic") {
						// The JWK files append invalid encodings that are not
						// points at all, so they must stay excluded.
						continue
					}
					key, err := extractPublicKey(other.tc.Public)
					if err != nil {
						t.Fatalf("%s tcId %d: decoding public key: %v", name, tcID, err)
					}
					if len(key) != fieldSize(other.curve) {
						// Length is a format concern: the vector is expected
						// to be rejected for its size, which says nothing
						// about where the point lies. Only check that the
						// representations agree byte-for-byte.
						if haveExpect && !slices.Equal(key, wantBytes) {
							t.Fatalf("%s tcId %d: decodes to different bytes than %s", name, tcID, family.files[0])
						}
						if !haveExpect {
							wantBytes, haveExpect = key, true
						}
						continue
					}
					twist, err := isPointOnTwist(key, other.curve)
					if err != nil {
						t.Fatalf("%s tcId %d: classifying: %v", name, tcID, err)
					}

					if !haveExpect {
						wantBytes, wantTwist, haveExpect = key, twist, true
					} else if !slices.Equal(key, wantBytes) {
						t.Fatalf("%s tcId %d: decodes to different bytes than %s", name, tcID, family.files[0])
					} else if twist != wantTwist {
						t.Fatalf("%s tcId %d: classified %v, but %s gives %v", name, tcID, twist, family.files[0], wantTwist)
					}
					if hasFlag(other.tc, "Twist") != hasFlag(entry.tc, "Twist") {
						t.Errorf("%s tcId %d: Twist flag differs from %s", name, tcID, family.files[0])
					}
					if other.tc.Result != entry.tc.Result {
						t.Errorf("%s tcId %d: result %q differs from %q in %s", name, tcID, other.tc.Result, entry.tc.Result, family.files[0])
					}
				}
			})
		}
	}
}

// TestExtractPublicKeySupportedRepresentations checks that every supported
// encoding of a point decodes to the same field element, so the
// classification is a property of the point and not of the container.
func TestExtractPublicKeySupportedRepresentations(t *testing.T) {
	cases := []struct {
		name string
		crv  string
		hex  string
		pem  string
		jwk  string
	}{
		{
			name: "x25519 tcId 2 (twist)",
			crv:  "X25519",
			hex:  "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733",
			pem:  "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAY6pAxuODRsXK8jpt8KXmyAiJoIZH5VGzVjRJvvz8lzM=\n-----END PUBLIC KEY-----\n",
			jwk:  "Y6pAxuODRsXK8jpt8KXmyAiJoIZH5VGzVjRJvvz8lzM",
		},
		{
			name: "x448 tcId 2 (twist)",
			crv:  "X448",
			hex:  "f8d9144304bd8c4d1fa68957026fc5c1b75020365b0991d2eb1541a4dfa3f15e7a70285cd3828b529bece021d3e03a415e4f8c02eb89ef19",
			pem:  "-----BEGIN PUBLIC KEY-----\nMEIwBQYDK2VvAzkA+NkUQwS9jE0fpolXAm/FwbdQIDZbCZHS6xVBpN+j8V56cChc\n04KLUpvs4CHT4DpBXk+MAuuJ7xk=\n-----END PUBLIC KEY-----\n",
			jwk:  "-NkUQwS9jE0fpolXAm_FwbdQIDZbCZHS6xVBpN-j8V56cChc04KLUpvs4CHT4DpBXk-MAuuJ7xk",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want, err := hex.DecodeString(c.hex)
			if err != nil {
				t.Fatalf("bad fixture: %v", err)
			}

			encodings := []struct {
				kind string
				raw  json.RawMessage
			}{
				{"hex", mustJSON(t, c.hex)},
				{"pem", mustJSON(t, c.pem)},
				{"jwk", json.RawMessage(fmt.Sprintf(`{"kty":"OKP","crv":"%s","x":"%s","kid":"none"}`, c.crv, c.jwk))},
			}
			for _, enc := range encodings {
				got, err := extractPublicKey(enc.raw)
				if err != nil {
					t.Fatalf("%s: %v", enc.kind, err)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s: decoded %x, want %x", enc.kind, got, want)
				}
			}
		})
	}

	// Format errors are the decoder's responsibility, distinct from any
	// mathematical classification.
	bad := []struct {
		name string
		raw  string
	}{
		{"JWK without x", `{"kty":"OKP","crv":"X25519","kid":"none"}`},
		{"empty JWK", `{}`},
		{"non-hex string", `"not-a-hex-key"`},
		{"garbage PEM", `"-----BEGIN PUBLIC KEY-----\nbm90IGRlcg==\n-----END PUBLIC KEY-----\n"`},
		{"wrong JSON type", `42`},
	}
	for _, c := range bad {
		if _, err := extractPublicKey(json.RawMessage(c.raw)); err == nil {
			t.Errorf("%s: decoded without error", c.name)
		}
	}
}

// TestCheckVectorFileTamperedFixture drives checkVectorFile with small
// purpose-built files to pin how it reports each kind of inconsistency.
func TestCheckVectorFileTamperedFixture(t *testing.T) {
	const (
		curve25519    = "curve25519"
		twistPoint    = "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733"
		curvePoint    = "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829"
		curve448Point = "f8073fc01c8358362c08740c914b419847ef1e409f4e40d9440febc26f00551adb1c37c6c2a87d8283b8cb453e928a0d42793f72894e0f81"
	)

	cases := []struct {
		name      string
		curve     string
		tc        map[string]any
		wantError bool
	}{
		{
			name:  "consistent twist vector",
			curve: curve25519,
			tc:    vectorCase(1, []string{"Twist"}, twistPoint, "acceptable"),
		},
		{
			name:  "consistent curve vector",
			curve: curve25519,
			tc:    vectorCase(1, []string{"Normal"}, curvePoint, "valid"),
		},
		{
			name:      "twist point missing Twist flag",
			curve:     curve25519,
			tc:        vectorCase(1, nil, twistPoint, "valid"),
			wantError: true,
		},
		{
			name:      "curve point carrying Twist flag",
			curve:     curve25519,
			tc:        vectorCase(1, []string{"Twist"}, curvePoint, "acceptable"),
			wantError: true,
		},
		{
			name:      "twist point with non-acceptable result",
			curve:     curve25519,
			tc:        vectorCase(1, []string{"Twist"}, twistPoint, "valid"),
			wantError: true,
		},
		{
			name:  "InvalidPublic is skipped even if undecodable",
			curve: curve25519,
			tc:    vectorCase(1, []string{"InvalidPublic"}, "zz-not-hex", "invalid"),
		},
		{
			name:  "wrong length is a format concern and skipped",
			curve: "curve448",
			tc:    vectorCase(1, []string{"PublicKeyTooLong"}, curve448Point+"ff", "invalid"),
		},
		{
			name:      "undecodable key without InvalidPublic is reported",
			curve:     curve25519,
			tc:        vectorCase(1, nil, "zz-not-hex", "valid"),
			wantError: true,
		},
		{
			name:      "JWK without x is reported",
			curve:     curve25519,
			tc:        vectorCase(1, nil, map[string]any{"kty": "OKP", "crv": "X25519"}, "invalid"),
			wantError: true,
		},
		{
			name:      "unknown curve is reported",
			curve:     "curve1337",
			tc:        vectorCase(1, nil, curvePoint, "valid"),
			wantError: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeVector(t, vectorGroup(c.curve, c.tc))
			got := checkVectorFile(path)
			if c.wantError && got == 0 {
				t.Error("checkVectorFile reported no error")
			}
			if !c.wantError && got != 0 {
				t.Errorf("checkVectorFile reported %d errors, want 0", got)
			}
		})
	}
}

// TestCheckVectorFileCountsEachProblem makes sure a failing file reports one
// error per offending test rather than stopping at the first.
func TestCheckVectorFileCountsEachProblem(t *testing.T) {
	const (
		twistPoint = "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733"
		curvePoint = "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829"
	)
	path := writeVector(t, vectorGroup("curve25519",
		vectorCase(1, []string{"Twist"}, twistPoint, "valid"),      // twist but not acceptable
		vectorCase(2, nil, twistPoint, "acceptable"),               // twist missing flag
		vectorCase(3, []string{"Twist"}, curvePoint, "acceptable"), // curve point flagged twist
		vectorCase(4, []string{"Normal"}, curvePoint, "valid"),     // consistent
	))
	if got := checkVectorFile(path); got != 3 {
		t.Errorf("checkVectorFile = %d errors, want 3", got)
	}
}

// --- fixture helpers ---

func newP255() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}

func newP448() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 448)
	p.Sub(p, new(big.Int).Lsh(big.NewInt(1), 224))
	return p.Sub(p, big.NewInt(1))
}

// hexLE encodes v as a little-endian byte string of length n.
func hexLE(v uint64, n int) string {
	return hexLEInt(new(big.Int).SetUint64(v), n)
}

// hexLEInt encodes v as a little-endian byte string of length n.
func hexLEInt(v *big.Int, n int) string {
	be := v.FillBytes(make([]byte, n))
	slices.Reverse(be)
	return hex.EncodeToString(be)
}

func vectorCase(tcID int, flags []string, public any, result string) map[string]any {
	if flags == nil {
		flags = []string{}
	}
	return map[string]any{
		"tcId":   tcID,
		"flags":  flags,
		"public": public,
		"result": result,
	}
}

func vectorGroup(curve string, tests ...map[string]any) map[string]any {
	return map[string]any{
		"curve": curve,
		"tests": tests,
	}
}

func writeVector(t *testing.T, groups ...map[string]any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"testGroups": groups})
	if err != nil {
		t.Fatalf("marshaling fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "vectors.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}
	return path
}

func mustJSON(t *testing.T, s string) []byte {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshaling %q: %v", s, err)
	}
	return data
}
