//go:build go1.27

package vectorgen_test

// Tests in this file protect the ECDSA security regression corpus against
// source regeneration: a sample's verdict must remain tied to its message,
// signature, public key, and hash, and its flags must keep pointing at the
// notes that explain the attack. The source replacement contract is the tool
// under test: Replace swaps one group identified by source name/version and
// renumbers every tcId in the file.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"hash"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/c2sp/wycheproof"
	"github.com/c2sp/wycheproof/vectorgen"
)

// ecdsaAttackBugTypes lists the note bug types that mark a sample as
// exercising a defect. A signature the corpus calls valid must never carry
// one of these; if it did, the expected result and the vulnerability note
// would contradict each other.
var ecdsaAttackBugTypes = map[string]bool{
	"AUTH_BYPASS":            true,
	"BER_ENCODING":           true,
	"CAN_OF_WORMS":           true,
	"MISSING_STEP":           true,
	"SIGNATURE_MALLEABILITY": true,
}

// ecdsaNote is the subset of a top-level notes entry the tests rely on.
type ecdsaNote struct {
	BugType     string `json:"bugType"`
	Description string `json:"description"`
}

type ecdsaSource struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ecdsaSample struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Msg     string   `json:"msg"`
	Sig     string   `json:"sig"`
	Result  string   `json:"result"`
}

type ecdsaGroup struct {
	Type         string        `json:"type"`
	Source       ecdsaSource   `json:"source"`
	PublicKeyDer string        `json:"publicKeyDer"`
	Sha          string        `json:"sha"`
	Tests        []ecdsaSample `json:"tests"`
}

type ecdsaVector struct {
	Algorithm     string               `json:"algorithm"`
	Schema        string               `json:"schema"`
	Header        []string             `json:"header"`
	Notes         map[string]ecdsaNote `json:"notes"`
	NumberOfTests int                  `json:"numberOfTests"`
	TestGroups    []ecdsaGroup         `json:"testGroups"`
}

// ecdsaIdentity is a sample's cryptographic identity: the public key, hash,
// message, and signature. It deliberately excludes tcId, source, and comment,
// which the source replacement contract is allowed to rewrite.
type ecdsaIdentity struct {
	PublicKeyDer string
	Sha          string
	Msg          string
	Sig          string
}

func (g ecdsaGroup) identity(tc ecdsaSample) ecdsaIdentity {
	return ecdsaIdentity{PublicKeyDer: g.PublicKeyDer, Sha: g.Sha, Msg: tc.Msg, Sig: tc.Sig}
}

func ecdsaReadVector(t *testing.T, name string) ([]byte, ecdsaVector) {
	t.Helper()
	data, err := fs.ReadFile(wycheproof.TestVectors, name)
	if err != nil {
		t.Fatalf("reading embedded %s: %v", name, err)
	}
	return data, ecdsaParseVector(t, data)
}

func ecdsaParseVector(t *testing.T, data []byte) ecdsaVector {
	t.Helper()
	var v ecdsaVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parsing vector: %v", err)
	}
	return v
}

// ecdsaRawGroups returns the testGroups array as raw values so that groups
// untouched by a replacement can be compared byte-for-byte.
func ecdsaRawGroups(t *testing.T, data []byte) []jsontext.Value {
	t.Helper()
	var holder struct {
		TestGroups []jsontext.Value `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &holder); err != nil {
		t.Fatalf("parsing raw testGroups: %v", err)
	}
	return holder.TestGroups
}

func ecdsaCompact(t *testing.T, raw jsontext.Value) []byte {
	t.Helper()
	v := raw.Clone()
	if err := v.Compact(); err != nil {
		t.Fatalf("compacting raw JSON: %v", err)
	}
	return v
}

// ecdsaRawNotes returns the top-level notes value verbatim so a replacement
// can be checked for leaving every vulnerability explanation untouched.
func ecdsaRawNotes(t *testing.T, data []byte) []byte {
	t.Helper()
	var holder struct {
		Notes jsontext.Value `json:"notes"`
	}
	if err := json.Unmarshal(data, &holder); err != nil {
		t.Fatalf("parsing raw notes: %v", err)
	}
	return ecdsaCompact(t, holder.Notes)
}

func ecdsaGroupIndices(v ecdsaVector, filter vectorgen.SourceFilter) []int {
	var out []int
	for i, g := range v.TestGroups {
		if g.Source.Name != filter.Name {
			continue
		}
		if filter.Version != "" && g.Source.Version != filter.Version {
			continue
		}
		out = append(out, i)
	}
	return out
}

func ecdsaGroupIndex(t *testing.T, v ecdsaVector, source string) int {
	t.Helper()
	idx := ecdsaGroupIndices(v, vectorgen.ParseSourceFilter(source))
	if len(idx) != 1 {
		t.Fatalf("source %q matched %d groups, want exactly 1", source, len(idx))
	}
	return idx[0]
}

func ecdsaGroupTypeForSchema(schema string) (string, bool) {
	switch schema {
	case "ecdsa_verify_schema_v1.json":
		return "EcdsaVerify", true
	case "ecdsa_p1363_verify_schema_v1.json":
		return "EcdsaP1363Verify", true
	case "ecdsa_bitcoin_verify_schema.json":
		return "EcdsaBitcoinVerify", true
	}
	return "", false
}

// ecdsaSamplesByIdentity maps identity to sample within one file, failing on
// collisions: when two tests share a key, hash, message and signature, no
// tcId reassignment can tell them apart.
func ecdsaSamplesByIdentity(t *testing.T, label string, v ecdsaVector) map[ecdsaIdentity]ecdsaSample {
	t.Helper()
	out := make(map[ecdsaIdentity]ecdsaSample)
	for gi, g := range v.TestGroups {
		for _, tc := range g.Tests {
			id := g.identity(tc)
			if prev, ok := out[id]; ok {
				t.Fatalf("%s: group %d tcId %d shares message, signature, key and hash with tcId %d", label, gi, tc.TcID, prev.TcID)
			}
			out[id] = tc
		}
	}
	return out
}

func ecdsaSamplesByTcID(t *testing.T, v ecdsaVector) map[int]ecdsaIdentity {
	t.Helper()
	out := make(map[int]ecdsaIdentity)
	for _, g := range v.TestGroups {
		for _, tc := range g.Tests {
			if prev, ok := out[tc.TcID]; ok {
				t.Fatalf("duplicate tcId %d (first at %s)", tc.TcID, prev.Msg)
			}
			out[tc.TcID] = g.identity(tc)
		}
	}
	return out
}

// ecdsaSampleEqual reports whether two samples agree on everything the
// source replacement contract must preserve: tcId, verdict, comment, flags and
// the signed bytes.
func ecdsaSampleEqual(a, b ecdsaSample) bool {
	return a.TcID == b.TcID &&
		a.Result == b.Result &&
		a.Comment == b.Comment &&
		a.Msg == b.Msg &&
		a.Sig == b.Sig &&
		slices.Equal(a.Flags, b.Flags)
}

// ecdsaSampleContentEqual ignores tcId, which a shrinking replacement is
// expected to change.
func ecdsaSampleContentEqual(a, b ecdsaSample) bool {
	a.TcID, b.TcID = 0, 0
	return ecdsaSampleEqual(a, b)
}

func ecdsaAssertDenseTcIDs(t *testing.T, v ecdsaVector) {
	t.Helper()
	next := 1
	for gi, g := range v.TestGroups {
		for _, tc := range g.Tests {
			if tc.TcID != next {
				t.Errorf("group %d holds tcId %d where dense numbering expects %d", gi, tc.TcID, next)
			}
			next++
		}
	}
}

// TestECDSACorpusResultNotesContract checks, in every ECDSA vector file in the
// repository, that a sample's expected result and its flags agree, that every
// flag resolves to a vulnerability note, and that a sample's identity is
// unique. These are the links a source regeneration must not break.
func TestECDSACorpusResultNotesContract(t *testing.T) {
	entries, err := fs.ReadDir(wycheproof.TestVectors, ".")
	if err != nil {
		t.Fatalf("listing embedded vectors: %v", err)
	}

	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "ecdsa_") || !strings.HasSuffix(name, "_test.json") {
			continue
		}
		files++
		t.Run(name, func(t *testing.T) {
			_, v := ecdsaReadVector(t, name)
			ecdsaAssertContract(t, name, v)
		})
	}
	if files == 0 {
		t.Fatal("no ECDSA vector files found in embedded testvectors_v1")
	}
}

func ecdsaAssertContract(t *testing.T, label string, v ecdsaVector) {
	t.Helper()
	for _, problem := range ecdsaContractProblems(v) {
		t.Errorf("%s: %s", label, problem)
	}
}

// ecdsaContractProblems reports every way v breaks the result/flags/notes
// contract. It is pure so that callers can assert on the messages directly.
func ecdsaContractProblems(v ecdsaVector) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if wantType, known := ecdsaGroupTypeForSchema(v.Schema); known {
		for gi, g := range v.TestGroups {
			if g.Type != wantType {
				add("group %d type %q, schema %q requires %q", gi, g.Type, v.Schema, wantType)
			}
		}
	}

	used := map[string]bool{}
	total := 0
	seen := map[ecdsaIdentity]ecdsaSample{}
	for gi, g := range v.TestGroups {
		for _, tc := range g.Tests {
			total++

			id := g.identity(tc)
			if prev, ok := seen[id]; ok {
				add("group %d tcId %d has the same key, hash, message and signature as tcId %d", gi, tc.TcID, prev.TcID)
			}
			seen[id] = tc

			if len(tc.Flags) == 0 {
				add("group %d tcId %d (%s) has no flags, so its verdict is not explained by any note", gi, tc.TcID, tc.Result)
			}

			hasNonBasic := false
			for _, flag := range tc.Flags {
				used[flag] = true
				note, ok := v.Notes[flag]
				if !ok {
					add("group %d tcId %d: flag %q has no notes entry", gi, tc.TcID, flag)
					continue
				}
				if note.BugType == "" || note.Description == "" {
					add("notes[%q] must carry a bugType and description", flag)
				}
				if note.BugType != "BASIC" {
					hasNonBasic = true
				}
				if tc.Result == "valid" && ecdsaAttackBugTypes[note.BugType] {
					add("group %d tcId %d is valid but carries attack flag %q (bugType %s)", gi, tc.TcID, flag, note.BugType)
				}
			}

			switch tc.Result {
			case "valid":
			case "invalid", "acceptable":
				if !hasNonBasic {
					add("group %d tcId %d is %q but its flags only describe basic positive tests", gi, tc.TcID, tc.Result)
				}
			default:
				add("group %d tcId %d has result %q, want valid, invalid or acceptable", gi, tc.TcID, tc.Result)
			}
		}
	}

	if total != v.NumberOfTests {
		add("numberOfTests is %d but the file holds %d samples", v.NumberOfTests, total)
	}
	for _, name := range slices.Sorted(maps.Keys(v.Notes)) {
		if !used[name] {
			add("notes[%q] describes a flag that no sample uses", name)
		}
	}
	return problems
}

// TestECDSACorpusExpectedResultsMatchVerification independently confirms that
// each sample's expected result is what the signature, key, hash, and message
// actually say. Only curves and hashes implemented by crypto/ecdsa are
// covered; the remaining files are still checked for internal consistency by
// TestECDSACorpusResultNotesContract.
func TestECDSACorpusExpectedResultsMatchVerification(t *testing.T) {
	for _, name := range []string{
		"ecdsa_secp256r1_sha256_test.json",
		"ecdsa_secp256r1_sha256_p1363_test.json",
		"ecdsa_secp384r1_sha384_test.json",
		"ecdsa_secp521r1_sha512_test.json",
	} {
		t.Run(name, func(t *testing.T) {
			_, v := ecdsaReadVector(t, name)
			ecdsaAssertVerification(t, name, v)
		})
	}
}

func ecdsaAssertVerification(t *testing.T, label string, v ecdsaVector) {
	t.Helper()
	p1363 := v.Schema == "ecdsa_p1363_verify_schema_v1.json"
	for gi, g := range v.TestGroups {
		pub, err := x509.ParsePKIXPublicKey(ecdsaHex(t, g.PublicKeyDer))
		if err != nil {
			t.Fatalf("%s: group %d (%s): parsing public key: %v", label, gi, g.Source.Name, err)
		}
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("%s: group %d (%s): public key is %T, not ECDSA", label, gi, g.Source.Name, pub)
		}
		for _, tc := range g.Tests {
			digest := ecdsaDigest(t, g.Sha, ecdsaHex(t, tc.Msg))
			got := ecdsaVerify(key, p1363, digest, ecdsaHex(t, tc.Sig))
			if want := tc.Result == "valid"; got != want {
				t.Errorf("%s: group %d (%s) tcId %d: result %q but cryptographic verification returned %t (flags %v, sig %s)",
					label, gi, g.Source.Name, tc.TcID, tc.Result, got, tc.Flags, tc.Sig)
			}
		}
	}
}

func ecdsaVerify(key *ecdsa.PublicKey, p1363 bool, digest, sig []byte) bool {
	if !p1363 {
		return ecdsa.VerifyASN1(key, digest, sig)
	}
	size := (key.Params().BitSize + 7) / 8
	if len(sig) != 2*size {
		return false
	}
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	return ecdsa.Verify(key, digest, r, s)
}

func ecdsaDigest(t *testing.T, name string, msg []byte) []byte {
	t.Helper()
	var h hash.Hash
	switch name {
	case "SHA-256":
		h = sha256.New()
	case "SHA-384":
		h = sha512.New384()
	case "SHA-512":
		h = sha512.New()
	default:
		t.Fatalf("unsupported hash %q", name)
	}
	h.Write(msg)
	return h.Sum(nil)
}

func ecdsaHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding hex %q: %v", s, err)
	}
	return b
}

// ecdsaReplace runs the source replacement contract on a temporary copy of
// before and returns the resulting file.
func ecdsaReplace(t *testing.T, before []byte, source string, env vectorgen.AddEnvelope) []byte {
	t.Helper()
	target := filepath.Join(t.TempDir(), "vector.json")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vectorgen.Replace(target, env, vectorgen.ParseSourceFilter(source), vectorgen.Options{}); err != nil {
		t.Fatalf("Replace(%s): %v", source, err)
	}
	out, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ecdsaReplacementEnvelope builds the regeneration envelope for one group:
// identical fields and samples, only the source version is bumped. Samples
// lose their tcId because Replace assigns numbering.
func ecdsaReplacementEnvelope(t *testing.T, raw jsontext.Value, newVersion string) vectorgen.AddEnvelope {
	t.Helper()
	var group vectorgen.RawObject
	if err := json.Unmarshal(raw, &group); err != nil {
		t.Fatalf("parsing group: %v", err)
	}

	var template vectorgen.RawObject
	var tests []jsontext.Value
	for _, member := range group {
		switch member.Name {
		case "tests":
			if err := json.Unmarshal(member.Value, &tests); err != nil {
				t.Fatalf("parsing tests: %v", err)
			}
		case "source":
			var src ecdsaSource
			if err := json.Unmarshal(member.Value, &src); err != nil {
				t.Fatalf("parsing source: %v", err)
			}
			src.Version = newVersion
			encoded, err := json.Marshal(src)
			if err != nil {
				t.Fatal(err)
			}
			template = append(template, vectorgen.ObjectMember[jsontext.Value]{Name: "source", Value: encoded})
		default:
			template = append(template, member)
		}
	}
	if len(tests) == 0 {
		t.Fatal("group template has no tests")
	}

	stripped := make([]jsontext.Value, len(tests))
	for i, rawTest := range tests {
		var obj vectorgen.RawObject
		if err := json.Unmarshal(rawTest, &obj); err != nil {
			t.Fatalf("parsing test %d: %v", i, err)
		}
		var withoutTcID vectorgen.RawObject
		for _, member := range obj {
			if member.Name != "tcId" {
				withoutTcID = append(withoutTcID, member)
			}
		}
		encoded, err := json.Marshal(&withoutTcID)
		if err != nil {
			t.Fatalf("encoding test %d: %v", i, err)
		}
		stripped[i] = encoded
	}

	tmpl, err := json.Marshal(&template)
	if err != nil {
		t.Fatalf("encoding group template: %v", err)
	}
	return vectorgen.AddEnvelope{GroupTemplate: tmpl, Tests: stripped}
}

// TestECDSASourceReplacementPreservesOtherSources replaces one group with a
// regenerated copy under a new source version. Every other group must keep
// its exact bytes and tcIds, and every sample must keep its verdict, flags,
// and vulnerability-note linkage.
func TestECDSASourceReplacementPreservesOtherSources(t *testing.T) {
	cases := []struct {
		file   string
		source string
	}{
		{"ecdsa_secp256r1_sha256_test.json", "github/davidben/ecdsa-non-minimal-tag@0.1"},
		{"ecdsa_secp256r1_sha256_test.json", "github/davidben/ecdsa-s-pow2@0.1"},
		{"ecdsa_secp256r1_sha256_p1363_test.json", "github/davidben/ecdsa-s-pow2@0.1"},
		{"ecdsa_secp384r1_sha384_test.json", "github/davidben/ecdsa-non-minimal-tag@0.1"},
		{"ecdsa_secp384r1_sha384_test.json", "github/davidben/ecdsa-s-pow2@0.1"},
	}
	const newVersion = "0.2"

	for _, tc := range cases {
		t.Run(tc.file+"/"+tc.source, func(t *testing.T) {
			beforeBytes, before := ecdsaReadVector(t, tc.file)
			beforeRaw := ecdsaRawGroups(t, beforeBytes)
			idx := ecdsaGroupIndex(t, before, tc.source)
			env := ecdsaReplacementEnvelope(t, beforeRaw[idx], newVersion)

			afterBytes := ecdsaReplace(t, beforeBytes, tc.source, env)
			after := ecdsaParseVector(t, afterBytes)

			if after.NumberOfTests != before.NumberOfTests {
				t.Errorf("numberOfTests changed from %d to %d", before.NumberOfTests, after.NumberOfTests)
			}
			if len(after.TestGroups) != len(before.TestGroups) {
				t.Fatalf("group count changed from %d to %d", len(before.TestGroups), len(after.TestGroups))
			}
			if !bytes.Equal(ecdsaRawNotes(t, afterBytes), ecdsaRawNotes(t, beforeBytes)) {
				t.Error("top-level notes changed during replacement")
			}
			if after.Algorithm != before.Algorithm || after.Schema != before.Schema || !slices.Equal(after.Header, before.Header) {
				t.Error("top-level algorithm, schema or header changed during replacement")
			}

			afterRaw := ecdsaRawGroups(t, afterBytes)
			for i := range before.TestGroups {
				if i != idx && !bytes.Equal(ecdsaCompact(t, beforeRaw[i]), ecdsaCompact(t, afterRaw[i])) {
					t.Errorf("group %d (%s@%s) changed while replacing %s",
						i, before.TestGroups[i].Source.Name, before.TestGroups[i].Source.Version, tc.source)
				}
			}

			bg, ag := before.TestGroups[idx], after.TestGroups[idx]
			if ag.Source.Name != bg.Source.Name {
				t.Errorf("replaced group source name changed from %q to %q", bg.Source.Name, ag.Source.Name)
			}
			if ag.Source.Version != newVersion {
				t.Errorf("replaced group source version is %q, want %q", ag.Source.Version, newVersion)
			}
			if len(ag.Tests) != len(bg.Tests) {
				t.Fatalf("replaced group has %d samples, want %d", len(ag.Tests), len(bg.Tests))
			}
			for i := range bg.Tests {
				if !ecdsaSampleEqual(ag.Tests[i], bg.Tests[i]) {
					t.Errorf("replaced group sample %d changed from %+v to %+v", i, bg.Tests[i], ag.Tests[i])
				}
			}

			beforeByID := ecdsaSamplesByIdentity(t, tc.file+" before", before)
			afterByID := ecdsaSamplesByIdentity(t, tc.file+" after", after)
			afterByTcID := ecdsaSamplesByTcID(t, after)
			if len(afterByID) != len(beforeByID) {
				t.Fatalf("sample count changed from %d to %d", len(beforeByID), len(afterByID))
			}
			for id, bs := range beforeByID {
				as, ok := afterByID[id]
				if !ok {
					t.Errorf("sample tcId %d (%s, %v) disappeared during replacement", bs.TcID, bs.Result, bs.Flags)
					continue
				}
				if !ecdsaSampleContentEqual(as, bs) {
					t.Errorf("sample tcId %d changed verdict, comment, message or flags: before %+v, after %+v", bs.TcID, bs, as)
				}
				if as.TcID != bs.TcID {
					t.Errorf("same-size replacement renumbered tcId %d to %d", bs.TcID, as.TcID)
				}
				if got := afterByTcID[as.TcID]; got != id {
					t.Errorf("tcId %d no longer locates the sample it described", as.TcID)
				}
			}

			ecdsaAssertContract(t, tc.file+" after", after)
			ecdsaAssertVerification(t, tc.file+" after", after)
		})
	}
}

// TestECDSASourceShrinkRenumbersAndKeepsSamples regenerates a source with one
// attack sample removed. Replace must renumber densely, drop only that
// sample, and leave every surviving sample's verdict, flags and vulnerability
// note exactly as before at its new tcId.
func TestECDSASourceShrinkRenumbersAndKeepsSamples(t *testing.T) {
	const file = "ecdsa_secp256r1_sha256_test.json"
	const source = "github/davidben/ecdsa-non-minimal-tag@0.1"
	const newVersion = "0.2"

	beforeBytes, before := ecdsaReadVector(t, file)
	beforeRaw := ecdsaRawGroups(t, beforeBytes)
	idx := ecdsaGroupIndex(t, before, source)
	env := ecdsaReplacementEnvelope(t, beforeRaw[idx], newVersion)

	bg := before.TestGroups[idx]
	if len(bg.Tests) < 3 {
		t.Fatalf("source %q has %d samples; the test drops the middle one", source, len(bg.Tests))
	}
	dropped := env.Tests[len(env.Tests)/2]
	env.Tests = slices.Delete(slices.Clone(env.Tests), len(env.Tests)/2, len(env.Tests)/2+1)

	afterBytes := ecdsaReplace(t, beforeBytes, source, env)
	after := ecdsaParseVector(t, afterBytes)

	if want := before.NumberOfTests - 1; after.NumberOfTests != want {
		t.Errorf("numberOfTests is %d, want %d", after.NumberOfTests, want)
	}
	if len(after.TestGroups) != len(before.TestGroups) {
		t.Fatalf("group count changed from %d to %d", len(before.TestGroups), len(after.TestGroups))
	}
	if !bytes.Equal(ecdsaRawNotes(t, afterBytes), ecdsaRawNotes(t, beforeBytes)) {
		t.Error("top-level notes changed during replacement")
	}

	ecdsaAssertDenseTcIDs(t, after)
	ecdsaAssertContract(t, file+" after", after)
	ecdsaAssertVerification(t, file+" after", after)

	afterRaw := ecdsaRawGroups(t, afterBytes)
	for i := 0; i < idx; i++ {
		if !bytes.Equal(ecdsaCompact(t, beforeRaw[i]), ecdsaCompact(t, afterRaw[i])) {
			t.Errorf("group %d before the replaced source changed", i)
		}
	}
	{
		ag := after.TestGroups[idx]
		if len(ag.Tests) != len(bg.Tests)-1 {
			t.Fatalf("replaced group has %d samples, want %d", len(ag.Tests), len(bg.Tests)-1)
		}
		want := slices.Delete(slices.Clone(bg.Tests), len(bg.Tests)/2, len(bg.Tests)/2+1)
		for j := range want {
			if !ecdsaSampleContentEqual(ag.Tests[j], want[j]) {
				t.Errorf("replaced group sample %d changed from %+v to %+v", j, want[j], ag.Tests[j])
			}
		}
	}
	for i := idx + 1; i < len(before.TestGroups); i++ {
		bgAfter, agAfter := before.TestGroups[i], after.TestGroups[i]
		if len(agAfter.Tests) != len(bgAfter.Tests) {
			t.Fatalf("group %d sample count changed from %d to %d", i, len(bgAfter.Tests), len(agAfter.Tests))
		}
		for j := range bgAfter.Tests {
			b, a := bgAfter.Tests[j], agAfter.Tests[j]
			if a.TcID != b.TcID-1 {
				t.Errorf("group %d sample %d tcId %d, want %d after renumbering", i, j, a.TcID, b.TcID-1)
			}
			if !ecdsaSampleContentEqual(a, b) {
				t.Errorf("group %d sample %d changed: before %+v, after %+v", i, j, b, a)
			}
		}
	}
	if want := (ecdsaSource{Name: bg.Source.Name, Version: newVersion}); after.TestGroups[idx].Source != want {
		t.Errorf("replaced group source is %+v, want %+v", after.TestGroups[idx].Source, want)
	}

	beforeByID := ecdsaSamplesByIdentity(t, file+" before", before)
	afterByID := ecdsaSamplesByIdentity(t, file+" after", after)
	afterByTcID := ecdsaSamplesByTcID(t, after)

	var droppedSample ecdsaSample
	if err := json.Unmarshal(dropped, &droppedSample); err != nil {
		t.Fatalf("parsing dropped sample: %v", err)
	}
	droppedID := bg.identity(droppedSample)
	if _, ok := afterByID[droppedID]; ok {
		t.Errorf("dropped sample (message %q) is still present", droppedSample.Msg)
	}

	if want := len(beforeByID) - 1; len(afterByID) != want {
		t.Fatalf("sample count is %d, want %d", len(afterByID), want)
	}
	for id, bs := range beforeByID {
		if id == droppedID {
			continue
		}
		as, ok := afterByID[id]
		if !ok {
			t.Errorf("sample tcId %d (%s, %v) disappeared during regeneration", bs.TcID, bs.Result, bs.Flags)
			continue
		}
		if !ecdsaSampleContentEqual(as, bs) {
			t.Errorf("sample (old tcId %d) changed verdict, comment, message or flags: before %+v, after %+v", bs.TcID, bs, as)
		}
		if got := afterByTcID[as.TcID]; got != id {
			t.Errorf("renumbered tcId %d does not locate the sample it now describes", as.TcID)
		}
	}
}

// TestECDSASourceReplacementRejectsPartialSource guards the other half of the
// contract: a source split across several groups cannot be replaced by a
// single group, because doing so would silently change the rest of that
// source's samples. Replace must refuse the ambiguous filter.
func TestECDSASourceReplacementRejectsPartialSource(t *testing.T) {
	const file = "ecdsa_secp256r1_sha256_test.json"
	const source = "github/davidben/ecdsa-r-s-edge-cases@0.1"

	beforeBytes, before := ecdsaReadVector(t, file)
	indices := ecdsaGroupIndices(before, vectorgen.ParseSourceFilter(source))
	if len(indices) < 2 {
		t.Fatalf("source %q occupies %d groups; the test needs a source split across several groups", source, len(indices))
	}
	beforeRaw := ecdsaRawGroups(t, beforeBytes)
	env := ecdsaReplacementEnvelope(t, beforeRaw[indices[0]], "0.2")

	target := filepath.Join(t.TempDir(), "vector.json")
	if err := os.WriteFile(target, beforeBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	err := vectorgen.Replace(target, env, vectorgen.ParseSourceFilter(source), vectorgen.Options{})
	if err == nil {
		t.Fatal("Replace accepted a source shared by several groups; it would replace only part of the source")
	}
	if !strings.Contains(err.Error(), "matched") {
		t.Errorf("expected an ambiguity error, got: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, beforeBytes) {
		t.Error("vector file changed despite the rejected replacement")
	}
	if _, err := os.Stat(target + ".rej"); err == nil {
		t.Error("rejected replacement left a .rej file")
	}
}
