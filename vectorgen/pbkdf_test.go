//go:build go1.27

package vectorgen_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

// pbkdfVectorFile builds a schema-valid PBKDF2 vector file with the given
// algorithm and raw test objects.
func pbkdfVectorFile(algorithm string, tests ...string) []byte {
	return []byte(fmt.Sprintf(`{
  "algorithm": %q,
  "schema": "pbkdf_test_schema.json",
  "numberOfTests": %d,
  "header": ["test"],
  "notes": {},
  "testGroups": [
    {
      "type": "PbkdfTest",
      "source": {"name": "test", "version": "1"},
      "tests": [%s]
    }
  ]
}`, algorithm, len(tests), strings.Join(tests, ",")))
}

// pbkdfTest builds one test object. Fields are rendered verbatim so callers
// can pass malformed JSON values where useful.
func pbkdfTest(tcID int, password, salt string, iter, dkLen int, dk, result string) string {
	return fmt.Sprintf(`{
  "tcId": %d,
  "comment": "test",
  "flags": [],
  "password": %q,
  "salt": %q,
  "iterationCount": %d,
  "dkLen": %d,
  "dk": %q,
  "result": %q
}`, tcID, password, salt, iter, dkLen, dk, result)
}

func findRecord(t *testing.T, sum vectorgen.PBKDFSummary, tcID int) vectorgen.PBKDFRecord {
	t.Helper()
	for _, rec := range sum.Records {
		if rec.TcID == tcID {
			return rec
		}
	}
	t.Fatalf("no record for tcId %d (records: %+v)", tcID, sum.Records)
	return vectorgen.PBKDFRecord{}
}

// TestVerifyPBKDFFamilies checks that each HMAC family present in the corpus
// is re-derived correctly. The expected dk values were computed independently
// (Python's hashlib.pbkdf2_hmac) rather than with the code under test.
func TestVerifyPBKDFFamilies(t *testing.T) {
	// password "password", salt "salt", 1000 iterations, 16-byte output.
	cases := []struct{ algorithm, dk string }{
		{"PBKDF2-HMACSHA1", "6e88be8bad7eae9d9e10aa061224034f"},
		{"PBKDF2-HMACSHA224", "d3bcf320fd918908eafcaa460faf40e2"},
		{"PBKDF2-HMACSHA256", "632c2812e46d4604102ba7618e9d6d7d"},
		{"PBKDF2-HMACSHA384", "3bd37e2236941d4a77b1b5b714c6f913"},
		{"PBKDF2-HMACSHA512", "afe6c5530785b6cc6b1c6453384731bd"},
	}
	for _, tc := range cases {
		t.Run(tc.algorithm, func(t *testing.T) {
			data := pbkdfVectorFile(tc.algorithm,
				pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, tc.dk, "valid"))
			sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
			if !sum.OK() || sum.Verified != 1 {
				t.Fatalf("summary = %+v, want one verified record", sum)
			}
			if rec := findRecord(t, sum, 1); rec.Outcome != vectorgen.PBKDFVerified {
				t.Fatalf("outcome = %q (%s), want verified", rec.Outcome, rec.Detail)
			}
		})
	}
}

// TestVerifyPBKDFRawPasswordBytes checks that non-UTF-8 password bytes and an
// empty password are used exactly as encoded, not repaired or reinterpreted.
func TestVerifyPBKDFRawPasswordBytes(t *testing.T) {
	cases := []struct {
		name           string
		password, salt string
		iter, dkLen    int
		dk             string
	}{
		{
			name:     "non-utf8",
			password: "ff00fe80",
			salt:     "0102",
			iter:     3,
			dkLen:    17,
			dk:       "f21afa4fe418db9a1313cf7debad5b1b1f",
		},
		{
			name:     "empty password",
			password: "",
			salt:     "1a71e2118c9fbcc9",
			iter:     4096,
			dkLen:    32,
			dk:       "3e513d89ea5ad303f17cbf7cbdea54a940f0f5811844dfa875a55a8241d2f8df",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := pbkdfVectorFile("PBKDF2-HMACSHA256",
				pbkdfTest(1, tc.password, tc.salt, tc.iter, tc.dkLen, tc.dk, "valid"))
			before := bytes.Clone(data)
			sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
			if !sum.OK() || sum.Verified != 1 {
				t.Fatalf("summary = %+v, want verified; detail = %s",
					sum, findRecord(t, sum, 1).Detail)
			}
			if !bytes.Equal(data, before) {
				t.Fatal("VerifyPBKDF modified the input bytes")
			}
		})
	}
}

// TestVerifyPBKDFMismatch checks that an incorrect expected dk is reported as
// a failure rather than a pass, and that the input is not rewritten.
func TestVerifyPBKDFMismatch(t *testing.T) {
	good := "632c2812e46d4604102ba7618e9d6d7d"
	bad := "632c2812e46d4604102ba7618e9d6d7e"
	data := pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, bad, "valid"),
		pbkdfTest(2, "70617373776f7264", "73616c74", 1000, 16, good, "valid"))
	before := bytes.Clone(data)

	sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
	if sum.OK() || sum.Failed != 1 || sum.Verified != 1 {
		t.Fatalf("summary = %+v, want exactly one failure and one verified", sum)
	}
	if rec := findRecord(t, sum, 1); rec.Outcome != vectorgen.PBKDFMismatch {
		t.Fatalf("tcId 1 outcome = %q (%s), want mismatch", rec.Outcome, rec.Detail)
	}
	if !bytes.Equal(data, before) {
		t.Fatal("VerifyPBKDF modified the input bytes")
	}
}

// TestVerifyPBKDFParameterPolicy checks the distinction between derivable and
// non-derivable parameters and how each interacts with the declared result.
//
// A test declaring illegal parameters is expected to be rejected; that
// rejection is evidence and does not fail the run. But a declaration that
// disagrees with the parameters' derivability contradicts the vector.
func TestVerifyPBKDFParameterPolicy(t *testing.T) {
	// A legal derivation, used where we want the "invalid" path to trip.
	const good = "632c2812e46d4604102ba7618e9d6d7d"
	cases := []struct {
		name string
		test string
		want vectorgen.PBKDFOutcome
	}{
		{
			name: "invalid with zero iterations",
			test: pbkdfTest(1, "70617373776f7264", "73616c74", 0, 16, "", "invalid"),
			want: vectorgen.PBKDFRejected,
		},
		{
			name: "invalid with zero dkLen",
			test: pbkdfTest(2, "70617373776f7264", "73616c74", 1000, 0, "", "invalid"),
			want: vectorgen.PBKDFRejected,
		},
		{
			name: "acceptable with negative iterations",
			test: pbkdfTest(3, "70617373776f7264", "73616c74", -1, 16, "", "acceptable"),
			want: vectorgen.PBKDFRejected,
		},
		{
			name: "valid despite zero iterations",
			test: pbkdfTest(4, "70617373776f7264", "73616c74", 0, 16, good, "valid"),
			want: vectorgen.PBKDFUnexpectedRejection,
		},
		{
			name: "invalid despite legal parameters",
			test: pbkdfTest(5, "70617373776f7264", "73616c74", 1000, 16, good, "invalid"),
			want: vectorgen.PBKDFUnexpectedAcceptance,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := pbkdfVectorFile("PBKDF2-HMACSHA256", tc.test)
			sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
			rec := sum.Records[0]
			if rec.Outcome != tc.want {
				t.Fatalf("outcome = %q (%s), want %q", rec.Outcome, rec.Detail, tc.want)
			}
			switch tc.want {
			case vectorgen.PBKDFRejected:
				if rec.Detail == "" {
					t.Fatal("rejection record has no evidence in Detail")
				}
				if !sum.OK() || sum.Rejected != 1 {
					t.Fatalf("summary = %+v, want rejection to count as evidence", sum)
				}
			default:
				if sum.OK() {
					t.Fatalf("summary = %+v, contradictory record must not be OK", sum)
				}
			}
		})
	}
}

// TestVerifyPBKDFUnsupported checks that unknown algorithms and test group
// types are reported distinctly and never as verified.
func TestVerifyPBKDFUnsupported(t *testing.T) {
	t.Run("algorithm", func(t *testing.T) {
		data := pbkdfVectorFile("PBKDF2-HMACMD5",
			pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "", "valid"))
		sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
		rec := findRecord(t, sum, 1)
		if rec.Outcome != vectorgen.PBKDFUnsupported || sum.Unsupported != 1 || sum.OK() {
			t.Fatalf("summary = %+v, outcome = %q, want unsupported and not OK", sum, rec.Outcome)
		}
	})

	t.Run("group type", func(t *testing.T) {
		data := []byte(`{
  "algorithm": "PBKDF2-HMACSHA256",
  "schema": "pbkdf_test_schema.json",
  "numberOfTests": 1,
  "header": [],
  "notes": {},
  "testGroups": [{"type": "OtherTest", "source": {"name": "t", "version": "1"},
    "tests": [` + pbkdfTest(1, "00", "00", 1, 16, "", "valid") + `]}]
}`)
		sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
		if rec := findRecord(t, sum, 1); rec.Outcome != vectorgen.PBKDFUnsupported {
			t.Fatalf("outcome = %q (%s), want unsupported", rec.Outcome, rec.Detail)
		}
	})
}

// TestVerifyPBKDFCostBounds checks that cost limits stop work before it is
// performed, that the record is traced, and that it never counts as verified.
func TestVerifyPBKDFCostBounds(t *testing.T) {
	good := "632c2812e46d4604102ba7618e9d6d7d"
	data := pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, good, "valid"),
		pbkdfTest(2, "70617373776f7264", "73616c74", 1000, 16, good, "valid"))

	t.Run("iteration limit", func(t *testing.T) {
		sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{MaxIterations: 999})
		if sum.CostExceeded != 2 || sum.Verified != 0 || sum.OK() {
			t.Fatalf("summary = %+v, want both records cost-exceeded", sum)
		}
		for _, rec := range sum.Records {
			if rec.Outcome != vectorgen.PBKDFCostExceeded || !strings.Contains(rec.Detail, "iterationCount") {
				t.Fatalf("record = %+v, want traced iteration limit", rec)
			}
		}
	})

	t.Run("file work budget", func(t *testing.T) {
		// Each record needs 1000 HMAC blocks (16-byte dk, one SHA-256 block),
		// so a 1500-block budget permits the first record only.
		sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{MaxWork: 1500})
		if sum.Verified != 1 || sum.CostExceeded != 1 || sum.OK() {
			t.Fatalf("summary = %+v, want one verified and one cost-exceeded", sum)
		}
		if rec := findRecord(t, sum, 2); rec.Outcome != vectorgen.PBKDFCostExceeded {
			t.Fatalf("tcId 2 outcome = %q (%s), want cost-exceeded", rec.Outcome, rec.Detail)
		}
	})

	t.Run("dkLen limit", func(t *testing.T) {
		sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{MaxDKLen: 8})
		if sum.CostExceeded != 2 || sum.OK() {
			t.Fatalf("summary = %+v, want both cost-exceeded", sum)
		}
	})
}

// TestVerifyPBKDFMalformed checks that missing fields and bad hex are reported
// as malformed instead of being silently skipped or treated as passes.
func TestVerifyPBKDFMalformed(t *testing.T) {
	data := pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "zz", "73616c74", 1000, 16, "", "valid"),
		pbkdfTest(2, "70617373776f7264", "73616c74", 1000, 16, "", "bogus"),
		`{"tcId": 3, "password": "00", "iterationCount": 1, "dkLen": 16, "dk": "", "result": "valid"}`)
	sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
	if sum.Failed != 3 || sum.OK() {
		t.Fatalf("summary = %+v, want three malformed failures", sum)
	}
	for _, tcID := range []int{1, 2, 3} {
		if rec := findRecord(t, sum, tcID); rec.Outcome != vectorgen.PBKDFMalformed {
			t.Fatalf("tcId %d outcome = %q (%s), want malformed", tcID, rec.Outcome, rec.Detail)
		}
	}
}

// TestVerifyPBKDFNoTests checks that a PBKDF2 file with no vectors is not
// reported as vacuously successful.
func TestVerifyPBKDFNoTests(t *testing.T) {
	data := pbkdfVectorFile("PBKDF2-HMACSHA256")
	sum := vectorgen.VerifyPBKDF(data, "test.json", vectorgen.PBKDFOptions{})
	if sum.OK() || sum.NotChecked != 1 {
		t.Fatalf("summary = %+v, want a not-checked record", sum)
	}
}

// TestLintPBKDFAggregates checks the directory-level entry point: every
// PBKDF2 record is aggregated, non-PBKDF files are excluded, the structural
// verdict is still available independently, and overall success requires every
// record to produce its required evidence.
func TestLintPBKDFAggregates(t *testing.T) {
	dir := t.TempDir()

	sha1Valid := "6e88be8bad7eae9d9e10aa061224034f"
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// First file: one verified, one intentional rejection.
	write("a.json", pbkdfVectorFile("PBKDF2-HMACSHA1",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, sha1Valid, "valid"),
		pbkdfTest(2, "70617373776f7264", "73616c74", 0, 16, "", "invalid")))
	// Second file: one verified.
	write("b.json", pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "632c2812e46d4604102ba7618e9d6d7d", "valid")))
	// A non-PBKDF file must not enter the PBKDF summary.
	write("c.json", []byte(`{"algorithm": "HMACSHA256"}`))

	results, err := vectorgen.Lint(vectorgen.LintOptions{
		VectorDirs:   []string{dir},
		RecheckPBKDF: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Structural results are independent of rechecking. c.json declares no
	// schema.
	if results.Total != 3 || results.NoSchema != 1 || results.Valid != 2 {
		t.Fatalf("structural results = %+v, want Total 3, Valid 2, NoSchema 1", results)
	}
	if results.PBKDF.Files != 2 {
		t.Fatalf("PBKDF files = %d, want 2", results.PBKDF.Files)
	}
	if results.PBKDF.Verified != 2 || results.PBKDF.Rejected != 1 || results.PBKDF.Failed != 0 {
		t.Fatalf("PBKDF summary = %+v, want 2 verified, 1 rejected, 0 failed", results.PBKDF)
	}
	if !results.PBKDF.OK() {
		t.Fatalf("PBKDF summary = %+v, want OK", results.PBKDF)
	}
	if len(results.PBKDF.Records) != 3 {
		t.Fatalf("PBKDF records = %d, want 3", len(results.PBKDF.Records))
	}
}

// TestLintPBKDFFailurePropagation checks that a single bad record reaches the
// directory-level summary (other records are still counted), and that the
// structural verdict alone can still be read when rechecking is off.
func TestLintPBKDFFailurePropagation(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("good.json", pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "632c2812e46d4604102ba7618e9d6d7d", "valid")))
	write("bad.json", pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "632c2812e46d4604102ba7618e9d6d7e", "valid")))

	rechecked, err := vectorgen.Lint(vectorgen.LintOptions{VectorDirs: []string{dir}, RecheckPBKDF: true})
	if err != nil {
		t.Fatal(err)
	}
	if rechecked.PBKDF.OK() || rechecked.PBKDF.Failed != 1 || rechecked.PBKDF.Verified != 1 {
		t.Fatalf("PBKDF summary = %+v, want 1 verified and 1 failure", rechecked.PBKDF)
	}

	structural, err := vectorgen.Lint(vectorgen.LintOptions{VectorDirs: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if structural.Valid != 2 || structural.Invalid != 0 {
		t.Fatalf("structural results = %+v, want both files structurally valid", structural)
	}
	if structural.PBKDF.Files != 0 || len(structural.PBKDF.Records) != 0 {
		t.Fatalf("PBKDF summary = %+v, want zero when rechecking is off", structural.PBKDF)
	}
}

// TestLintPBKDFSkipsStructurallyInvalid checks that a PBKDF2 file that fails
// structural validation is not interpreted, and is reported as not-checked
// rather than silently passing.
func TestLintPBKDFSkipsStructurallyInvalid(t *testing.T) {
	dir := t.TempDir()
	// Duplicate tcIds make the file structurally invalid.
	data := pbkdfVectorFile("PBKDF2-HMACSHA256",
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "632c2812e46d4604102ba7618e9d6d7d", "valid"),
		pbkdfTest(1, "70617373776f7264", "73616c74", 1000, 16, "632c2812e46d4604102ba7618e9d6d7d", "valid"))
	if err := os.WriteFile(filepath.Join(dir, "dup.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	results, err := vectorgen.Lint(vectorgen.LintOptions{VectorDirs: []string{dir}, RecheckPBKDF: true})
	if err != nil {
		t.Fatal(err)
	}
	if results.Invalid != 1 {
		t.Fatalf("structural results = %+v, want one invalid file", results)
	}
	if results.PBKDF.OK() || results.PBKDF.NotChecked != 1 || results.PBKDF.Verified != 0 {
		t.Fatalf("PBKDF summary = %+v, want one not-checked record", results.PBKDF)
	}
	if rec := results.PBKDF.Records[0]; rec.TcID != -1 || !strings.Contains(rec.Detail, "structural") {
		t.Fatalf("record = %+v, want file-level not-checked record", rec)
	}
}

// TestIsPBKDFVector checks detection of PBKDF2 documents.
func TestIsPBKDFVector(t *testing.T) {
	cases := []struct {
		name string
		data string
		want bool
	}{
		{"schema", `{"schema": "pbkdf_test_schema.json"}`, true},
		{"algorithm", `{"algorithm": "PBKDF2-HMACSHA256"}`, true},
		{"other schema", `{"schema": "hmac_test_schema_v1.json"}`, false},
		{"garbage", `{`, false},
	}
	for _, tc := range cases {
		if got := vectorgen.IsPBKDFVector([]byte(tc.data)); got != tc.want {
			t.Errorf("%s: IsPBKDFVector = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestVerifyPBKDFCorpusFiles runs re-derivation over the checked-in corpus
// files other than the SHA-1 one, which contains a deliberately expensive
// 16.7M-iteration vector. This catches drift between the corpus and the
// checker using real data, with a bounded runtime.
func TestVerifyPBKDFCorpusFiles(t *testing.T) {
	files := []string{
		"pbkdf2_hmacsha224_test.json",
		"pbkdf2_hmacsha256_test.json",
		"pbkdf2_hmacsha384_test.json",
		"pbkdf2_hmacsha512_test.json",
	}
	for _, name := range files {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "testvectors_v1", name))
			if err != nil {
				t.Skipf("corpus file unavailable: %v", err)
			}
			sum := vectorgen.VerifyPBKDF(data, name, vectorgen.PBKDFOptions{})
			if !sum.OK() {
				t.Fatalf("summary = %+v, want OK", sum)
			}
			if sum.Files != 1 || len(sum.Records) == 0 || sum.Verified != len(sum.Records) {
				t.Fatalf("summary = %+v, unexpected record counts", sum)
			}
			for _, rec := range sum.Records {
				if rec.Outcome != vectorgen.PBKDFVerified {
					t.Errorf("tcId %d: outcome = %q (%s)", rec.TcID, rec.Outcome, rec.Detail)
				}
			}
		})
	}
}
