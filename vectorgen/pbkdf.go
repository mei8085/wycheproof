//go:build go1.27

package vectorgen

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"hash"
	"strings"
)

// PBKDF2 re-derivation is deliberately bounded: a vector file is untrusted
// corpus data, and an attacker parameter (or a typo) must not be able to make
// a lint run derive for hours. The defaults comfortably cover the existing
// corpus (the largest single vector uses 16,777,216 SHA-1 iterations and the
// largest file totals under 18 million HMAC blocks).
const (
	// DefaultPBKDFMaxIterations caps iterationCount for a single re-derivation.
	DefaultPBKDFMaxIterations = 1 << 25
	// DefaultPBKDFMaxWork caps the work (iterationCount multiplied by output
	// blocks) performed for one vector file.
	DefaultPBKDFMaxWork = 1 << 26
	// DefaultPBKDFMaxDKLen caps dkLen for a single re-derivation.
	DefaultPBKDFMaxDKLen = 1 << 20
)

// PBKDFOptions bounds the cost of PBKDF2 re-derivation.
//
// Zero values select the Default* constants above. The bounds are enforced
// before any work is performed; a record that exceeds them is reported as
// PBKDFCostExceeded and is never treated as verified.
type PBKDFOptions struct {
	// MaxIterations is the largest iterationCount a single test may use.
	MaxIterations int
	// MaxWork is the largest amount of work, measured in HMAC invocations of
	// the PRF over short inputs, that a single vector file may consume.
	MaxWork uint64
	// MaxDKLen is the largest derived-key length, in bytes, a single test may
	// request.
	MaxDKLen int
}

func (o PBKDFOptions) withDefaults() PBKDFOptions {
	if o.MaxIterations <= 0 {
		o.MaxIterations = DefaultPBKDFMaxIterations
	}
	if o.MaxWork == 0 {
		o.MaxWork = DefaultPBKDFMaxWork
	}
	if o.MaxDKLen <= 0 {
		o.MaxDKLen = DefaultPBKDFMaxDKLen
	}
	return o
}

// PBKDFOutcome classifies the result of re-deriving one PBKDF2 test vector.
type PBKDFOutcome string

const (
	// PBKDFVerified means the test declares a derived key (result "valid", or
	// "acceptable" with acceptance) and the actual derivation produced exactly
	// the declared bytes.
	PBKDFVerified PBKDFOutcome = "verified"

	// PBKDFRejected means the parameters are not derivable and the test
	// declares an outcome ("invalid", or "acceptable") under which rejection
	// is allowed. The rejection itself is the required evidence, so this is a
	// non-passing-looking outcome that nonetheless satisfies the declaration.
	PBKDFRejected PBKDFOutcome = "rejected"

	// PBKDFMismatch means the parameters are derivable but the derived key
	// differs from the declared dk. This contradicts the declaration.
	PBKDFMismatch PBKDFOutcome = "mismatch"

	// PBKDFUnexpectedRejection means the parameters are not derivable while
	// the test declares "valid". The expectation cannot be met.
	PBKDFUnexpectedRejection PBKDFOutcome = "unexpected-rejection"

	// PBKDFUnexpectedAcceptance means a test declaring "invalid" carries
	// parameters that derivation accepts.
	PBKDFUnexpectedAcceptance PBKDFOutcome = "unexpected-acceptance"

	// PBKDFMalformed means a field could not be decoded or is missing, so no
	// verification was possible.
	PBKDFMalformed PBKDFOutcome = "malformed"

	// PBKDFUnsupported means the algorithm, hash family, or test group type is
	// not supported by this checker.
	PBKDFUnsupported PBKDFOutcome = "unsupported"

	// PBKDFCostExceeded means the record was not executed because it would
	// exceed a configured cost bound.
	PBKDFCostExceeded PBKDFOutcome = "cost-exceeded"

	// PBKDFNotChecked means no verification was attempted, e.g. because the
	// surrounding file failed structural validation or contains no tests.
	PBKDFNotChecked PBKDFOutcome = "not-checked"
)

// PBKDFRecord is the traceable result for a single examined test vector, or
// for a file-level outcome when TcID is -1.
type PBKDFRecord struct {
	Path           string
	TcID           int
	Algorithm      string
	IterationCount int
	DKLen          int
	DeclaredResult string
	Outcome        PBKDFOutcome
	// Detail records why the outcome was reached. For PBKDFRejected it holds
	// the rejection evidence.
	Detail string
}

// PBKDFSummary aggregates PBKDF2 re-derivation results.
//
// Verified and Rejected records both provide the evidence their declaration
// requires. Unsupported, CostExceeded, NotChecked, and Failed records do not,
// so OK reports false when any of them is present.
type PBKDFSummary struct {
	// Files is the number of PBKDF2 vector files in scope.
	Files int
	// Verified is the number of records whose derived key matched the
	// declared dk.
	Verified int
	// Rejected is the number of records whose illegal parameters were rejected
	// consistently with an invalid or acceptable declaration.
	Rejected int
	// Failed is the number of records that contradicted their declaration, or
	// could not be decoded.
	Failed int
	// Unsupported is the number of records using an unsupported algorithm,
	// hash family, or test group type.
	Unsupported int
	// CostExceeded is the number of records not executed due to a cost bound.
	CostExceeded int
	// NotChecked is the number of records for which no verification was
	// attempted.
	NotChecked int
	// Records contains every examined record, in file order, for tracing.
	Records []PBKDFRecord
}

// OK reports whether every examined record produced the evidence its
// declaration requires. A summary with no records is vacuously OK.
func (s PBKDFSummary) OK() bool {
	return s.Failed == 0 && s.Unsupported == 0 && s.CostExceeded == 0 && s.NotChecked == 0
}

func (s *PBKDFSummary) add(rec PBKDFRecord) {
	switch rec.Outcome {
	case PBKDFVerified:
		s.Verified++
	case PBKDFRejected:
		s.Rejected++
	case PBKDFUnsupported:
		s.Unsupported++
	case PBKDFCostExceeded:
		s.CostExceeded++
	case PBKDFNotChecked:
		s.NotChecked++
	default:
		s.Failed++
	}
	s.Records = append(s.Records, rec)
}

func (s *PBKDFSummary) merge(other PBKDFSummary) {
	s.Files += other.Files
	s.Verified += other.Verified
	s.Rejected += other.Rejected
	s.Failed += other.Failed
	s.Unsupported += other.Unsupported
	s.CostExceeded += other.CostExceeded
	s.NotChecked += other.NotChecked
	s.Records = append(s.Records, other.Records...)
}

// addNotChecked records a PBKDF2 file that was in scope but could not be
// verified because structural validation failed.
func (s *PBKDFSummary) addNotChecked(path string, err error) {
	s.Files++
	s.add(PBKDFRecord{
		Path:    path,
		TcID:    -1,
		Outcome: PBKDFNotChecked,
		Detail:  fmt.Sprintf("structural validation failed: %v", err),
	})
}

// pbkdfSchemaName is the schema declared by PBKDF2 vector files.
const pbkdfSchemaName = "pbkdf_test_schema.json"

// pbkdfHashes maps the corpus's HMAC families to their hash constructors.
var pbkdfHashes = map[string]func() hash.Hash{
	"PBKDF2-HMACSHA1":   sha1.New,
	"PBKDF2-HMACSHA224": sha256.New224,
	"PBKDF2-HMACSHA256": sha256.New,
	"PBKDF2-HMACSHA384": sha512.New384,
	"PBKDF2-HMACSHA512": sha512.New,
}

// IsPBKDFVector reports whether data is a PBKDF2 vector document: it declares
// the PBKDF test schema or a PBKDF2-HMAC* algorithm. Unparseable input is not
// a PBKDF vector (structural validation reports the parse error).
func IsPBKDFVector(data []byte) bool {
	var hdr struct {
		Schema    string `json:"schema"`
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(data, &hdr); err != nil {
		return false
	}
	return hdr.Schema == pbkdfSchemaName || strings.HasPrefix(hdr.Algorithm, "PBKDF2-")
}

// VerifyPBKDF re-derives every test vector in a PBKDF2 vector document and
// checks the declared result against the actual derivation.
//
// The password and salt bytes are used exactly as encoded in the vector, and
// the declared iterationCount and dkLen are used without clamping or repair.
// Legal parameters are judged by their actual derived key. Intentionally
// illegal parameters (e.g. iterationCount 0) yield rejection evidence when the
// declared result allows rejection. Derived keys are compared but never
// written back.
//
// VerifyPBKDF does not validate structure; prefer Lint, which runs structural
// validation first. The cost of derivation is bounded by opts.
func VerifyPBKDF(data []byte, path string, opts PBKDFOptions) PBKDFSummary {
	opts = opts.withDefaults()
	if !IsPBKDFVector(data) {
		return PBKDFSummary{}
	}

	var f struct {
		Algorithm  string `json:"algorithm"`
		TestGroups []struct {
			Type  string      `json:"type"`
			Tests []pbkdfTest `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		sum := PBKDFSummary{Files: 1}
		sum.add(PBKDFRecord{
			Path:    path,
			TcID:    -1,
			Outcome: PBKDFNotChecked,
			Detail:  fmt.Sprintf("decoding vector file: %v", err),
		})
		return sum
	}

	sum := PBKDFSummary{Files: 1}
	hnew := pbkdfHashes[f.Algorithm]
	budget := opts.MaxWork
	count := 0
	for gi := range f.TestGroups {
		g := &f.TestGroups[gi]
		for ti := range g.Tests {
			sum.add(verifyPBKDFTest(path, f.Algorithm, hnew, g.Type, &g.Tests[ti], &budget, opts))
			count++
		}
	}
	if count == 0 {
		sum.add(PBKDFRecord{
			Path:      path,
			TcID:      -1,
			Algorithm: f.Algorithm,
			Outcome:   PBKDFNotChecked,
			Detail:    "no PBKDF test vectors",
		})
	}
	return sum
}

type pbkdfTest struct {
	TcID           *int    `json:"tcId"`
	Password       *string `json:"password"`
	Salt           *string `json:"salt"`
	IterationCount *int    `json:"iterationCount"`
	DKLen          *int    `json:"dkLen"`
	DK             *string `json:"dk"`
	Result         *string `json:"result"`
}

func verifyPBKDFTest(path, algorithm string, hnew func() hash.Hash, groupType string, t *pbkdfTest, budget *uint64, opts PBKDFOptions) PBKDFRecord {
	rec := PBKDFRecord{Path: path, Algorithm: algorithm, TcID: -1}
	if t != nil {
		if t.TcID != nil {
			rec.TcID = *t.TcID
		}
		if t.IterationCount != nil {
			rec.IterationCount = *t.IterationCount
		}
		if t.DKLen != nil {
			rec.DKLen = *t.DKLen
		}
		if t.Result != nil {
			rec.DeclaredResult = *t.Result
		}
	}
	fail := func(outcome PBKDFOutcome, format string, args ...any) PBKDFRecord {
		rec.Outcome = outcome
		rec.Detail = fmt.Sprintf(format, args...)
		return rec
	}

	if groupType != "" && groupType != "PbkdfTest" {
		return fail(PBKDFUnsupported, "unsupported test group type %q", groupType)
	}
	if hnew == nil {
		return fail(PBKDFUnsupported, "unsupported algorithm %q", algorithm)
	}
	if t == nil || t.TcID == nil || t.Password == nil || t.Salt == nil ||
		t.IterationCount == nil || t.DKLen == nil || t.DK == nil || t.Result == nil {
		return fail(PBKDFMalformed, "test is missing required PBKDF fields")
	}
	switch *t.Result {
	case "valid", "invalid", "acceptable":
	default:
		return fail(PBKDFMalformed, "unknown declared result %q", *t.Result)
	}

	// Decode the declared bytes without trimming, transliterating, or
	// otherwise repairing them.
	password, err := hex.DecodeString(*t.Password)
	if err != nil {
		return fail(PBKDFMalformed, "decoding password: %v", err)
	}
	salt, err := hex.DecodeString(*t.Salt)
	if err != nil {
		return fail(PBKDFMalformed, "decoding salt: %v", err)
	}
	dk, err := hex.DecodeString(*t.DK)
	if err != nil {
		return fail(PBKDFMalformed, "decoding dk: %v", err)
	}

	h := hnew()
	hLen := h.Size()
	iter, dkLen := *t.IterationCount, *t.DKLen

	// Parameter legality, independent of the declared result. These
	// parameters cannot be derived by any conforming implementation, so they
	// count as rejection evidence only when the declaration allows rejection.
	if reason := pbkdfParameterError(iter, dkLen, hLen); reason != "" {
		if *t.Result == "valid" {
			return fail(PBKDFUnexpectedRejection, "declared valid but parameters rejected: %s", reason)
		}
		return fail(PBKDFRejected, "parameters rejected: %s; consistent with declared result %q", reason, *t.Result)
	}

	// Legal parameters are derivable, so a declaration that demands rejection
	// is contradicted whether or not the declared dk happens to be right.
	// Report it without paying for the derivation.
	if *t.Result == "invalid" {
		return fail(PBKDFUnexpectedAcceptance, "declared invalid but parameters are legal and derivable (iterationCount %d, dkLen %d)", iter, dkLen)
	}

	// Local cost bounds are checked before allocating or deriving. A record
	// that exceeds them is never reported as verified.
	if dkLen > opts.MaxDKLen {
		return fail(PBKDFCostExceeded, "not executed: dkLen %d exceeds limit %d", dkLen, opts.MaxDKLen)
	}
	if iter > opts.MaxIterations {
		return fail(PBKDFCostExceeded, "not executed: iterationCount %d exceeds limit %d", iter, opts.MaxIterations)
	}
	// Compare as budget/iter to avoid overflowing on adversarial limits.
	blocks := uint64((dkLen + hLen - 1) / hLen)
	if uint64(iter) > *budget/blocks {
		return fail(PBKDFCostExceeded, "not executed: %d HMAC blocks would exceed the remaining file budget of %d", uint64(iter)*blocks, *budget)
	}
	*budget -= uint64(iter) * blocks

	derived := derivePBKDF2(hnew, password, salt, iter, dkLen)
	if bytes.Equal(derived, dk) {
		return fail(PBKDFVerified, "derived key matches declared dk")
	}
	switch *t.Result {
	case "valid":
		return fail(PBKDFMismatch, "derived %d-byte key differs from declared %d-byte dk (dkLen %d)", len(derived), len(dk), dkLen)
	default: // "acceptable": rejection is permitted, but a declared dk must still be right
		return fail(PBKDFMismatch, "derived %d-byte key differs from declared %d-byte dk (dkLen %d); acceptable requires the declared key to match", len(derived), len(dk), dkLen)
	}
}

// pbkdfParameterError returns a human-readable reason when (iter, dkLen) are
// outside the domain RFC 8018 defines for PBKDF2, or "" when they are legal
// (and therefore derivable).
func pbkdfParameterError(iter, dkLen, hLen int) string {
	if iter < 1 {
		return fmt.Sprintf("iterationCount %d is below the RFC 8018 minimum of 1", iter)
	}
	if dkLen < 1 {
		return fmt.Sprintf("dkLen %d is below the RFC 8018 minimum of 1", dkLen)
	}
	const maxBlocks = int64(1)<<32 - 1
	if int64(dkLen) > maxBlocks*int64(hLen) {
		return fmt.Sprintf("dkLen %d exceeds the RFC 8018 maximum of %d bytes for a %d-byte hash", dkLen, maxBlocks*int64(hLen), hLen)
	}
	return ""
}

// derivePBKDF2 implements PBKDF2 (RFC 8018) with HMAC as the PRF. It is the
// same construction as crypto/pbkdf2, kept local so that verification does not
// depend on the process's FIPS 140 mode and so that the raw password bytes are
// handled directly rather than through a string.
func derivePBKDF2(h func() hash.Hash, password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(h, password)
	hLen := prf.Size()
	numBlocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, numBlocks*hLen)
	u := make([]byte, hLen)
	var idx [4]byte
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		prf.Write(idx[:])
		out = prf.Sum(out)
		t := out[len(out)-hLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range t {
				t[x] ^= u[x]
			}
		}
	}
	return out[:keyLen]
}
