//go:build go1.27

package vectorgen

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// eddsaCurveSpec pins every representation of an EdDSA public key to a single
// identity: the curve named in the publicKey object, its key size and raw key
// length, the RFC 8410 algorithm OID carried by the DER/PEM SPKI, and the
// JWK crv string.
type eddsaCurveSpec struct {
	keySize int
	keyLen  int
	// oid is the RFC 8410 AlgorithmIdentifier OID (1.3.101.112 / .113),
	// encoded as the content bytes of the OID TLV (tag and length stripped).
	oid    []byte
	jwkCrv string
}

var eddsaCurveSpecs = map[string]eddsaCurveSpec{
	"edwards25519": {
		keySize: 255,
		keyLen:  ed25519KeyLen,
		oid:     []byte{0x2b, 0x65, 0x70}, // 1.3.101.112
		jwkCrv:  "Ed25519",
	},
	"edwards448": {
		keySize: 448,
		keyLen:  ed448KeyLen,
		oid:     []byte{0x2b, 0x65, 0x71}, // 1.3.101.113
		jwkCrv:  "Ed448",
	},
}

const (
	ed25519KeyLen = 32
	ed448KeyLen   = 57
)

// eddsaTestGroup is one EddsaVerify group's key-bearing fields.
type eddsaTestGroup struct {
	Type      string `json:"type"`
	PublicKey *struct {
		Type    string `json:"type"`
		Curve   string `json:"curve"`
		KeySize int    `json:"keySize"`
		Pk      string `json:"pk"`
	} `json:"publicKey"`
	PublicKeyDer string    `json:"publicKeyDer"`
	PublicKeyPem string    `json:"publicKeyPem"`
	PublicKeyJwk *eddsaJwk `json:"publicKeyJwk"`
}

type eddsaJwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// lintEddsaIdentity enforces that every representation of an EdDSA group's
// public key describes the same signing identity: the raw publicKey, the
// DER- and PEM-encoded SubjectPublicKeyInfo, and, when present, the JWK.
//
// Only EddsaVerify groups are inspected; vectors of other schemas pass
// through untouched. A missing optional representation (publicKeyJwk) is not
// an error: a verifier that only reads the other encodings must not be
// confronted with a second, possibly different key.
//
// The check never rewrites anything. Signature test cases (including negative
// ones) are not decoded or touched, so an invalid signature stays invalid.
func lintEddsaIdentity(data []byte) error {
	// First pass: raw groups with type tags only, so unrelated group shapes
	// (e.g. ML-DSA, which reuses the publicKey field name with another type)
	// never reach the typed decoder.
	var rawGroups struct {
		TestGroups []json.RawMessage `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &rawGroups); err != nil {
		return fmt.Errorf("decoding EddsaVerify groups: %w", err)
	}
	for i, raw := range rawGroups.TestGroups {
		var tag struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &tag); err != nil {
			return fmt.Errorf("decoding testGroups[%d].type: %w", i, err)
		}
		if tag.Type != "EddsaVerify" {
			continue
		}
		var g eddsaTestGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return fmt.Errorf("decoding testGroups[%d]: %w", i, err)
		}
		if g.PublicKey == nil {
			continue
		}
		loc := fmt.Sprintf("testGroups[%d]", i)
		if err := lintEddsaGroup(loc, g); err != nil {
			return err
		}
	}
	return nil
}

func lintEddsaGroup(loc string, g eddsaTestGroup) error {
	spec, ok := eddsaCurveSpecs[g.PublicKey.Curve]
	if !ok {
		// The EcCurve schema format already rejected unknown curves; keep the
		// identity check self-contained regardless of call order.
		return fmt.Errorf("%s: unsupported EdDSA curve %q", loc, g.PublicKey.Curve)
	}
	if g.PublicKey.Type != "EDDSAPublicKey" {
		return fmt.Errorf("%s: publicKey.type is %q, want EDDSAPublicKey", loc, g.PublicKey.Type)
	}
	if g.PublicKey.KeySize != spec.keySize {
		return fmt.Errorf("%s: publicKey.keySize %d does not match curve %q (want %d)",
			loc, g.PublicKey.KeySize, g.PublicKey.Curve, spec.keySize)
	}
	raw, err := hex.DecodeString(g.PublicKey.Pk)
	if err != nil {
		return fmt.Errorf("%s: publicKey.pk is not valid hex: %w", loc, err)
	}
	if len(raw) != spec.keyLen {
		return fmt.Errorf("%s: publicKey.pk is %d bytes, curve %q requires %d",
			loc, len(raw), g.PublicKey.Curve, spec.keyLen)
	}

	der, err := hex.DecodeString(g.PublicKeyDer)
	if err != nil {
		return fmt.Errorf("%s: publicKeyDer is not valid hex: %w", loc, err)
	}
	derKey, err := parseEddsaSPKI(der, spec.oid)
	if err != nil {
		return fmt.Errorf("%s: publicKeyDer: %w", loc, err)
	}
	if !equalBytes(derKey, raw) {
		return fmt.Errorf("%s: publicKeyDer encodes a different key than publicKey.pk", loc)
	}

	block, rest := pem.Decode([]byte(g.PublicKeyPem))
	if block == nil {
		return fmt.Errorf("%s: publicKeyPem contains no PEM block", loc)
	}
	if len(rest) != 0 {
		return fmt.Errorf("%s: publicKeyPem has %d trailing bytes after the PEM block", loc, len(rest))
	}
	if block.Type != "PUBLIC KEY" {
		return fmt.Errorf("%s: publicKeyPem block type is %q, want PUBLIC KEY", loc, block.Type)
	}
	if !equalBytes(block.Bytes, der) {
		return fmt.Errorf("%s: publicKeyPem does not encode the same bytes as publicKeyDer", loc)
	}

	// publicKeyJwk is optional; an absent representation must not be mistaken
	// for an alternative public key, so simply skip it.
	if g.PublicKeyJwk == nil {
		return nil
	}
	jwk := g.PublicKeyJwk
	if jwk.Kty != "OKP" {
		return fmt.Errorf("%s: publicKeyJwk.kty is %q, want OKP", loc, jwk.Kty)
	}
	if jwk.Crv != spec.jwkCrv {
		return fmt.Errorf("%s: publicKeyJwk.crv is %q, want %q for curve %q",
			loc, jwk.Crv, spec.jwkCrv, g.PublicKey.Curve)
	}
	jwkKey, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return fmt.Errorf("%s: publicKeyJwk.x is not valid base64url: %w", loc, err)
	}
	if !equalBytes(jwkKey, raw) {
		return fmt.Errorf("%s: publicKeyJwk.x encodes a different key than publicKey.pk", loc)
	}
	return nil
}

// parseEddsaSPKI parses a DER-encoded SubjectPublicKeyInfo as defined in
// RFC 8410 and returns the raw public key (the BIT STRING payload).
//
// It deliberately does not rely on crypto/x509: Go's standard library has no
// Ed448 implementation, so x509.ParsePKIXPublicKey cannot handle Ed448 keys.
// The parse is fully length-checked, so truncated or trailing bytes fail
// instead of being silently ignored.
func parseEddsaSPKI(der, wantOID []byte) ([]byte, error) {
	outer, rest, err := readTLV(der, 0x30) // SEQUENCE
	if err != nil {
		return nil, fmt.Errorf("SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("SubjectPublicKeyInfo: trailing bytes after outer SEQUENCE")
	}

	// AlgorithmIdentifier: SEQUENCE { OID, optional params absent for EdDSA }.
	alg, afterAlg, err := readTLV(outer, 0x30)
	if err != nil {
		return nil, fmt.Errorf("AlgorithmIdentifier: %w", err)
	}
	oid, afterOID, err := readTLV(alg, 0x06) // OBJECT IDENTIFIER
	if err != nil {
		return nil, fmt.Errorf("AlgorithmIdentifier OID: %w", err)
	}
	if len(afterOID) != 0 {
		return nil, errors.New("AlgorithmIdentifier: EdDSA OID must have no parameters")
	}
	if !equalBytes(oid, wantOID) {
		return nil, fmt.Errorf("AlgorithmIdentifier OID %#x does not match the declared curve", oid)
	}

	// subjectPublicKey: BIT STRING with zero unused bits wrapping the raw key.
	bitString, rest, err := readTLV(afterAlg, 0x03)
	if err != nil {
		return nil, fmt.Errorf("subjectPublicKey BIT STRING: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("SubjectPublicKeyInfo: trailing bytes after BIT STRING")
	}
	if len(bitString) == 0 || bitString[0] != 0 {
		return nil, errors.New("subjectPublicKey BIT STRING: expected zero unused bits")
	}
	return bitString[1:], nil
}

// readTLV reads one DER TLV with the expected tag at the start of b and
// returns the value and any remaining bytes. Only definite-length encodings
// are accepted; constructed callers recurse on the returned value.
func readTLV(b []byte, wantTag byte) (value, rest []byte, err error) {
	if len(b) == 0 {
		return nil, nil, errors.New("missing TLV")
	}
	if b[0] != wantTag {
		return nil, nil, fmt.Errorf("expected tag %#x, got %#x", wantTag, b[0])
	}
	if len(b) < 2 {
		return nil, nil, errors.New("truncated length")
	}
	length := int(b[1])
	idx := 2
	if length&0x80 != 0 {
		n := length & 0x7f
		if n == 0 {
			return nil, nil, errors.New("indefinite length is not valid DER")
		}
		if n > 4 {
			return nil, nil, errors.New("length field too long")
		}
		if len(b) < idx+n {
			return nil, nil, errors.New("truncated long-form length")
		}
		// DER requires the minimal-length encoding: a leading zero byte or
		// a long form that fits in one byte is malformed.
		if b[idx] == 0 || (n == 1 && b[idx] < 0x80) {
			return nil, nil, errors.New("non-minimal DER length encoding")
		}
		length = 0
		for _, c := range b[idx : idx+n] {
			length = length<<8 | int(c)
		}
		idx += n
	}
	if len(b) < idx+length {
		return nil, nil, errors.New("value shorter than declared length")
	}
	return b[idx : idx+length], b[idx+length:], nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
