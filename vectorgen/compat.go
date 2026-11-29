//go:build go1.27

package vectorgen

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

// rsaSignatureGroupTypes are the test-group types whose samples are only
// meaningful under the signature scheme declared by the vector file. The
// file's algorithm and schema pin down the scheme (PKCS #1 v1.5 generation or
// verification, PSS, PSS-with-parameters); the group parameters pin down the
// concrete hash, mask generation function, salt length and modulus size.
var rsaSignatureGroupTypes = map[string]struct{}{
	"RsassaPkcs1Verify":             {},
	"RsassaPkcs1Generate":           {},
	"RsassaPssVerify":               {},
	"RsassaPssWithParametersVerify": {},
}

// rsaSignatureSchemeFields are the group-level fields that, together with the
// file's declared scheme, determine what each signature sample asserts. They
// are checked when a new group is imported: a field that every existing group
// agrees on may not silently take a different meaning in the new group.
//
// Signature bytes themselves (msg/sig/result/flags) are deliberately absent.
// Structurally valid but cryptographically unacceptable signatures are
// legitimate negative test data, so importing a group must never depend on
// whether its individual signatures verify. Corpus structural validity and
// signature acceptability are distinct properties.
var rsaSignatureSchemeFields = []string{"type", "keySize", "sha", "mgf", "mgfSha", "sLen"}

// checkRSASignatureGroupCompatibility rejects a new RSA signature group whose
// declared scheme or cryptographic parameters conflict with the corpus it is
// being imported into.
//
// The rule is data-driven: the file's declared scheme is the algorithm/schema
// plus whatever its existing groups agree on. If every existing group shares a
// value for one of rsaSignatureSchemeFields (e.g. sha SHA-256 in a per-hash
// signature file, or keySize in a per-modulus file), the new group must use
// that value too. If every existing group lacks one of those fields (e.g. the
// PSS-only parameters in a PKCS #1 file), the new group must lack it as well.
// Fields that legitimately vary between existing groups (e.g. sha in the
// "misc" signature files) are left unconstrained.
//
// existingGroups is the set of groups the new group will coexist with; callers
// pass all of them for Add and exclude the one being replaced for Replace.
// A conflict is reported before anything is written, so the original file is
// preserved intact.
func checkRSASignatureGroupCompatibility(root RawObject, existingGroups []jsontext.Value, newGroup RawObject) error {
	rawType, ok := newGroup.Get("type")
	if !ok {
		// Missing type is a schema error; report it there with full context.
		return nil
	}
	var groupType string
	if err := json.Unmarshal(rawType, &groupType); err != nil {
		return nil
	}
	if _, isSignature := rsaSignatureGroupTypes[groupType]; !isSignature {
		return nil
	}
	if len(existingGroups) == 0 {
		// A brand-new file (or one whose only group is being replaced) has no
		// corpus-level parameters to conflict with yet.
		return nil
	}

	existing := make([]RawObject, len(existingGroups))
	for i, raw := range existingGroups {
		obj, err := parseObject(raw)
		if err != nil {
			return fmt.Errorf("group %d: %w", i, err)
		}
		existing[i] = obj
	}

	fileDesc := describeVectorFile(root)
	for _, field := range rsaSignatureSchemeFields {
		want, decided := uniformGroupField(existing, field)
		if !decided {
			continue
		}
		got, present := newGroup.Get(field)
		wantPresent := want != nil
		if present == wantPresent && (!present || jsonEqual(want, got)) {
			continue
		}
		return fmt.Errorf("new group conflicts with the RSA signature scheme declared by %s: field %q is %s in every existing group, but %s in the new group; import the group into a vector file whose scheme and parameters match",
			fileDesc, field, describeFieldValue(want), describeFieldValue(gotOrNil(present, got)))
	}
	return nil
}

// uniformGroupField returns the value that every group agrees on for name.
// A nil value with decided true means every group lacks the field. It reports
// decided=false if the groups disagree on presence or value, in which case the
// field is not part of the corpus's scheme.
func uniformGroupField(groups []RawObject, name string) (jsontext.Value, bool) {
	if len(groups) == 0 {
		return nil, false
	}
	first, present := groups[0].Get(name)
	if !present {
		first = nil
	}
	for _, group := range groups[1:] {
		value, ok := group.Get(name)
		if ok != (first != nil) {
			return nil, false
		}
		if ok && !jsonEqual(value, first) {
			return nil, false
		}
	}
	return first, true
}

// gotOrNil normalizes an absent field to nil so both sides of a comparison are
// rendered the same way.
func gotOrNil(present bool, value jsontext.Value) jsontext.Value {
	if !present {
		return nil
	}
	return value
}

// describeFieldValue renders a group field value for an error message,
// including the absence case.
func describeFieldValue(value jsontext.Value) string {
	if value == nil {
		return "absent"
	}
	return string(value)
}

// describeVectorFile names the vector file by the scheme it declares, so an
// import error points at the corpus that rejected the group.
func describeVectorFile(root RawObject) string {
	algorithm := stringField(root, "algorithm")
	schema := stringField(root, "schema")
	switch {
	case algorithm != "" && schema != "":
		return fmt.Sprintf("%s vector file (%s)", algorithm, schema)
	case schema != "":
		return fmt.Sprintf("vector file (%s)", schema)
	case algorithm != "":
		return fmt.Sprintf("%s vector file", algorithm)
	default:
		return "the vector file"
	}
}

// stringField returns the string value of root.name, or "" if the field is
// absent or not a string.
func stringField(root RawObject, name string) string {
	raw, ok := root.Get(name)
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}
