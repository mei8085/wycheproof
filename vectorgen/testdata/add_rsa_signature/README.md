# add_rsa_signature

Fixture for the RSA signature import-boundary tests in
`add_rsa_signature_test.go`, and the worked example for the "RSA signature
corpora" note in `doc/vectorgen.md`.

An RSA signature vector's meaning is fixed by the scheme the file declares
(`algorithm` + `schema` + the group `type`) together with the group's
cryptographic parameters (`keySize`, `sha`, `mgf`, `mgfSha`, `sLen`). Importing
a group whose scheme or parameters differ would silently change what its
attack samples assert, so `add` and `replace` reject such a group and leave the
original file intact.

- `before.json` — a minimal `rsassa_pkcs1_verify_schema_v1.json` corpus with
  two groups (two sources, same scheme and parameters: PKCS #1 v1.5 verify,
  SHA-256, 2048-bit), four tests, tcIds 1–4. Real test bytes are copied from
  `testvectors_v1/rsa_signature_2048_sha256_test.json`.
- `envelope_compatible.json` — a new group with a fresh source that matches the
  corpus scheme. Its second test is a deliberately malformed signature
  (`"sig": "00"`, `"result": "invalid"`): structurally valid and stored as
  negative evidence, never treated as an import failure.
- `envelope_wrong_sha.json`, `envelope_wrong_keysize.json`,
  `envelope_wrong_scheme.json`, `envelope_extra_mgf.json` — the compatible
  group with one conflicting field each (`sha` SHA-1, `keySize` 3072, `type`
  PSS-with-parameters, PSS-only `mgf`/`mgfSha`/`sLen` added to a PKCS #1 file).
  Each is rejected with an error naming the field and both values.
- `replace_ok.json`, `replace_conflict.json` — replacement envelopes for the
  `github/example/second-key` group. The first matches the remaining corpus and
  is accepted; the second changes `sha` to SHA-1 and is rejected.

Replay from the repo root:

```
# Compatible import: accepted, numbering continues at 5.
cp vectorgen/testdata/add_rsa_signature/before.json /tmp/rsa_sig.json
go run ./tools/vectorgen add \
  --vectors /tmp/rsa_sig.json \
  --input vectorgen/testdata/add_rsa_signature/envelope_compatible.json

# Conflicting parameters: rejected, /tmp/rsa_sig.json unchanged.
cp vectorgen/testdata/add_rsa_signature/before.json /tmp/rsa_sig.json
go run ./tools/vectorgen add \
  --vectors /tmp/rsa_sig.json \
  --input vectorgen/testdata/add_rsa_signature/envelope_wrong_sha.json
```
