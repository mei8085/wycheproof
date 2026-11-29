# update_chacha20_poly1305

Fixture for the AEAD patch-contract tests in `update_aead_test.go`
(`TestUpdateAeadCommentRevisionPreservesAuthMaterial`,
`TestUpdateAeadCryptoOverwriteAffectsOnlyPatchedSamples`,
`TestUpdateAeadRejectedRevisionKeepsAuthConclusions`).

- `before.json` — a three-test CHACHA20-POLY1305 corpus in
  `aead_test_schema_v1.json` format. The vectors are copied verbatim from
  `testvectors_v1/chacha20_poly1305_test.json` (source
  `google-wycheproof@0.9rc5`): tcId 1 is the valid RFC 7539 known-answer
  test; tcIds 146 and 147 are `ModifiedTag` vectors whose expected result is
  an authentication failure (`"result": "invalid"`).
- `aead_test_schema_v1.json`, `common.json` — copies of the real AEAD schema
  files from `schemas/`, so `vectorgen.Update` validates the patched output
  against the production AEAD vector format.

The tests assert the corpus invariants a local revision must preserve:

- revising explanatory text (`comment`) leaves ciphertext and
  authentication-related bytes (`key`, `iv`, `aad`, `msg`, `ct`, `tag`) and
  the expected `result` untouched;
- an overwrite-authorized change to cryptographic inputs rewrites only the
  patched tcIds — all other samples stay byte-identical;
- a rejected revision (unauthorized field rewrite, unknown tcId) leaves the
  file byte-identical, with its original authentication conclusions intact.
