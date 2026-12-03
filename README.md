# JOSE post-quantum test vectors

Test vectors for ML-DSA signatures in JOSE ([RFC 9964](https://www.rfc-editor.org/info/rfc9964)): tokens and keys a verifier must accept, and the ones it must reject. The files are JSON, independent of any language or library, and dedicated to the public domain.

RFC 9964 registers `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` as JWS algorithms and the `AKP` key type for their keys. Its appendix holds one example per parameter set. These vectors add the cases a verifier gets wrong in practice: a signature made with a context string, a signature without ML-DSA's domain separation, a valid signature under a header naming another parameter set, keys and signatures of the wrong length, and loosely decoded base64url.

## Files

| File | Contents |
|------|----------|
| `vectors/ml-dsa-44.json`, `vectors/ml-dsa-65.json`, `vectors/ml-dsa-87.json` | 27 to 29 tests per parameter set |
| `vectors/interop/authentik-2026.11.0.json` | Access and ID tokens from a real identity provider, Authentik 2026.11.0, one pair per parameter set |
| `generate/generate.py` | Regenerates `vectors/ml-dsa-*.json` byte for byte (Python 3.9+, OpenSSL 3.5+) |
| `runners/` | The vectors run against a strict reference verifier and against libraries |

## Format

Each file holds `tests`, a list of objects with an `id`, a `description` and a `kind`:

- `verify`: verify the compact JWS `jws` with the public key `jwk`. `expected` is `valid` or `invalid`. Treat the key as an application treats a key from a JWKS: its `alg` is the only algorithm allowed.
- `private-key`: import the private JWK `jwk`. `expected` is `valid` or `invalid`; a valid key derives the public key in `pub`.
- `thumbprint`: the RFC 7638 thumbprint (SHA-256) of `jwk` is `thumbprint`, computed over `thumbprint_input`.

An `invalid` test carries a `level` and a `reason`:

- `must`: the specifications require the rejection. A verifier that accepts one of these accepts a token it should not.
- `strict`: the input breaks an encoding rule (base64url padding, non-canonical trailing bits, the standard base64 alphabet) without changing the signed bytes. Accepting it is lenient, not forgeable, but it makes a token's encoding malleable.

Signatures in the generated files are deterministic ML-DSA from fixed seeds. The claims of a generated JWT expire in 2100; the Authentik tokens have expired, so check their signature only.

## Cases

Per parameter set (`ml-dsa-44/...` and so on):

| Test | Expected | Why |
|------|----------|-----|
| `rfc9964-example` | valid | The example of RFC 9964 Appendix A.1 |
| `jwt`, `no-kid` | valid | A JWT signed with the key, with and without `kid` |
| `tampered-payload`, `other-key`, `flipped-signature-bit`, `zero-signature` | invalid, must | The signature does not verify |
| `truncated-signature`, `extended-signature`, `empty-signature` | invalid, must | ML-DSA signatures have a fixed length (RFC 9964 Section 5) |
| `context-string` | invalid, must | Signed with the context string `JOSE`; the context must be empty (RFC 9964 Section 5) |
| `internal-signature` | invalid, must | Signed with ML-DSA.Sign_internal, without the domain separation prefix ML-DSA.Sign adds |
| `header-alg-other-parameter-set` | invalid, must | A valid signature under a header naming another ML-DSA parameter set |
| `header-alg-lowercase`, `header-alg-missing` | invalid, must | A valid signature under a header whose `alg` is `ml-dsa-44` or absent (RFC 7515 Section 4.1.1) |
| `jwk-alg-missing` | invalid, must | `alg` is required for AKP keys (RFC 9964 Section 3) |
| `jwk-alg-other-parameter-set`, `jwk-pub-truncated` | invalid, must | `pub` does not have the length its `alg` requires |
| `jwk-kty-okp` | invalid, must | ML-DSA keys are `AKP` keys |
| `signature-padded`, `signature-trailing-bits`, `signature-standard-base64` | invalid, strict | A valid signature, encoded with padding, non-canonical trailing bits, or `+` and `/` (where the encoding allows each) |
| `rfc9964-private-key`, `private-key` | valid | A private JWK: `priv` is the 32-byte seed |
| `private-key-short-seed`, `private-key-expanded` | invalid, must | `priv` must be the 32-byte seed, never the expanded key (RFC 9964 Section 4) |
| `private-key-mismatched-pub` | invalid, strict | `pub` is not the key the seed derives (RFC 9964 Section 7.4) |
| `rfc9964-thumbprint`, `thumbprint` | match | Thumbprints over `alg`, `kty` and `pub` only (RFC 9964 Section 6) |

## Results

Run on 2026-12-03. "All" counts every test the implementation supports.

| Implementation | must | strict | Authentik tokens | Not supported |
|----------------|------|--------|------------------|---------------|
| Reference: `runners/reference`, OpenSSL 4.1.0 | all | all | 6/6 | none |
| [jsonwebtoken](https://github.com/Keats/jsonwebtoken) with [PR #535](https://github.com/Keats/jsonwebtoken/pull/535) at `3157ae5`, `aws_lc_rs` backend | all | all | 6/6 | private JWKs (15) |
| The same, `rust_crypto` backend | all | all | 6/6 | private JWKs (15) |
| [go-jose](https://github.com/go-jose/go-jose) v4.1.8, Go 1.27.0 | all | accepts non-canonical trailing bits (2) | 6/6 | none |
| [panva/jose](https://github.com/panva/jose) 6.2.19, Node.js 26.13.1 | all | accepts padding (2) and non-canonical trailing bits (2) | 6/6 | none |

Every implementation rejects every `must` case. The strict differences come from each language's base64url decoder, and apply to every algorithm, not only ML-DSA.

The reference verifier applies every check the vectors expect, so it passing shows the expectations are consistent with each other and with OpenSSL, not that any library is right. Each case whose `reason` is a rule rather than a broken signature (`header-*`, `jwk-*`, `signature-padded` and the like) carries a signature OpenSSL verifies, so a verifier that accepts it has skipped that rule.

## Running

Each runner prints one line per test and a count:

```bash
python3 runners/reference/run.py                       # OpenSSL 3.5+ on PATH
(cd runners/go-jose && go run . ../../vectors/*.json ../../vectors/interop/*.json)   # Go 1.27+
(cd runners/panva-jose && npm ci && node run.mjs ../../vectors/*.json ../../vectors/interop/*.json)
(cd runners/jsonwebtoken && cargo run --release --features aws_lc_rs -- ../../vectors/*.json ../../vectors/interop/*.json)
```

A runner for another library is welcome, as is a case these vectors miss.

## Regenerating

```bash
python3 generate/generate.py
```

The keys come from fixed seeds (SHA-256 of `jose-pq-vectors/<alg>/<n>`) and signing is deterministic, so the output is identical on every run. `generate/rfc9964-a1` holds the RFC's Appendix A.1 examples, extracted by `generate/extract_rfc.py`.

## License

The vectors, the generator and the runners are dedicated to the public domain under [CC0 1.0](LICENSE). The examples of RFC 9964 (`generate/rfc9964-a1` and the `rfc9964-*` tests) are reproduced from the RFC; see [NOTICE](NOTICE).

Maintained by the [Barbacane](https://barbacane.dev) project.
