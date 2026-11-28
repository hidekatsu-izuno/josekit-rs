# Lean 4 specification and conformance tests

From the repository root, run the following with Cargo and Lean 4 available on
`PATH`. With Elan, Lake selects the toolchain in
[`lean-toolchain`](lean-toolchain). The specification has no external Lean
package dependencies.

```sh
./verification/check.sh
```

The repository's `mise.toml` pins the same Lean and Lake release.

```sh
mise install github:leanprover/lean4
mise exec -- ./verification/check-source.sh
```

Run `(cd verification && lake build JosekitSpec)` to check the specification
proofs, or `./verification/check-source.sh` to regenerate the Rust-derived
definitions and check their refinement proofs. `check.sh` runs the source
proofs, builds the Lean checker, and runs the opt-in Rust integration test.
It forwards additional arguments to the integration test's Cargo invocation,
so a backend can be selected with
`./verification/check.sh --no-default-features --features aws-lc-rs`.

## Contracts

| Module | Public behavior modeled | Properties proved in Lean |
| --- | --- | --- |
| [Wire](JosekitSpec/Wire.lean) | Compact framing and canonical unpadded Base64url | Rendering and parsing recover all three or five segments when the segments contain no dots. Base64url accepts exactly the defined full and partial sextet groups with zero unused bits, using only the URL-safe alphabet. |
| [Compact](JosekitSpec/Compact.lean) | JWS signature input, JWE authenticated data, header inspection, `alg`, `kid`, `crit`, and built-in IV and tag sizes | The policy corresponds to algorithm equality, the applicable key-ID rule, and support for every listed critical name. Successful preparation preserves the original signing input or protected-header bytes. Parameter validation implements the IV and tag size rules and requires an empty encrypted key for `dir`. |
| [Compact callback flow](JosekitSpec/CompactFlow.lean) | Calls from the JWS verifier and JWE decrypter after framing and header/algorithm validation | Successful JWS verification uses the original signing input. Successful JWE processing requires the correct CEK size and successful authentication with the original protected header as AAD. Failed authentication prevents decompression and returns no plaintext. |
| [JSON serialization and round trips](JosekitSpec/JsonRoundTrip.lean) | Flattened and General envelopes, disjoint header fields, external AAD and candidate selection | Reading a generated envelope preserves all shared fields, the per-candidate fields, and their order. A missing or non-string `ciphertext` fails the field check, whereas an empty string passes. JWS scans to the first selected signature. JWE tries a preferred candidate before any deferred candidates. |
| [JWT](JosekitSpec/Jwt.lean) | Signed, unsecured and encrypted claims objects, registered claim types, and the claims validator | The executable validator implements the declarative time, audience and required-claim predicates. Expiration is exclusive, while not-before and both issued-at bounds are inclusive. Signed JWT preparation rejects the critical `b64` extension regardless of the allowlist. |
| [JWK](JosekitSpec/Jwk.lean) | JWK and JWK Set shapes, ordered key lookup, append, and first-match removal | Lookup returns exactly the keys with a matching `kid`. Append preserves lookup order and removal drops the first matching key while preserving the relative order of the others. |
| [JWK index](JosekitSpec/JwkIndex.lean) | A key list and per-`kid` buckets with separate identities for duplicate allocations | Every reachable state after any number of insertions and removals has a coherent index, and indexed lookup returns the same result as the list specification. |

The wire contracts follow the applicable sections of the JOSE standards. The
library profile allows a missing `kid` with a configured JWE decrypter and
requires it with a configured JWS verifier. Audience membership is checked
when both an expected audience and an `aud` claim are present. Required
claims must be present and equal to their configured values. JWT encoding and
decoding reject `b64` in the signed token's critical headers.
[JWS](https://www.rfc-editor.org/rfc/rfc7515.html#section-7),
[JWE](https://www.rfc-editor.org/rfc/rfc7516.html#section-7),
[JWK Set](https://www.rfc-editor.org/rfc/rfc7517.html#section-5),
[JWA](https://www.rfc-editor.org/rfc/rfc7518.html#section-5),
[JWT](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1),
[JWS unencoded payload](https://www.rfc-editor.org/rfc/rfc7797.html#section-1).

## Rust source refinement

[`rust-extract`](rust-extract/src/main.rs) parses the current Rust files with
`syn`. It matches an explicit subset of their syntax and emits Lean
definitions in Rust statement order. Unknown syntax within a translated
region causes extraction to fail. [`SourceProofs.lean`](SourceProofs.lean)
imports the freshly generated module and proves the following correspondences:

| Rust source | Quantified proof |
| --- | --- |
| `JwkSet::{new,get,push_key,remove_key}` | The projected operations refine the JWK index model. Every finite sequence starting at `new` with fresh identities for insertions has a coherent index and the same lookup results as the list specification. |
| `JwkSet::from_map` | Successful construction establishes the same index invariant, including duplicate keys, and preserves the original key objects in order. The operation-sequence theorem also applies to states initialized by this constructor. |
| Compact JWS authentication tail | For every byte sequence supplied as the framed segments, payload mode, decoder, and verifier, the trace and outcome agree with the byte-level model. When the decoder agrees with the Base64url model on the consumed segments, the outcome also refines the text model. |
| Compact JWE authentication tail | For every framed input and every key-unwrapping, authentication, and decompression function, the trace and outcome agree with the Compact flow model. |
| Compact JWS and JWE writers | The JWS writer signs the bytes of the protected and payload segments joined by a dot. The JWE writer passes the encoded protected header as AAD. The projected writer results conform to the three- and five-segment layouts, including empty segments. The Base64url JWS and uncompressed JWE round-trip theorems compose these writers with the authenticated reader tails under the stated encoder, decoder and cryptographic callback contracts. |
| AES-GCM decryption guards and JWT header guard | The IV and tag checks pass exactly for a present 12-byte IV and a 16-byte tag. The JWT guard accepts exactly when the critical names omit `b64`. |
| JWT NumericDate conversion | The extracted conversion agrees with the Lean reader for unsigned integer seconds and binary64 seconds under the duration and target checked-addition contracts. The reader rounds binary64 seconds to the nearest nanosecond, with exact ties rounded to even. |
| JSON JWE `ciphertext` member | Both writers emit the Base64url string, including `""` when the encoder maps zero bytes to the empty string. The reader delegates every string to the decoder and rejects absent and non-string members. The Lean Base64url decoder maps `""` to zero bytes. |
| JSON JWE AAD and General recipient members | Both writers omit empty external AAD from the output and omit the dot separator from the authenticated input. Nonempty AAD follows the encoded protected header with a dot as specified. The General writer renders an object for each prepared recipient with optional `header` and `encrypted_key`, including `{}` when both are absent. |
| JSON JWS and JWE round trips | Under the codec, caller selection and crypto contracts, the checked writers and readers recover the original payload in either layout. JWS preserves the signing input for encoded and unencoded UTF-8 payloads. JWE preserves the AAD, encrypted key, ciphertext, and nonempty IV and tag passed to its authentication flow. Successful decompression recovers the original plaintext when compression is configured. |
| JWT NumericDate setters | Whole seconds above `(2^53)/10` take the integer path and the projected whole-second reader recovers the corresponding timestamp whenever it fits the target. Whole seconds taking the floating-point branch have a decimal mantissa `seconds * 10` within the 53-bit exact integer bound. |
| `JwtPayloadValidator::validate` | Given the resolved time policy and projected claim lookups and comparisons, the Rust guards and required-claims loop accept exactly when the Lean policy accepts the normalized claims. |
| JWE and JWT context equality | The checked boxed comparisons compare only algorithm metadata. Derived context equality agrees with equality of the critical-name sets and metadata registries, when represented as lists ordered by key. |
| Boxed JWS and JWE algorithms and key pairs | Algorithms compare by their `alg` names. Key pairs compare by their algorithm, key ID and public DER bytes. The projected comparisons agree with equality of those values. |

The proof scope is relative to the checked syntax and its primitive
interpretations. The extractor and its Rust-to-Lean translation rules are
trusted. The JWK projection uses lists for `Vec`, a bucket function for
`BTreeMap`, and distinct identities for live `Arc` allocations. The constructor
uses the result of individual JWK validation as a parameter and assumes it
returns only object maps with a missing or string `kid`. Individual JWK
validation rules and JSON serialization of the key set are checked through
public API tests.

The Compact tail proofs start with the framed segments and the result of
header/algorithm selection. The extractor checks the source partition,
original input slices and tail calls. Decoder correctness, Rust
JSON parsing, selector semantics, other Compact header checks, and the
cryptographic implementations are assumptions or outside the translated
regions. The code-generation rules use `Option` to model success and
failure and omit concrete error values, returned headers, allocation failure,
and compiler or FFI semantics.

The Compact writer projections start after algorithm and header preparation.
Their round-trip theorems assume delimiter-free encoding, matching decoding,
and that the selected callbacks sign and verify or encrypt and authenticate the
same input. The JWT validation projection
assumes ordered time comparisons agree with signed nanoseconds from the Unix
epoch, and required-claim comparisons agree with the Lean JSON comparison on
the input values.

The JSON round trips start with prepared headers and JWE wrapped keys and
project Rust JSON objects into their named members. The Lean envelope theorem
proves inversion for both layouts, independent of object member order. The
text-level theorem assumes `serde_json` preserves the generated objects when
it writes and reads them. It also assumes the Base64url decoding inverse for
the emitted strings. The caller supplies selectors that accept the matching
headers and resolve their payload modes and keys, and the selected callbacks
obey the signing, encryption, decryption and compression contracts. The JWE
projected selector defers candidates with an omitted key ID if the selected
decrypter has one. The successful round-trip theorem assumes at least one
eligible candidate and compatible callbacks for the selected candidates.
Malformed input, concrete error values, and correctness of the dependencies
remain outside the round-trip theorem.

The NumericDate setter checks cover the representation decision for
the supplied duration and the model of its integer reader. They rely on the
standard duration operations and exact JSON representation of unsigned integer
seconds. Context equality uses the standard library's derived field, set and
map comparisons and assumes stable algorithm metadata.

RFC 7516 §7.2.1 requires `ciphertext` even when its value encodes zero bytes.
AES-GCM supplies its authentication tag separately in JWE, and the Base64url
encoding of zero bytes is the empty string. The same JWE section requires
omitting `aad` and per-recipient `header` when empty and explicitly allows an
empty recipient object when shared headers suffice and no encrypted key is used.
[JWE JSON members](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1),
[AES-GCM](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.3),
[Base64url](https://www.rfc-editor.org/rfc/rfc7515.html#section-2).

## Public API conformance tests

The Lean kernel checks the theorems for the model. The Rust
[integration test](../tests/lean_conformance.rs) reports observations from
public API calls and the Lean checker computes the expected results. Cases
include repository interoperability vectors, accepted and rejected tokens,
signed and encrypted payloads, a grid of JWT time boundary cases, and a JWK
Set mutation trace. Rejection cases compare success or failure. Successful
cases compare headers, payloads, claims, or key collections as applicable.
Additional cases compare emitted JSON JWE member presence and AAD bytes,
whole-second time setters before and after a JSON round trip, and JWE and JWT
context comparisons for cloned and changed configurations. Boxed algorithm
and key comparisons and the exact Compact writer callback inputs and wire
outputs are also exercised. JSON cases cover quoted, multiline UTF-8 payloads,
skipped signers, preferred and deferred recipients, absent protected headers,
and omitted IV and tag members. A recording backend verifies that JSON JWE
passes identical AAD to encryption and decryption.

The test checks every length-four operation sequence over two distinct keys
sharing a `kid`, including repeated insertion of equal keys. Each step
compares the index model with the Rust public API.

Recording Rust callbacks compare the call order and exact byte arguments
with the Compact flow model, including failure to unwrap or authenticate,
incorrect CEK size, and failure to decompress.

The Lean model takes cryptographic operations as callbacks. The integration
test runs the configured Rust cryptographic backend, while the Lean checker
uses reference packets and known plaintext for those operations. The Rust
conformance result is bounded by the tested inputs. Cryptographic primitive
correctness and key import formats such as PEM and DER remain outside the
proof scope.

NumericDate conversion takes the outputs of `serde_json::Number::as_u64` and
`as_f64` as inputs. Unsigned integer seconds take precedence. The floating-point
path decodes the binary64 bits and computes the rounded nanoseconds with integer
arithmetic. For example, the binary64 value parsed from `0.0000000015` seconds
rounds to 1 ns. Both an even and an odd lower nanosecond are checked at exact
ties. Negative nonzero values, nonfinite values and values at or above 2^64
seconds are rejected on the binary64 path.

The conformance runner measures the target's `SystemTime` bound and resolution.
It compares the model with the public date getters and compares the binary64
conversion with `Duration::try_from_secs_f64` on samples spanning every
exponent that can produce a positive, representable duration. The Lean
refinement assumes the measured target contract and the modeled standard-library
duration behavior. The conversion from decimal JSON text to binary64 by
`serde_json` and the implementation of `SystemTime` remain trust boundaries.
