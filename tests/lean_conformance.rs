#![cfg(not(target_family = "wasm"))]

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use josekit::jwe::{self, Dir, JweAlgorithm, JweContext, JweHeader, JweHeaderSet, A128KW};
use josekit::jwk::{alg::ed::EdKeyPair, Jwk, JwkSet, KeyPair};
use josekit::jws::{self, JwsAlgorithm, JwsContext, JwsHeader, JwsHeaderSet, HS256, HS512};
use josekit::jwt::{self, JwtContext, JwtPayload, JwtPayloadValidator};
use josekit::Value;
use serde_json::json;

#[path = "support/compact_flow.rs"]
mod compact_flow;

const SIGNING_KEY: &[u8] = &[0x42; 32];
const ENCRYPTION_KEY: &[u8] = &[0x51; 32];
const FRACTIONAL_CLAIMS: &[u8] = br#"{"iat":0.0000000015}"#;

fn observe(cases: &mut Vec<Value>, name: impl Into<String>, mut input: Value, actual: Value) {
    input["name"] = json!(name.into());
    input["actual"] = actual;
    cases.push(input);
}

#[test]
#[ignore = "requires the Lean 4 conformance checker built by verification/check.sh"]
fn public_api_matches_lean_spec() -> Result<()> {
    let checker = env::var_os("JOSEKIT_LEAN_CHECK").ok_or_else(|| {
        anyhow::anyhow!("Run verification/check.sh to build and run the Lean checker")
    })?;
    let mut cases = Vec::new();
    inspect_headers(&mut cases)?;
    compact_jws(&mut cases)?;
    compact_jwe(&mut cases)?;
    json_serializations(&mut cases)?;
    json_jwe_members(&mut cases)?;
    json_round_trip_boundaries(&mut cases)?;
    compact_flow::collect(&mut cases)?;
    external_vectors(&mut cases)?;
    validate_claims(&mut cases);
    let max_date_nanos = max_numeric_date_nanos();
    numeric_dates(&mut cases, max_date_nanos)?;
    binary64_durations(&mut cases);
    typed_numeric_dates(&mut cases, max_date_nanos)?;
    context_equality(&mut cases);
    boxed_equality(&mut cases)?;
    base64url_cases(&mut cases)?;
    jwk_sets(&mut cases)?;

    let input = serde_json::to_vec(&json!({
        "maxDateNanos": max_date_nanos.to_string(),
        "dateResolutionNanos": numeric_date_resolution_nanos(),
        "cases": cases,
    }))?;
    let mut child = Command::new(checker).stdin(Stdio::piped()).spawn()?;
    let written = child
        .stdin
        .take()
        .expect("piped checker input")
        .write_all(&input);
    let status = child.wait()?;
    if !status.success() {
        bail!("Lean conformance checker exited with {status}");
    }
    written?;
    Ok(())
}

fn max_numeric_date_nanos() -> u128 {
    let mut lower = 0;
    let mut upper = Duration::MAX.as_nanos();
    while lower < upper {
        let nanos = lower + (upper - lower).div_ceil(2);
        let duration = Duration::new(
            (nanos / 1_000_000_000) as u64,
            (nanos % 1_000_000_000) as u32,
        );
        if SystemTime::UNIX_EPOCH.checked_add(duration).is_some() {
            lower = nanos;
        } else {
            upper = nanos - 1;
        }
    }
    lower
}

fn numeric_date_resolution_nanos() -> u64 {
    // SystemTime uses nanoseconds on Unix and 100 ns ticks on Windows.
    let epoch = SystemTime::UNIX_EPOCH;
    (1..=100)
        .find(|&nanos| epoch + Duration::from_nanos(nanos) != epoch)
        .expect("expected SystemTime resolution of at most 100 ns")
}

fn numeric_date_input(value: &Value) -> Value {
    match value.as_number() {
        Some(number) => json!({
            "integerSeconds": number.as_u64(),
            "floatBits": number.as_f64().map(f64::to_bits),
        }),
        None => Value::Null,
    }
}

fn date_inputs(claims: &Value) -> Value {
    json!({
        "exp": numeric_date_input(&claims["exp"]),
        "nbf": numeric_date_input(&claims["nbf"]),
        "iat": numeric_date_input(&claims["iat"]),
    })
}

fn date_inputs_from_bytes(bytes: &[u8]) -> Value {
    date_inputs(&serde_json::from_slice(bytes).unwrap_or(Value::Null))
}

fn signed_date_inputs(wire: &str) -> Value {
    let payload = wire
        .split('.')
        .nth(1)
        .and_then(|segment| URL_SAFE_NO_PAD.decode(segment).ok());
    date_inputs_from_bytes(payload.as_deref().unwrap_or_default())
}

fn numeric_dates(cases: &mut Vec<Value>, max_date_nanos: u128) -> Result<()> {
    let last_second = (max_date_nanos / 1_000_000_000) as u64;
    let mut values = vec![
        json!(0),
        json!(0.125),
        json!(-1),
        json!(1e100),
        json!(u64::MAX),
        json!(9_007_199_254_740_993u64),
        json!(last_second),
        json!("10"),
    ];
    if let Some(second) = last_second.checked_add(1) {
        values.push(json!(second));
    }
    for text in [
        "0.000000000499",
        "0.000000000501",
        "0.0000000015",
        "0.0009765625",
        "0.0029296875",
        "0.999999999501",
        "-0.0",
        "5e-324",
        "-5e-324",
        "9007199254740993.0",
        "18446744073709551616.0",
    ] {
        values.push(serde_json::from_str(text)?);
    }
    let getters = [
        (
            "exp",
            JwtPayload::expires_at as fn(&JwtPayload) -> Option<SystemTime>,
        ),
        ("nbf", JwtPayload::not_before),
        ("iat", JwtPayload::issued_at),
    ];
    for (field, getter) in getters {
        for value in &values {
            let mut claims = josekit::Map::new();
            claims.insert(field.to_owned(), value.clone());
            let actual = JwtPayload::from_map(claims).ok().map(|payload| {
                getter(&payload)
                    .expect("a parsed NumericDate must have a SystemTime")
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .expect("a parsed NumericDate must be nonnegative")
                    .as_nanos()
                    .to_string()
            });
            observe(
                cases,
                format!("NumericDate {field}={value}"),
                json!({"kind":"numericDate","dateInput":numeric_date_input(value)}),
                json!(actual),
            );
        }
    }
    Ok(())
}

fn binary64_durations(cases: &mut Vec<Value>) {
    let mut record = |bits| {
        let actual = Duration::try_from_secs_f64(f64::from_bits(bits))
            .ok()
            .map(|duration| duration.as_nanos().to_string());
        observe(
            cases,
            format!("Duration from binary64 bits 0x{bits:016x}"),
            json!({"kind":"binary64Duration","bits":bits}),
            json!(actual),
        );
    };
    for value in [
        0.0,
        -0.0,
        f64::from_bits(1),
        f64::from_bits((1 << 63) | 1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        2f64.powi(64),
        0.0009765625,
        0.0029296875,
        0.0000000005,
        0.0000000015,
        0.9999999995,
    ] {
        for bits in (value.to_bits().saturating_sub(1))..=value.to_bits().saturating_add(1) {
            record(bits);
        }
    }
    // Sample each exponent that can produce nonzero, representable durations.
    let mut state = 0u64;
    for exponent in 992..1087 {
        for _ in 0..4 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            record((exponent << 52) | (state >> 12));
        }
    }
}

fn typed_numeric_dates(cases: &mut Vec<Value>, max_date_nanos: u128) -> Result<()> {
    let last_second = (max_date_nanos / 1_000_000_000) as u64;
    let float_limit = (1u64 << f64::MANTISSA_DIGITS) / 10;
    let dates = [
        0,
        10,
        float_limit,
        float_limit + 1,
        (1u64 << 53) + 1,
        900_719_925_474_102_272,
        last_second,
    ];
    let setters = [
        (
            "exp",
            JwtPayload::set_expires_at as fn(&mut JwtPayload, &SystemTime),
            JwtPayload::expires_at as fn(&JwtPayload) -> Option<SystemTime>,
        ),
        ("nbf", JwtPayload::set_not_before, JwtPayload::not_before),
        ("iat", JwtPayload::set_issued_at, JwtPayload::issued_at),
    ];
    for (field, set, get) in setters {
        let nanos = |payload: &JwtPayload| {
            get(payload)
                .and_then(|value| value.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos().to_string())
        };
        for seconds in dates.into_iter().filter(|&value| value <= last_second) {
            let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
            let mut payload = JwtPayload::new();
            set(&mut payload, &time);
            let claims: josekit::Map<String, Value> = serde_json::from_str(&payload.to_string())?;
            let decoded = JwtPayload::from_map(claims).ok();
            observe(
                cases,
                format!("typed NumericDate {field}={seconds}"),
                json!({"kind":"typedNumericDate","seconds":seconds}),
                json!([nanos(&payload), decoded.as_ref().and_then(nanos)]),
            );
        }
    }
    Ok(())
}

fn context_equality(cases: &mut Vec<Value>) {
    let default = JweContext::new();
    let mut without_compression = default.clone();
    without_compression.remove_compression("DEF");
    let mut without_encryption = default.clone();
    without_encryption.remove_content_encryption("A128GCM");
    let mut with_critical = default.clone();
    with_critical.add_acceptable_critical("example");
    for (changed, config) in [
        (&default.clone(), [false, false, false]),
        (&without_compression, [true, false, false]),
        (&without_encryption, [false, true, false]),
        (&with_critical, [false, false, true]),
    ] {
        observe(
            cases,
            format!("JWE context equality {config:?}"),
            json!({"kind":"contextEquality","left":[false,false,false],"right":config}),
            json!(default == *changed),
        );
    }

    let default = JwtContext::new();
    let mut with_critical = default.clone();
    with_critical.add_acceptable_critical("example");
    for (changed, has_critical) in [(&default.clone(), false), (&with_critical, true)] {
        observe(
            cases,
            format!("JWT context equality with critical={has_critical}"),
            json!({"kind":"contextEquality","left":[false],"right":[has_critical]}),
            json!(default == *changed),
        );
    }
}

fn boxed_equality(cases: &mut Vec<Value>) -> Result<()> {
    let jws = HS256.box_clone();
    let jwe = Dir.box_clone();
    for (name, left, right, actual) in [
        ("same JWS algorithm", "HS256", "HS256", jws == jws.clone()),
        (
            "different JWS algorithm",
            "HS256",
            "HS512",
            jws == HS512.box_clone(),
        ),
        ("same JWE algorithm", "dir", "dir", jwe == jwe.clone()),
        (
            "different JWE algorithm",
            "dir",
            "A128KW",
            jwe == A128KW.box_clone(),
        ),
    ] {
        observe(
            cases,
            name,
            json!({"kind":"identityEquality","left":left,"right":right}),
            json!(actual),
        );
    }

    let key = EdKeyPair::generate(josekit::jwk::Ed25519)?;
    let mut different_id = key.clone();
    different_id.set_key_id(Some("different"));
    let mut different_algorithm = key.clone();
    different_algorithm.set_algorithm(Some("EdDSA"));
    let different_key = EdKeyPair::generate(josekit::jwk::Ed25519)?;
    let original = key.box_clone();
    let identity =
        |pair: &dyn KeyPair| json!([pair.algorithm(), pair.key_id(), pair.to_der_public_key()]);
    for (name, other) in [
        ("cloned key pair", original.clone()),
        ("key pair with different key ID", different_id.box_clone()),
        (
            "key pair with different algorithm",
            different_algorithm.box_clone(),
        ),
        (
            "key pair with different public key",
            different_key.box_clone(),
        ),
    ] {
        observe(
            cases,
            name,
            json!({"kind":"identityEquality","left":identity(&*original),"right":identity(&*other)}),
            json!(original == other),
        );
    }
    Ok(())
}

fn malformed_shapes() -> [(&'static str, &'static str); 8] {
    [
        ("empty", ""),
        ("one part", "e30"),
        ("two parts", "e30."),
        ("four parts", "e30..."),
        ("six parts", "e30....."),
        ("padded header", "e30=.e30."),
        ("noncanonical base64url", "e31.e30."),
        ("non-object header", "W10.e30."),
    ]
}

fn inspect_headers(cases: &mut Vec<Value>) -> Result<()> {
    let compact_jws = sign(b"{}", json!({}), SIGNING_KEY)?;
    let compact_jwe = encrypt(b"{}", json!({"enc": "A256GCM"}))?;
    let header_only = replace_part(&compact_jws, 2, "not-a-signature!");
    for (name, wire) in [
        ("JWS", compact_jws.as_str()),
        ("JWE", compact_jwe.as_str()),
        ("inspect malformed signature", header_only.as_str()),
        ("JWS header without alg", "e30.."),
        ("JWE header without alg or enc", "e30...."),
        ("invalid UTF-8 header", "_w.."),
        ("JWS alg of wrong type", "eyJhbGciOjF9.."),
    ]
    .into_iter()
    .chain(malformed_shapes())
    {
        let actual = jwt::decode_header(wire).ok().map(|header| {
            let claims = match header.as_any().downcast_ref::<JwsHeader>() {
                Some(header) => header.claims_set(),
                None => header
                    .as_any()
                    .downcast_ref::<JweHeader>()
                    .expect("JWT header type")
                    .claims_set(),
            };
            json!(claims)
        });
        observe(
            cases,
            format!("inspect {name}"),
            json!({"kind": "inspect", "wire": wire}),
            json!(actual),
        );
    }
    Ok(())
}

fn sign(payload: &[u8], claims: Value, key: &[u8]) -> Result<String> {
    let header = JwsHeader::from_map(claims.as_object().expect("header object").clone())?;
    Ok(jws::serialize_compact(
        payload,
        &header,
        &HS256.signer_from_bytes(key)?,
    )?)
}

fn replace_part(wire: &str, index: usize, replacement: &str) -> String {
    let mut parts: Vec<_> = wire.split('.').collect();
    parts[index] = replacement;
    parts.join(".")
}

fn compact_jws(cases: &mut Vec<Value>) -> Result<()> {
    let payload = br#"{"sub":"reader"}"#;
    let normal = sign(payload, json!({"kid":"primary"}), SIGNING_KEY)?;
    let fractional = sign(FRACTIONAL_CLAIMS, json!({}), SIGNING_KEY)?;
    let without_kid = sign(payload, json!({}), SIGNING_KEY)?;
    let other_key = sign(payload, json!({"kid":"primary"}), &[0x61; 32])?;
    let empty = sign(b"", json!({}), SIGNING_KEY)?;
    let binary = sign(&[0, 255, 128], json!({}), SIGNING_KEY)?;
    let raw = sign(payload, json!({"crit":["b64"],"b64":false}), SIGNING_KEY)?;
    let critical_b64 = sign(payload, json!({"crit":["b64"],"b64":true}), SIGNING_KEY)?;
    let extension = sign(
        payload,
        json!({"crit":["example"],"example":42}),
        SIGNING_KEY,
    )?;
    let bad_claims = [
        ("array payload", sign(b"[]", json!({}), SIGNING_KEY)?),
        (
            "invalid date type",
            sign(br#"{"exp":"today"}"#, json!({}), SIGNING_KEY)?,
        ),
        (
            "negative date",
            sign(br#"{"iat":-1}"#, json!({}), SIGNING_KEY)?,
        ),
        (
            "out of range NumericDates",
            sign(
                br#"{"exp":1e100,"nbf":1e100,"iat":1e100}"#,
                json!({}),
                SIGNING_KEY,
            )?,
        ),
        (
            "invalid audience",
            sign(br#"{"aud":["reader",1]}"#, json!({}), SIGNING_KEY)?,
        ),
    ];
    let changed_payload = replace_part(&normal, 1, "e30");
    let changed_signature = replace_part(&normal, 2, "AA");
    let padded_signature = format!("{normal}=");
    let malformed_payload = replace_part(&normal, 1, "!");
    let wrong_alg = replace_part(&normal, 0, "eyJhbGciOiJIUzM4NCJ9");
    let unsecured = jwt::encode_unsecured(&JwtPayload::new(), &JwsHeader::new())?;
    let unsecured_bad_signature = replace_part(&unsecured, 2, "AA");

    let mut record = |name: &str,
                      wire: &str,
                      reference: &str,
                      alg: &str,
                      kid: Option<&str>,
                      critical: &[&str],
                      is_jwt: bool|
     -> Result<()> {
        let mut context = JwsContext::new();
        let mut jwt_context = JwtContext::new();
        for name in critical {
            context.add_acceptable_critical(name);
            jwt_context.add_acceptable_critical(name);
        }
        let mut hmac_verifier = HS256.verifier_from_bytes(SIGNING_KEY)?;
        if let Some(kid) = kid {
            hmac_verifier.set_key_id(kid);
        }
        let unsecured_verifier = jwt::None.verifier();
        let verifier: &dyn jws::JwsVerifier = match alg {
            "none" => &unsecured_verifier,
            _ => &hmac_verifier,
        };
        let actual = if is_jwt {
            json!(jwt_context
                .decode_with_verifier(wire, verifier)
                .ok()
                .map(|(payload, _)| payload.claims_set().clone()))
        } else {
            json!(context
                .deserialize_compact(wire, verifier)
                .ok()
                .map(|(payload, _)| payload))
        };
        observe(
            cases,
            format!("{} {name}", if is_jwt { "JWT" } else { "JWS" }),
            json!({"kind":"jws", "wire":wire, "reference":reference, "jwt":is_jwt,
                "dateInputs":signed_date_inputs(reference),
                "policy":{"alg":alg, "kid":kid, "critical":critical}}),
            actual,
        );
        Ok(())
    };

    for (name, wire, expected_key, critical) in [
        ("default verification", normal.as_str(), None, &[][..]),
        ("matching kid", normal.as_str(), Some("primary"), &[][..]),
        ("wrong kid", normal.as_str(), Some("secondary"), &[][..]),
        (
            "missing kid",
            without_kid.as_str(),
            Some("primary"),
            &[][..],
        ),
        ("wrong key", other_key.as_str(), None, &[][..]),
        ("wrong alg", wrong_alg.as_str(), None, &[][..]),
        ("changed payload", changed_payload.as_str(), None, &[][..]),
        (
            "changed signature",
            changed_signature.as_str(),
            None,
            &[][..],
        ),
        ("padded signature", padded_signature.as_str(), None, &[][..]),
        (
            "invalid base64url payload",
            malformed_payload.as_str(),
            None,
            &[][..],
        ),
        ("empty payload", empty.as_str(), None, &[][..]),
        ("binary payload", binary.as_str(), None, &[][..]),
        ("unsupported critical", extension.as_str(), None, &[][..]),
        (
            "accepted critical",
            extension.as_str(),
            None,
            &["example"][..],
        ),
        ("unencoded payload disabled", raw.as_str(), None, &[][..]),
        (
            "unencoded payload enabled",
            raw.as_str(),
            None,
            &["b64"][..],
        ),
    ] {
        let reference = if name == "wrong key" { &normal } else { wire };
        let reference = match name {
            "changed payload" | "changed signature" | "wrong alg" => &normal,
            _ => reference,
        };
        record(
            name,
            wire,
            reference,
            "HS256",
            expected_key,
            critical,
            false,
        )?;
    }
    for (name, wire) in malformed_shapes() {
        record(name, wire, &normal, "HS256", None, &[], false)?;
    }

    record("signed", &normal, &normal, "HS256", None, &[], true)?;
    record(
        "fractional NumericDate",
        &fractional,
        &fractional,
        "HS256",
        None,
        &[],
        true,
    )?;
    record(
        "plain header with b64 registered",
        &normal,
        &normal,
        "HS256",
        None,
        &["b64"],
        true,
    )?;
    record("b64 false", &raw, &raw, "HS256", None, &["b64"], true)?;
    record(
        "b64 true",
        &critical_b64,
        &critical_b64,
        "HS256",
        None,
        &["b64"],
        true,
    )?;
    record("unsecured", &unsecured, &unsecured, "none", None, &[], true)?;
    record(
        "unsecured with signature",
        &unsecured_bad_signature,
        &unsecured,
        "none",
        None,
        &[],
        true,
    )?;
    record(
        "none with HS256 verifier",
        &unsecured,
        &unsecured,
        "HS256",
        None,
        &[],
        true,
    )?;
    for (name, wire) in bad_claims {
        record(name, &wire, &wire, "HS256", None, &[], true)?;
    }
    Ok(())
}

fn encrypt(payload: &[u8], claims: Value) -> Result<String> {
    let header = JweHeader::from_map(claims.as_object().expect("header object").clone())?;
    Ok(jwe::serialize_compact(
        payload,
        &header,
        &Dir.encrypter_from_bytes(ENCRYPTION_KEY)?,
    )?)
}

fn compact_jwe(cases: &mut Vec<Value>) -> Result<()> {
    let payload = br#"{"iss":"issuer"}"#;
    let normal = encrypt(payload, json!({"enc":"A256GCM","kid":"primary"}))?;
    let fractional = encrypt(FRACTIONAL_CLAIMS, json!({"enc":"A256GCM"}))?;
    let no_kid = encrypt(payload, json!({"enc":"A256GCM"}))?;
    let cbc = encrypt(b"", json!({"enc":"A128CBC-HS256","zip":"DEF"}))?;
    let critical = encrypt(
        payload,
        json!({"enc":"A256GCM","crit":["example"],"example":1}),
    )?;
    let non_json = encrypt(b"[]", json!({"enc":"A256GCM"}))?;
    let mut record = |name: &str,
                      wire: &str,
                      reference: &str,
                      plaintext: Option<&[u8]>,
                      kid: Option<&str>,
                      options: &[&str],
                      is_jwt: bool,
                      wrong_key: bool|
     -> Result<()> {
        let mut context = JweContext::new();
        let mut jwt_context = JwtContext::new();
        for name in options {
            context.add_acceptable_critical(name);
            jwt_context.add_acceptable_critical(name);
        }
        let key = if wrong_key {
            &[0x62; 32][..]
        } else {
            ENCRYPTION_KEY
        };
        let mut decrypter = Dir.decrypter_from_bytes(key)?;
        if let Some(kid) = kid {
            decrypter.set_key_id(kid);
        }
        let actual = if is_jwt {
            json!(jwt_context
                .decode_with_decrypter(wire, &decrypter)
                .ok()
                .map(|(payload, _)| payload.claims_set().clone()))
        } else {
            json!(context
                .deserialize_compact(wire, &decrypter)
                .ok()
                .map(|(payload, _)| payload))
        };
        observe(
            cases,
            format!("{} {name}", if is_jwt { "JWT/JWE" } else { "JWE" }),
            json!({"kind":"jwe", "wire":wire, "reference":reference, "plaintext":plaintext,
                "dateInputs":date_inputs_from_bytes(plaintext.unwrap_or_default()),
                "jwt":is_jwt, "policy":{"alg":"dir", "kid":kid, "critical":options}}),
            actual,
        );
        Ok(())
    };

    record(
        "valid",
        &normal,
        &normal,
        Some(payload),
        None,
        &[],
        false,
        false,
    )?;
    record(
        "matching kid",
        &normal,
        &normal,
        Some(payload),
        Some("primary"),
        &[],
        false,
        false,
    )?;
    record(
        "wrong kid",
        &normal,
        &normal,
        Some(payload),
        Some("secondary"),
        &[],
        false,
        false,
    )?;
    record(
        "missing kid",
        &no_kid,
        &no_kid,
        Some(payload),
        Some("primary"),
        &[],
        false,
        false,
    )?;
    record("wrong key", &normal, &normal, None, None, &[], false, true)?;
    record(
        "CBC-HMAC with DEF",
        &cbc,
        &cbc,
        Some(b""),
        None,
        &[],
        false,
        false,
    )?;
    record(
        "unsupported critical",
        &critical,
        &critical,
        Some(payload),
        None,
        &[],
        false,
        false,
    )?;
    record(
        "accepted critical",
        &critical,
        &critical,
        Some(payload),
        None,
        &["example"],
        false,
        false,
    )?;
    for (name, index, replacement) in [
        (
            "changed protected header",
            0,
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0",
        ),
        (
            "unknown content encryption",
            0,
            "eyJhbGciOiJkaXIiLCJlbmMiOiJ1bmtub3duIn0",
        ),
        ("invalid encrypted key", 1, "AA"),
        ("missing IV", 2, ""),
        ("changed ciphertext", 3, "AA"),
        ("missing tag", 4, ""),
        ("padded tag", 4, "AA=="),
    ] {
        record(
            name,
            &replace_part(&normal, index, replacement),
            &normal,
            Some(payload),
            None,
            &[],
            false,
            false,
        )?;
    }
    for (name, wire) in malformed_shapes() {
        record(name, wire, &normal, Some(payload), None, &[], false, false)?;
    }
    record(
        "encrypted claims",
        &normal,
        &normal,
        Some(payload),
        None,
        &[],
        true,
        false,
    )?;
    record(
        "encrypted fractional NumericDate",
        &fractional,
        &fractional,
        Some(FRACTIONAL_CLAIMS),
        None,
        &[],
        true,
        false,
    )?;
    record(
        "encrypted non-object",
        &non_json,
        &non_json,
        Some(b"[]"),
        None,
        &[],
        true,
        false,
    )?;
    let out_of_range = br#"{"exp":1e100}"#;
    let wire = encrypt(out_of_range, json!({"enc":"A256GCM"}))?;
    record(
        "encrypted out of range NumericDate",
        &wire,
        &wire,
        Some(out_of_range),
        None,
        &[],
        true,
        false,
    )?;
    Ok(())
}

fn json_serializations(cases: &mut Vec<Value>) -> Result<()> {
    let payload = b"JSON serialization";
    let signer = HS256.signer_from_bytes(SIGNING_KEY)?;
    let verifier = HS256.verifier_from_bytes(SIGNING_KEY)?;
    let mut header = JwsHeaderSet::new();
    header.set_key_id("primary", true);
    header.set_token_type("example", false);
    let flattened: Value =
        serde_json::from_str(&jws::serialize_flattened_json(payload, &header, &signer)?)?;
    let general: Value = serde_json::from_str(&jws::serialize_general_json(
        payload,
        &[(&header, &signer), (&header, &signer)],
    )?)?;
    let mut overlap = flattened.clone();
    overlap["header"]["kid"] = json!("primary");
    let mut unprotected_crit = flattened.clone();
    unprotected_crit["header"]["crit"] = json!(["example"]);
    let mut changed_payload = flattened.clone();
    changed_payload["payload"] = json!("e30");
    for (name, wire, reference) in [
        ("flattened", &flattened, &flattened),
        ("general", &general, &general),
        ("duplicate kid", &overlap, &flattened),
        ("unprotected crit", &unprotected_crit, &flattened),
        ("changed payload", &changed_payload, &flattened),
    ] {
        let actual = jws::deserialize_json(serde_json::to_vec(wire)?, &verifier)
            .ok()
            .map(|(payload, _)| payload);
        observe(
            cases,
            format!("JWS JSON {name}"),
            json!({"kind":"jsonJws", "wire":wire,
            "reference":reference, "policy":{"alg":"HS256","kid":null,"critical":[]}}),
            json!(actual),
        );
    }

    let encrypter = Dir.encrypter_from_bytes(ENCRYPTION_KEY)?;
    let decrypter = Dir.decrypter_from_bytes(ENCRYPTION_KEY)?;
    let mut shared = JweHeaderSet::new();
    shared.set_content_encryption("A256GCM", true);
    shared.set_token_type("example", false);
    let mut recipient = JweHeader::new();
    recipient.set_key_id("primary");
    let aad = Some(&b"external data"[..]);
    let flattened: Value = serde_json::from_str(&jwe::serialize_flattened_json(
        payload,
        Some(&shared),
        Some(&recipient),
        aad,
        &encrypter,
    )?)?;
    let general: Value = serde_json::from_str(&jwe::serialize_general_json(
        payload,
        Some(&shared),
        &[(Some(&recipient), &encrypter)],
        aad,
    )?)?;
    let mut overlap = flattened.clone();
    overlap["header"]["typ"] = json!("example");
    let mut unprotected_crit = flattened.clone();
    unprotected_crit["unprotected"]["crit"] = json!(["example"]);
    let mut changed_aad = flattened.clone();
    changed_aad["aad"] = json!("e30");
    let mut missing_iv = flattened.clone();
    missing_iv
        .as_object_mut()
        .expect("JWE JSON object")
        .remove("iv");
    let mut record = |name: &str,
                      wire: &Value,
                      reference: &Value,
                      plaintext: &[u8]|
     -> Result<()> {
        let actual = jwe::deserialize_json(&serde_json::to_string(wire)?, &decrypter)
            .ok()
            .map(|(payload, _)| payload);
        observe(
            cases,
            format!("JWE JSON {name}"),
            json!({"kind":"jsonJwe","wire":wire,
            "reference":reference,"plaintext":plaintext,"policy":{"alg":"dir","kid":null,"critical":[]}}),
            json!(actual),
        );
        Ok(())
    };
    for (name, wire, reference) in [
        ("flattened", &flattened, &flattened),
        ("general", &general, &general),
        ("duplicate typ", &overlap, &flattened),
        ("unprotected crit", &unprotected_crit, &flattened),
        ("changed AAD", &changed_aad, &flattened),
        ("missing IV", &missing_iv, &flattened),
    ] {
        record(name, wire, reference, payload)?;
    }
    for (description, plaintext, aad) in [
        ("empty ciphertext", &b""[..], None),
        ("empty external AAD", &payload[..], Some(&b""[..])),
    ] {
        let flattened: Value = serde_json::from_str(&jwe::serialize_flattened_json(
            plaintext,
            Some(&shared),
            Some(&recipient),
            aad,
            &encrypter,
        )?)?;
        let general: Value = serde_json::from_str(&jwe::serialize_general_json(
            plaintext,
            Some(&shared),
            &[(Some(&recipient), &encrypter)],
            aad,
        )?)?;
        record(
            &format!("flattened {description}"),
            &flattened,
            &flattened,
            plaintext,
        )?;
        record(
            &format!("general {description}"),
            &general,
            &general,
            plaintext,
        )?;
    }
    shared.set_algorithm("dir", true);
    let general: Value = serde_json::from_str(&jwe::serialize_general_json(
        payload,
        Some(&shared),
        &[(None, &encrypter)],
        None,
    )?)?;
    record(
        "general with an empty recipient",
        &general,
        &general,
        payload,
    )?;
    Ok(())
}

fn json_jwe_members(cases: &mut Vec<Value>) -> Result<()> {
    let mut shared = JweHeaderSet::new();
    shared.set_content_encryption("A256GCM", true);
    shared.set_algorithm("dir", true);
    let direct = Dir.encrypter_from_bytes(ENCRYPTION_KEY)?;
    let mut recipient_header = JweHeader::new();
    recipient_header.set_key_id("recipient");

    let mut record = |name: String, wire: &str, aad: Option<&[u8]>, header, key, empty| {
        let wire: Value = serde_json::from_str(wire)?;
        let recipient = wire
            .get("recipients")
            .map(|items| &items[0])
            .unwrap_or(&wire);
        let decoded_aad = wire
            .get("aad")
            .map(|value| -> Result<_> {
                let encoded = value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("non-string AAD"))?;
                Ok(URL_SAFE_NO_PAD.decode(encoded)?)
            })
            .transpose()?;
        observe(
            cases,
            name,
            json!({
                "kind":"jsonJweMembers","aad":aad,"recipientHeader":header,
                "encryptedKey":key,"emptyPlaintext":empty
            }),
            json!({
                "aad":decoded_aad,"recipientHeader":recipient.get("header").is_some(),
                "encryptedKey":recipient.get("encrypted_key").is_some(),
                "emptyCiphertext":wire["ciphertext"].as_str() == Some("")
            }),
        );
        Ok::<_, anyhow::Error>(())
    };

    for payload in [&b""[..], &b"payload"[..]] {
        for aad in [None, Some(&b""[..]), Some(&b"external data"[..])] {
            let general =
                jwe::serialize_general_json(payload, Some(&shared), &[(None, &direct)], aad)?;
            let flattened = jwe::serialize_flattened_json(
                payload,
                Some(&shared),
                Some(&recipient_header),
                aad,
                &direct,
            )?;
            record(
                format!("General JSON JWE members {payload:?}, {aad:?}"),
                &general,
                aad,
                false,
                false,
                payload.is_empty(),
            )?;
            record(
                format!("Flattened JSON JWE members {payload:?}, {aad:?}"),
                &flattened,
                aad,
                true,
                false,
                payload.is_empty(),
            )?;
        }
    }

    shared.set_algorithm("A128KW", true);
    let wrapped = A128KW.encrypter_from_bytes(&ENCRYPTION_KEY[..16])?;
    let token = jwe::serialize_general_json(b"payload", Some(&shared), &[(None, &wrapped)], None)?;
    record(
        "General JSON JWE recipient with only an encrypted key".to_owned(),
        &token,
        None,
        false,
        true,
        false,
    )?;
    Ok(())
}

fn json_round_trip_boundaries(cases: &mut Vec<Value>) -> Result<()> {
    let payload = "quote \" and line\nあ".as_bytes();
    let signer = HS256.signer_from_bytes(SIGNING_KEY)?;
    let verifier = HS256.verifier_from_bytes(SIGNING_KEY)?;
    let other = HS256.signer_from_bytes(ENCRYPTION_KEY)?;
    let mut skipped = JwsHeaderSet::new();
    skipped.set_key_id("skip", true);
    let mut selected = JwsHeaderSet::new();
    selected.set_key_id("match", true);
    assert!(jws::serialize_general_json(payload, &[]).is_err());
    for raw in [false, true] {
        let mut context = JwsContext::new();
        if raw {
            context.add_acceptable_critical("b64");
            for header in [&mut skipped, &mut selected] {
                header.set_critical(&vec!["b64"]);
                header.set_base64url_encode_payload(false);
            }
        }
        let flattened = context.serialize_flattened_json(payload, &selected, &signer)?;
        let general =
            context.serialize_general_json(payload, &[(&skipped, &other), (&selected, &signer)])?;
        for (name, wire) in [("flattened", flattened), ("general", general)] {
            let (actual, header) =
                context.deserialize_json_with_selector(&wire, |header| {
                    Ok((header.key_id() == Some("match"))
                        .then_some(&verifier as &dyn jws::JwsVerifier))
                })?;
            observe(
                cases,
                format!("JSON JWS {name} round trip raw={raw}"),
                json!({"kind":"jsonJwsSelected","wire":serde_json::from_str::<Value>(&wire)?,
                    "kid":"match","plaintext":payload}),
                json!([actual, header.key_id()]),
            );
        }
    }

    let encrypter = Dir.encrypter_from_bytes(ENCRYPTION_KEY)?;
    let mut decrypter = Dir.decrypter_from_bytes(ENCRYPTION_KEY)?;
    decrypter.set_key_id("match");
    let mut without_kid = JweHeader::new();
    without_kid.set_content_encryption("A256GCM");
    without_kid.set_algorithm("dir");
    let mut with_kid = without_kid.clone();
    with_kid.set_key_id("match");
    for aad in [Some(&b"outside"[..]), Some(&b""[..]), None] {
        let flattened =
            jwe::serialize_flattened_json(payload, None, Some(&without_kid), aad, &encrypter)?;
        let general = jwe::serialize_general_json(
            payload,
            None,
            &[
                (Some(&without_kid), &encrypter),
                (Some(&with_kid), &encrypter),
            ],
            aad,
        )?;
        for (name, wire) in [
            ("flattened fallback", flattened),
            ("general explicit", general),
        ] {
            let (actual, header) = jwe::deserialize_json(&wire, &decrypter)?;
            let wire: Value = serde_json::from_str(&wire)?;
            assert!(wire.get("protected").is_none());
            observe(
                cases,
                format!("JSON JWE {name} round trip AAD={aad:?}"),
                json!({"kind":"jsonJweSelected","wire":wire,"kid":"match","plaintext":payload}),
                json!([actual, header.key_id()]),
            );
        }
    }
    Ok(())
}

fn external_vectors(cases: &mut Vec<Value>) -> Result<()> {
    let wire = include_str!("../data/jwt/HS256.jwt");
    let key = Jwk::from_bytes(include_bytes!("../data/jwk/oct_512bit_private.jwk"))?;
    let verifier = HS256.verifier_from_jwk(&key)?;
    let actual = jwt::decode_with_verifier(wire, &verifier)
        .ok()
        .map(|(payload, _)| payload.claims_set().clone());
    observe(
        cases,
        "external HS256 JWT",
        json!({"kind":"jws", "wire":wire, "dateInputs":signed_date_inputs(wire),
        "reference":wire, "jwt":true, "policy":{"alg":"HS256","kid":null,"critical":[]}}),
        json!(actual),
    );

    let wire = include_str!("../data/jwt/dir_A256GCM_DEF.jwt");
    let key = Jwk::from_bytes(include_bytes!("../data/jwk/oct_256bit_private.jwk"))?;
    let decrypter = Dir.decrypter_from_jwk(&key)?;
    let plaintext: &[u8] = br#"{"iss":"joe","exp":1300819380,"http://example.com/is_root":true}"#;
    let actual = jwt::decode_with_decrypter(wire, &decrypter)
        .ok()
        .map(|(payload, _)| payload.claims_set().clone());
    observe(
        cases,
        "external dir A256GCM DEF JWT",
        json!({"kind":"jwe", "wire":wire,
        "reference":wire, "jwt":true, "plaintext":plaintext,
        "dateInputs":date_inputs_from_bytes(plaintext),
        "policy":{"alg":"dir","kid":null,"critical":[]}}),
        json!(actual),
    );
    Ok(())
}

fn validate_claims(cases: &mut Vec<Value>) {
    let mut validator = JwtPayloadValidator::new();
    let epoch = SystemTime::UNIX_EPOCH;
    validator.set_base_time(epoch + Duration::from_secs(10));
    validator.set_min_issued_time(epoch + Duration::from_secs(3));
    validator.set_max_issued_time(epoch + Duration::from_secs(7));
    validator.set_audience("reader");
    validator.set_issuer("issuer");
    validator.set_claim("custom", json!({"scope":["read"]}));

    let mut record = |name: String, claims: Value| {
        let accepted = claims.as_object().is_some_and(|object| {
            JwtPayload::from_map(object.clone()).is_ok_and(|p| validator.validate(&p).is_ok())
        });
        observe(
            cases,
            name,
            json!({"kind":"claims", "claims":claims, "dateInputs":date_inputs(&claims), "policy":{
                "base":10_000_000_000u64, "minIssued":3_000_000_000u64, "maxIssued":7_000_000_000u64,
                "audience":"reader", "required":{"iss":"issuer","custom":{"scope":["read"]}}
            }}),
            json!(accepted),
        );
    };

    let baseline = json!({"iss":"issuer","custom":{"scope":["read"]}});
    for nbf in [None, Some(9.5), Some(10.0), Some(10.5)] {
        for exp in [None, Some(9.5), Some(10.0), Some(10.5)] {
            for iat in [None, Some(2.5), Some(3.0), Some(5.0), Some(7.0), Some(7.5)] {
                let mut claims = baseline.clone();
                for (name, value) in [("nbf", nbf), ("exp", exp), ("iat", iat)] {
                    if let Some(value) = value {
                        claims[name] = json!(value);
                    }
                }
                record(
                    format!("claims nbf={nbf:?} exp={exp:?} iat={iat:?}"),
                    claims,
                );
            }
        }
    }
    for (field, value) in [
        ("aud", json!("reader")),
        ("aud", json!(["other", "reader"])),
        ("aud", json!("other")),
        ("aud", json!([])),
        ("aud", json!([1])),
        ("iss", json!("other")),
        ("iss", json!(1)),
        ("exp", json!(-1)),
        ("exp", json!(1e100)),
        ("exp", json!(10.000_000_000_4)),
        ("exp", json!(10.000_000_100_6)),
        ("custom", json!({"scope":["write"]})),
        ("custom", Value::Null),
    ] {
        let mut claims = baseline.clone();
        claims[field] = value.clone();
        record(format!("claims {field}={value}"), claims);
    }
    record("missing required claim".into(), json!({"iss":"issuer"}));
    record("non-object claims".into(), json!([]));
}

fn base64url_cases(cases: &mut Vec<Value>) -> Result<()> {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for prefix in ["A", "AB", "ABC"] {
        for last in alphabet.chars().chain(['=', '+', '/', ' ', 'é']) {
            let encoded = format!("{prefix}{last}");
            let value = json!({"kty":"oct","k":encoded});
            let actual = Jwk::from_bytes(serde_json::to_vec(&value)?)
                .ok()
                .and_then(|key| key.key_value());
            observe(
                cases,
                format!("Base64url {encoded:?}"),
                json!({"kind":"base64url","encoded":encoded}),
                json!(actual),
            );
        }
    }
    Ok(())
}

fn jwk_sets(cases: &mut Vec<Value>) -> Result<()> {
    let a = json!({"kty":"oct","kid":"shared","k":"AA"});
    let b = json!({"kty":"oct","kid":"shared","k":"AQ"});
    let c = json!({"kty":"oct","kid":"other","k":"Ag"});
    let no_kid = json!({"kty":"oct","k":"Aw"});
    let empty_kid = json!({"kty":"oct","kid":"","k":"BA"});
    for (name, value) in [
        ("valid", a.clone()),
        ("no kid", no_kid.clone()),
        ("missing kty", json!({})),
        ("invalid kid", json!({"kty":"oct","kid":7})),
        ("noncanonical k", json!({"kty":"oct","k":"AB"})),
        ("invalid key_ops", json!({"kty":"oct","key_ops":["sign",0]})),
        ("extension", json!({"kty":"example","data":42})),
    ] {
        let actual = Jwk::from_bytes(serde_json::to_vec(&value)?).is_ok();
        observe(
            cases,
            format!("JWK {name}"),
            json!({"kind":"jwk","value":value}),
            json!(actual),
        );
    }
    let initial = json!({"keys":[a, c, b, a, no_kid, empty_kid],"extra":"metadata"});
    for (name, value) in [
        ("empty", json!({"keys":[]})),
        ("populated", initial.clone()),
        ("missing keys", json!({})),
        ("invalid keys", json!({"keys":1})),
        ("invalid member", json!({"keys":[a,[]]})),
        ("invalid JWK", json!({"keys":[{}]})),
    ] {
        let actual = JwkSet::from_bytes(serde_json::to_vec(&value)?).is_ok();
        observe(
            cases,
            format!("JWK Set {name}"),
            json!({"kind":"keySet","value":value}),
            json!(actual),
        );
    }

    record_key_set_trace(
        cases,
        "JWK Set ordered mutation trace",
        &initial,
        &[
            ("inspect", &a),
            ("remove", &a),
            ("push", &b),
            ("remove", &c),
            ("remove", &no_kid),
            ("remove", &a),
            ("remove", &a),
            ("push", &a),
            ("remove", &empty_kid),
            ("push", &empty_kid),
        ],
    )?;
    let choices = [("push", &a), ("push", &b), ("remove", &a), ("remove", &b)];
    let empty = json!({"keys":[]});
    for first in choices {
        for second in choices {
            for third in choices {
                for fourth in choices {
                    let steps = [first, second, third, fourth];
                    let label = steps
                        .map(|(action, key)| format!("{action} {}", key["k"]))
                        .join(", ");
                    record_key_set_trace(cases, format!("JWK Set trace {label}"), &empty, &steps)?;
                }
            }
        }
    }
    Ok(())
}

fn record_key_set_trace(
    cases: &mut Vec<Value>,
    name: impl Into<String>,
    initial: &Value,
    steps: &[(&str, &Value)],
) -> Result<()> {
    let mut keys = JwkSet::from_bytes(serde_json::to_vec(initial)?)?;
    let queries = ["shared", "other", "", "missing"];
    let mut operations = Vec::new();
    let mut snapshots = Vec::new();
    for &(action, value) in steps {
        let key = Jwk::from_bytes(serde_json::to_vec(value)?)?;
        match action {
            "push" => keys.push_key(key),
            "remove" => keys.remove_key(&key),
            _ => {}
        }
        operations.push(json!({"action":action,"key":value}));
        let displayed: Value = serde_json::from_str(&keys.to_string())?;
        let lookups: Vec<_> = queries.iter().map(|id| keys.get(id)).collect();
        snapshots.push(json!({"keys":keys.keys(), "mapKeys":keys.as_ref()["keys"],
            "displayKeys":displayed["keys"], "lookups":lookups}));
    }
    observe(
        cases,
        name,
        json!({"kind":"keySetTrace",
        "initial":initial, "queries":queries, "operations":operations}),
        json!(snapshots),
    );
    Ok(())
}
