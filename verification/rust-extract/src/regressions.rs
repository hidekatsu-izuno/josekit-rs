use std::path::Path;

use quote::ToTokens;
use syn::{Block, Item};

use super::{closure_body, method, require, rust_file, Check};

fn require_region(block: &Block, code: &str, context: &str) -> Check<()> {
    let expected: Block = syn::parse_str(&format!("{{ {code} }}"))
        .map_err(|err| format!("{context}: invalid source rule: {err}"))?;
    let expected: Vec<_> = expected
        .stmts
        .iter()
        .map(|stmt| stmt.to_token_stream().to_string())
        .collect();
    let actual: Vec<_> = block
        .stmts
        .iter()
        .map(|stmt| stmt.to_token_stream().to_string())
        .collect();
    if actual
        .windows(expected.len())
        .filter(|part| *part == expected)
        .count()
        == 1
    {
        Ok(())
    } else {
        Err(format!(
            "{context}: source region is missing, changed or repeated"
        ))
    }
}

fn json_jwe(file: &syn::File) -> Check<()> {
    for (name, iv) in [
        ("serialize_general_json_with_selector", "iv.as_deref()"),
        ("serialize_flattened_json_with_selector", "iv"),
    ] {
        let block = closure_body(method(file, "JweContext", name)?, "InvalidJweFormat")?;
        require_region(
            block,
            &format!(
                r#"let aad_b64 = aad
                    .filter(|bytes| !bytes.is_empty())
                    .map(util::encode_base64_urlsafe_nopad);
                let mut full_aad = String::with_capacity({{
                    let mut full_aad_capacity = 1;
                    if let Some(val) = &protected_b64 {{
                        full_aad_capacity += val.len();
                    }}
                    if let Some(val) = &aad_b64 {{
                        full_aad_capacity += val.len();
                    }}
                    full_aad_capacity
                }});
                if let Some(val) = &protected_b64 {{
                    full_aad.push_str(&val);
                }}
                if let Some(val) = &aad_b64 {{
                    full_aad.push_str(".");
                    full_aad.push_str(&val);
                }}
                let compressed;
                let content = if let Some(compression) = compression {{
                    compressed = compression.compress(payload)?;
                    &compressed
                }} else {{
                    payload
                }};
                let (ciphertext, tag) =
                    cencryption.encrypt(&key, {iv}, content, full_aad.as_bytes())?;"#
            ),
            name,
        )?;
        require_region(
            block,
            r#"if let Some(val) = aad_b64 {
                json.push_str(",\"aad\":\"");
                json.push_str(&val);
                json.push_str("\"");
            }"#,
            name,
        )?;
        require_region(
            block,
            r#"json.push_str(",\"ciphertext\":\"");
                util::encode_base64_urlsafe_nopad_buf(&ciphertext, &mut json);
                json.push_str("\"");"#,
            name,
        )?;
    }

    let general = closure_body(
        method(file, "JweContext", "serialize_general_json_with_selector")?,
        "InvalidJweFormat",
    )?;
    require_region(
        general,
        r#"json.push_str("\"recipients\":[");
        for i in 0..recipient_headers.len() {
            if i > 0 {
                json.push_str(",");
            }
            let merged = &merged_list[i];
            let header = &mut recipient_header_list[i];
            let encrypter = encrypter_list[i];
            let encrypted_key = encrypter.encrypt(&key, merged, header)?;
            json.push('{');
            let has_header = header.len() > 0;
            if has_header {
                let header_json = serde_json::to_string(header.claims_set())?;
                json.push_str("\"header\":");
                json.push_str(&header_json);
            }
            if let Some(val) = encrypted_key {
                if has_header {
                    json.push(',');
                }
                json.push_str("\"encrypted_key\":\"");
                util::encode_base64_urlsafe_nopad_buf(&val, &mut json);
                json.push_str("\"");
            }
            json.push_str("}");
        }
        json.push_str("]");"#,
        "General JSON JWE recipients",
    )?;

    let decode = closure_body(
        method(file, "JweContext", "deserialize_json_with_selector")?,
        "InvalidJweFormat",
    )?;
    require_region(
        decode,
        r#"let ciphertext = match map.remove("ciphertext") {
            Some(Value::String(val)) => util::decode_base64_urlsafe_no_pad(&val)?,
            Some(_) => bail!("The ciphertext field must be string."),
            None => bail!("The ciphertext field is required."),
        };"#,
        "JSON JWE ciphertext reader",
    )?;

    println!(
        "{}",
        r#"def jsonJweCiphertext (field : Option (Option String))
    (decode : String → Option ByteArray) : Option ByteArray :=
  match field with
  | some (some text) => decode text
  | _ => none

def jsonJweCiphertextMember (ciphertext : ByteArray) (encode : ByteArray → String) : String :=
  ",\"ciphertext\":\"" ++ encode ciphertext ++ "\""

def jsonJweExternalAad (aad : Option ByteArray) (encode : ByteArray → String) : Option String :=
  (aad.filter (fun bytes => bytes.size != 0)).map encode

def jsonJweAuthenticationInput (protectedHeader encodedAad : Option String) : String :=
  (match protectedHeader with | none => "" | some header => header) ++
  (match encodedAad with | none => "" | some aad => "." ++ aad)

def jsonJweAadMember (encodedAad : Option String) : String :=
  match encodedAad with
  | none => ""
  | some aad => ",\"aad\":\"" ++ aad ++ "\""

def jsonJweRecipient (headerLen : Nat) (header : String) (encodedKey : Option String) : String :=
  let hasHeader := 0 < headerLen
  "{" ++ (if hasHeader then "\"header\":" ++ header else "") ++
    (match encodedKey with
     | none => ""
     | some key => (if hasHeader then "," else "") ++ "\"encrypted_key\":\"" ++ key ++ "\"") ++ "}"
"#
    );
    Ok(())
}

fn date_setters(file: &syn::File) -> Check<()> {
    for (method_name, field, prefer_integer) in [
        ("set_expires_at", "exp", true),
        ("set_not_before", "nbf", false),
        ("set_issued_at", "iat", false),
    ] {
        let setter = method(file, "JwtPayload", method_name)?;
        require(
            &setter.sig,
            &format!("fn {method_name}(&mut self, value: &SystemTime)"),
            method_name,
        )?;
        require(
            &setter.block,
            &format!(r#"{{ self.set_time_claim("{field}", value, {prefer_integer}); }}"#),
            method_name,
        )?;
    }
    let setter = method(file, "JwtPayload", "set_time_claim")?;
    require(
        &setter.sig,
        "fn set_time_claim(&mut self, key: &str, value: &SystemTime, prefer_integer: bool)",
        "JWT time setter signature",
    )?;
    require(
        &setter.block,
        r#"{
            const MAX_EXACT_JSON_FLOAT_SECONDS: u64 = (1u64 << f64::MANTISSA_DIGITS) / 10;
            let duration = value.duration_since(SystemTime::UNIX_EPOCH).unwrap();
            let seconds = duration.as_secs();
            let number = if duration.subsec_nanos() == 0
                && (prefer_integer || seconds > MAX_EXACT_JSON_FLOAT_SECONDS)
            {
                Number::from(seconds)
            } else {
                Number::from_f64(duration.as_secs_f64()).unwrap()
            };
            self.claims.insert(key.to_owned(), Value::Number(number));
        }"#,
        "JWT time setter",
    )?;
    println!(
        r#"def dateIntegerEncoding (seconds nanos : Nat) (preferInteger : Bool) : Option Nat :=
  if nanos == 0 && (preferInteger || seconds > (2 ^ 53 : Nat) / 10)
  then some seconds else none
"#
    );
    Ok(())
}

fn require_struct(file: &syn::File, name: &str, code: &str) -> Check<()> {
    let Some(Item::Struct(item)) = file
        .items
        .iter()
        .find(|item| matches!(item, Item::Struct(item) if item.ident == name))
    else {
        return Err(format!("missing Rust struct {name}"));
    };
    let mut item = item.clone();
    item.attrs.retain(|attr| !attr.path().is_ident("doc"));
    require(&item, code, name)
}

fn require_trait_impl(file: &syn::File, tr: &str, ty: &str, code: &str) -> Check<()> {
    let Some(Item::Impl(item)) = file.items.iter().find(|item| {
        matches!(item,
            Item::Impl(item) if item.trait_.as_ref().is_some_and(|(_, path, _)| path.is_ident(tr))
                && item.self_ty.to_token_stream().to_string() == ty
        )
    }) else {
        return Err(format!("missing Rust implementation of {tr} for {ty}"));
    };
    require(item, code, &format!("{ty} {tr}"))
}

fn context_equality(root: &Path, jwe: &syn::File, jwt: &syn::File) -> Check<()> {
    require_struct(
        jwe,
        "JweContext",
        r#"
        #[derive(Debug, Eq, PartialEq, Clone)]
        pub struct JweContext {
            acceptable_criticals: BTreeSet<String>,
            compressions: BTreeMap<String, Box<dyn JweCompression>>,
            content_encryptions: BTreeMap<String, Box<dyn JweContentEncryption>>,
        }"#,
    )?;
    require_struct(
        jwt,
        "JwtContext",
        r#"
        #[derive(Debug, Eq, PartialEq, Clone)]
        pub struct JwtContext {
            jws_context: JwsContext,
            jwe_context: JweContext,
        }"#,
    )?;
    require_struct(
        &rust_file(root, "src/jws/jws_context.rs")?,
        "JwsContext",
        r#"
        #[derive(Debug, Eq, PartialEq, Clone)]
        pub struct JwsContext {
            acceptable_criticals: BTreeSet<String>,
        }"#,
    )?;
    require_trait_impl(
        &rust_file(root, "src/jwe/jwe_compression.rs")?,
        "PartialEq",
        "Box < dyn JweCompression >",
        "impl PartialEq for Box<dyn JweCompression> {
            fn eq(&self, other: &Self) -> bool { self.name() == other.name() }
        }",
    )?;
    require_trait_impl(
        &rust_file(root, "src/jwe/jwe_content_encryption.rs")?,
        "PartialEq",
        "Box < dyn JweContentEncryption >",
        "impl PartialEq for Box<dyn JweContentEncryption> {
            fn eq(&self, other: &Self) -> bool {
                self.name() == other.name()
                  && self.key_len() == other.key_len()
                  && self.iv_len() == other.iv_len()
            }
        }",
    )?;
    println!(
        r#"def compressionEq (left right : String) : Bool := left == right

def encryptionEq (left right : String × Nat × Nat) : Bool :=
  left.1 == right.1 && left.2.1 == right.2.1 && left.2.2 == right.2.2

-- Set and map projections have an agreed key order, with no duplicate keys.
abbrev JweConfig := List String × List (String × String) × List (String × String × Nat × Nat)

def jweContextEq (left right : JweConfig) : Bool :=
  left.1 == right.1 && left.2.1 == right.2.1 && left.2.2 == right.2.2

def jwtContextEq (left right : List String × JweConfig) : Bool :=
  left.1 == right.1 && jweContextEq left.2 right.2
"#
    );
    Ok(())
}

pub(super) fn extract(root: &Path) -> Check<()> {
    let jwe = rust_file(root, "src/jwe/jwe_context.rs")?;
    json_jwe(&jwe)?;
    date_setters(&rust_file(root, "src/jwt/jwt_payload.rs")?)?;
    context_equality(root, &jwe, &rust_file(root, "src/jwt/jwt_context.rs")?)
}
