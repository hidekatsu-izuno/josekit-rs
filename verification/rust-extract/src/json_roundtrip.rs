use std::path::Path;

use syn::{Block, Expr, Pat, Stmt};

use super::{
    closure_body, free_function, method, regressions::require_region, require, rust_file, Check,
};

fn loop_body<'a>(block: &'a Block, iterator: &str) -> Check<&'a Block> {
    let mut matching = block.stmts.iter().filter_map(|stmt| match stmt {
        Stmt::Expr(Expr::ForLoop(loop_expr), _) => {
            require(&*loop_expr.expr, iterator, "JSON reader loop").ok()?;
            Some(&loop_expr.body)
        }
        _ => None,
    });
    match (matching.next(), matching.next()) {
        (Some(body), None) => Ok(body),
        _ => Err(format!(
            "expected exactly one JSON reader loop over {iterator}"
        )),
    }
}

fn jwe_decrypt_body(block: &Block) -> Check<&Block> {
    let mut matching = block.stmts.iter().filter_map(|stmt| match stmt {
        Stmt::Local(local)
            if matches!(&local.pat, Pat::Ident(pattern) if pattern.ident == "decrypt_recipient") =>
        {
            let Expr::Closure(closure) = &*local.init.as_ref()?.expr else {
                return None;
            };
            let Expr::Block(body) = &*closure.body else {
                return None;
            };
            Some(&body.block)
        }
        _ => None,
    });
    match (matching.next(), matching.next()) {
        (Some(body), None) => Ok(body),
        _ => Err("expected exactly one JSON JWE decryption callback".into()),
    }
}

pub(super) fn extract(root: &Path) -> Check<()> {
    let jws = rust_file(root, "src/jws/jws_context.rs")?;
    let jwe = rust_file(root, "src/jwe/jwe_context.rs")?;
    let jws_reader = closure_body(
        method(&jws, "JwsContext", "deserialize_json_with_selector")?,
        "InvalidJwsFormat",
    )?;
    let jwe_reader = closure_body(
        method(&jwe, "JweContext", "deserialize_json_with_selector")?,
        "InvalidJweFormat",
    )?;
    for (reader, context) in [(jws_reader, "JWS"), (jwe_reader, "JWE")] {
        require_region(
            reader,
            "let input = input.as_ref();
             let mut map: Map<String, Value> = serde_json::from_slice(input)?;",
            &format!("JSON {context} parser"),
        )?;
    }
    require_region(
        closure_body(
            method(&jws, "JwsContext", "serialize_general_json_with_selecter")?,
            "InvalidJwsFormat",
        )?,
        r#"if headers.is_empty() {
    bail!("A JWS must have at least one signature.");
}
let mut payload_modes = headers.iter().map(|header| {
    let protected = header.claims_set(true);
    matches!(protected.get("b64"), Some(Value::Bool(false)))
        && matches!(protected.get("crit"), Some(Value::Array(names))
            if names.iter().any(|name| name == "b64"))
});
let unencoded = payload_modes.next().unwrap_or(false);
if payload_modes.any(|mode| mode != unencoded) {
    bail!("The JWS b64 header claim must be the same for all signatures.");
}
let payload_b64;
let payload = if unencoded {
    std::str::from_utf8(payload)?
} else {
    payload_b64 = util::encode_base64_urlsafe_nopad(payload);
    &payload_b64
};

let mut signatures = Vec::with_capacity(headers.len());"#,
        "General JWS payload",
    )?;
    require_region(
        closure_body(
            method(&jws, "JwsContext", "serialize_general_json_with_selecter")?,
            "InvalidJwsFormat",
        )?,
        r#"for (i, header) in headers.iter().enumerate() {
    let merged_map = header.to_map();
    let merged = JwsHeader::from_map(merged_map)?;
    let signer = match selector(i, &merged) {
        Some(val) => val,
        None => bail!("A signer is not found."),
    };

    let mut protected_map = header.claims_set(true).clone();

    match merged.algorithm() {
        Some(val) if val == signer.algorithm().name() => {}
        Some(_) => bail!("A signer is unmatched."),
        None => {
            protected_map.insert(
                "alg".to_string(),
                Value::String(signer.algorithm().name().to_string()),
            );
        }
    }

    if let None = merged.key_id() {
        if let Some(key_id) = signer.key_id() {
            protected_map.insert("kid".to_string(), Value::String(key_id.to_string()));
        }
    }

    let protected_bytes = serde_json::to_vec(&protected_map)?;
    let protected_b64 = util::encode_base64_urlsafe_nopad(&protected_bytes);
    let signature = json_jws_signature(
        protected_b64,
        header.claims_set(false),
        payload,
        signer,
        false,
    )?;
    signatures.push(Value::Object(signature));
}

let mut json = Map::new();
json.insert("signatures".to_owned(), Value::Array(signatures));
json.insert("payload".to_owned(), Value::String(payload.to_owned()));
Ok(serde_json::to_string(&json)?)"#,
        "General JWS signatures and envelope",
    )?;
    require_region(
        closure_body(
            method(&jws, "JwsContext", "serialize_flattened_json_with_selector")?,
            "InvalidJwsFormat",
        )?,
        r#"let unencoded = matches!(protected_map.get("b64"), Some(Value::Bool(false)))
    && matches!(protected_map.get("crit"), Some(Value::Array(names))
        if names.iter().any(|name| name == "b64"));
let payload_b64;
let payload = if unencoded {
    std::str::from_utf8(payload)?
} else {
    payload_b64 = util::encode_base64_urlsafe_nopad(payload);
    &payload_b64
};

let json = json_jws_signature(
    protected_b64,
    header.claims_set(false),
    payload,
    signer,
    true,
)?;
Ok(serde_json::to_string(&json)?)"#,
        "Flattened JWS payload and envelope",
    )?;
    require_region(
        jws_reader,
        r#"let payload_b64 = match map.remove("payload") {
    Some(Value::String(val)) => val,
    Some(_) => bail!("The payload field must be string."),
    None => bail!("The payload field is required."),
};

let signatures = match map.remove("signatures") {
    Some(Value::Array(vals)) => {
        let mut vec = Vec::with_capacity(vals.len());
        for val in vals {
            if let Value::Object(val) = val {
                vec.push(val);
            } else {
                bail!("The signatures field must be a array of object.");
            }
        }
        vec
    }
    Some(_) => bail!("The signatures field must be a array."),
    None => {
        let mut vec = Vec::with_capacity(1);
        vec.push(map);
        vec
    }
};"#,
        "JWS envelope reader",
    )?;
    require_region(
        closure_body(
            method(&jwe, "JweContext", "serialize_general_json_with_selector")?,
            "InvalidJweFormat",
        )?,
        r#"let mut json = json_jwe_headers(protected_b64, header);
let mut recipients = Vec::with_capacity(recipient_headers.len());
for i in 0..recipient_headers.len() {
    let merged = &merged_list[i];
    let header = &mut recipient_header_list[i];
    let encrypter = encrypter_list[i];
    let encrypted_key = encrypter.encrypt(&key, merged, header)?;

    let mut recipient = Map::new();
    json_jwe_recipient(&mut recipient, Some(header), encrypted_key.as_deref());
    recipients.push(Value::Object(recipient));
}
json.insert("recipients".to_owned(), Value::Array(recipients));
json_jwe_content(
    &mut json,
    aad_b64,
    iv.as_deref(),
    &ciphertext,
    tag.as_deref(),
);
Ok(serde_json::to_string(&json)?)"#,
        "General JWE envelope",
    )?;
    require_region(
        closure_body(
            method(&jwe, "JweContext", "serialize_flattened_json_with_selector")?,
            "InvalidJweFormat",
        )?,
        r#"let mut json = json_jwe_headers(protected_b64, header);
json_jwe_recipient(&mut json, recipient_header, encrypted_key.as_deref());
json_jwe_content(&mut json, aad_b64, iv, &ciphertext, tag.as_deref());
Ok(serde_json::to_string(&json)?)"#,
        "Flattened JWE envelope",
    )?;
    require_region(
        jwe_reader,
        r#"let (protected, protected_b64) = match map.remove("protected") {
    Some(Value::String(val)) => {
        if val.len() == 0 {
            bail!("The protected field must be empty.");
        }
        let vec = util::decode_base64_urlsafe_no_pad(&val)?;
        let json: Map<String, Value> = serde_json::from_slice(&vec)?;
        (Some(json), Some(val))
    }
    Some(_) => bail!("The protected field must be a string."),
    None => (None, None),
};
let unprotected = match map.remove("unprotected") {
    Some(Value::Object(val)) => {
        if val.contains_key("crit") {
            bail!("The JWE crit header claim must be in protected.");
        }
        if val.len() == 0 {
            bail!("The unprotected field must be empty.");
        }
        Some(val)
    }
    Some(_) => bail!("The JWE unprotected field must be string."),
    None => None,
};
let aad_b64 = match map.remove("aad") {
    Some(Value::String(val)) => {
        if val.len() == 0 {
            bail!("The JWE aad field must be empty.");
        } else if !util::is_base64_urlsafe_nopad(&val) {
            bail!("The JWE aad field must be a base64 string.");
        }
        Some(val)
    }
    Some(_) => bail!("The JWE aad field must be string."),
    None => None,
};
let iv_vec;
let iv = match map.remove("iv") {
    Some(Value::String(val)) => {
        if val.len() == 0 {
            bail!("The iv field must be empty.");
        }
        iv_vec = util::decode_base64_urlsafe_no_pad(&val)?;
        Some(iv_vec.as_slice())
    }
    Some(_) => bail!("The iv field must be string."),
    None => None,
};
let ciphertext = match map.remove("ciphertext") {
    Some(Value::String(val)) => util::decode_base64_urlsafe_no_pad(&val)?,
    Some(_) => bail!("The ciphertext field must be string."),
    None => bail!("The ciphertext field is required."),
};
let tag_vec;
let tag = match map.remove("tag") {
    Some(Value::String(val)) => {
        if val.len() == 0 {
            bail!("The tag field must be empty.");
        }
        tag_vec = util::decode_base64_urlsafe_no_pad(&val)?;
        Some(tag_vec.as_slice())
    }
    Some(_) => bail!("The tag field must be string."),
    None => None,
};

let recipients = match map.remove("recipients") {
    Some(Value::Array(vals)) => {
        if vals.len() == 0 {
            bail!("The recipients field must be empty.");
        }
        let mut vec = Vec::with_capacity(vals.len());
        for val in vals {
            if let Value::Object(val) = val {
                vec.push(val);
            } else {
                bail!("The recipients field must be a array of object.");
            }
        }
        vec
    }
    Some(_) => bail!("The recipients field must be a array."),
    None => {
        let mut vec = Vec::with_capacity(1);
        vec.push(map);
        vec
    }
};

let mut full_aad = protected_b64.unwrap_or_default();
if let Some(val) = aad_b64 {
    full_aad.push('.');
    full_aad.push_str(&val);
}"#,
        "JWE envelope reader and AAD",
    )?;
    require_region(
        jwe_reader,
        r#"let mut recipients_without_kid = Vec::new();
for mut recipient in recipients {
    let encrypted_key = match recipient.remove("encrypted_key") {
        Some(Value::String(val)) => {
            if val.len() == 0 {
                bail!("The encrypted_key field must be empty.");
            }
            Some(util::decode_base64_urlsafe_no_pad(&val)?)
        }
        Some(_) => bail!("The encrypted_key field must be a string."),
        None => None,
    };

    let recipient_header = match recipient.remove("header") {
        Some(Value::Object(val)) => val,
        Some(_) => bail!("The protected field must be a object."),
        None => Map::new(),
    };
    let merged = merge_header(&recipient_header)?;

    let decrypter = match selector(&merged)? {
        Some(val) => val,
        None => continue,
    };

    // Give an explicit key ID precedence over an omitted one.
    if decrypter.key_id().is_some() && merged.key_id().is_none() {
        recipients_without_kid.push((decrypter, encrypted_key, recipient_header));
        continue;
    }

    let content = decrypt_recipient(decrypter, encrypted_key.as_deref(), &merged)?;
    return Ok((content, merged));
}

let mut first_error = None;
for (decrypter, encrypted_key, recipient_header) in recipients_without_kid {
    let header = merge_header(&recipient_header)?;
    match decrypt_recipient(decrypter, encrypted_key.as_deref(), &header) {
        Ok(content) => return Ok((content, header)),
        Err(err) => {
            first_error.get_or_insert(err);
        }
    }
}
if let Some(err) = first_error {
    return Err(err);
}
bail!("A recipient that matched the header claims is not found.");"#,
        "JSON JWE recipient selection",
    )?;
    require(
        &free_function(&jws, "json_jws_signature")?.block,
        r#"{
    let message = format!("{}.{}", &protected, payload);
    let signature = signer.sign(message.as_bytes())?;
    let mut json = Map::new();
    json.insert("protected".to_owned(), Value::String(protected));
    if !header.is_empty() {
        json.insert("header".to_owned(), Value::Object(header.clone()));
    }
    if flattened {
        json.insert("payload".to_owned(), Value::String(payload.to_owned()));
    }
    json.insert(
        "signature".to_owned(),
        Value::String(util::encode_base64_urlsafe_nopad(signature)),
    );
    Ok(json)
}"#,
        "json_jws_signature",
    )?;
    require(
        &free_function(&jwe, "json_jwe_headers")?.block,
        r#"{
    let mut json = Map::new();
    if let Some(protected) = protected {
        json.insert("protected".to_owned(), Value::String(protected));
    }
    if let Some(unprotected) = header.map(|header| header.claims_set(false)) {
        if !unprotected.is_empty() {
            json.insert("unprotected".to_owned(), Value::Object(unprotected.clone()));
        }
    }
    json
}"#,
        "json_jwe_headers",
    )?;
    require(
        &free_function(&jwe, "json_jwe_recipient")?.block,
        r#"{
    if let Some(header) = header.filter(|header| header.len() > 0) {
        json.insert(
            "header".to_owned(),
            Value::Object(header.claims_set().clone()),
        );
    }
    if let Some(key) = encrypted_key.filter(|key| !key.is_empty()) {
        json.insert(
            "encrypted_key".to_owned(),
            Value::String(util::encode_base64_urlsafe_nopad(key)),
        );
    }
}"#,
        "json_jwe_recipient",
    )?;
    require(
        &free_function(&jwe, "json_jwe_content")?.block,
        r#"{
    if let Some(aad) = aad {
        json.insert("aad".to_owned(), Value::String(aad));
    }
    if let Some(iv) = iv.filter(|iv| !iv.is_empty()) {
        json.insert(
            "iv".to_owned(),
            Value::String(util::encode_base64_urlsafe_nopad(iv)),
        );
    }
    json.insert(
        "ciphertext".to_owned(),
        Value::String(util::encode_base64_urlsafe_nopad(ciphertext)),
    );
    if let Some(tag) = tag.filter(|tag| !tag.is_empty()) {
        json.insert(
            "tag".to_owned(),
            Value::String(util::encode_base64_urlsafe_nopad(tag)),
        );
    }
}"#,
        "json_jwe_content",
    )?;
    require_region(
        loop_body(jws_reader, "signatures")?,
        r#"let verifier = match selector(&merged)? {
    Some(val) => val,
    None => continue,
};

match merged.claim("alg") {
    Some(Value::String(val)) => {
        let expected_alg = verifier.algorithm().name();
        if val != expected_alg {
            bail!("The JWS alg header claim is not {}: {}", expected_alg, val);
        }
    }
    Some(_) => bail!("The JWS alg header claim must be a string."),
    None => bail!("The JWS alg header claim is required."),
}

match verifier.key_id() {
    Some(expected) => match merged.key_id() {
        Some(actual) if expected == actual => {}
        Some(actual) => bail!("The JWS kid header claim is mismatched: {}", actual),
        None => bail!("The JWS kid header claim is required."),
    },
    None => {}
}

let mut b64 = true;
if let Some(names) = merged.critical() {
    for name in names {
        if !self.is_acceptable_critical(name) {
            bail!("The critical name '{}' is not supported.", name);
        }
        if name == "b64" {
            b64 = match protected_b64_flag {
                Some(Some(value)) => value,
                Some(None) => bail!("The JWS b64 header claim must be bool."),
                None => true,
            };
        }
    }
}

let message = format!("{}.{}", &protected_b64, &payload_b64);
verifier.verify(message.as_bytes(), &signature)?;

let payload = if b64 {
    util::decode_base64_urlsafe_no_pad(&payload_b64)?
} else {
    payload_b64.into_bytes()
};

return Ok((payload, merged));"#,
        "JSON JWS verifier selection and payload",
    )?;
    require_region(
        jwe_decrypt_body(jwe_reader)?,
        r#"let key = decrypter.decrypt(encrypted_key, cencryption, merged)?;
if key.len() != cencryption.key_len() {
    bail!(
        "The key size is expected to be {}: {}",
        cencryption.key_len(),
        key.len()
    );
}

let content =
    cencryption.decrypt(&key, iv, &ciphertext, full_aad.as_bytes(), tag)?;
let content = match compression {
    Some(val) => val.decompress(&content)?,
    None => content,
};
Ok(content)"#,
        "JSON JWE authentication and decompression",
    )?;
    println!(
        r#"open JsonRoundTrip in
def jsonJwsSign (encode : ByteArray → String) (payload : String)
    (sign : ByteArray → Option ByteArray) (protectedHeader : String) (header : Option Lean.Json) :
    Option JwsMember := do
  let input := (protectedHeader ++ "." ++ payload).toUTF8
  let signature ← sign input
  return ⟨protectedHeader, header, encode signature⟩

open JsonRoundTrip in
def jsonJwsVerify (decode : String → Option ByteArray) (payload : String)
    (candidate : JwsMember) (raw : Bool) (verify : ByteArray → ByteArray → Bool) : Option ByteArray := do
  let signature ← decode candidate.signature
  let input := (candidate.protectedSegment ++ "." ++ payload).toUTF8
  if verify input signature then
    if raw then some payload.toUTF8 else decode payload
  else none

open JsonRoundTrip in
def jsonJweEncrypt (encode : ByteArray → String) (protectedHeader : Option String)
    (headers : Option Lean.Json) (aad iv : Option ByteArray) (key content : ByteArray)
    (encrypt : ByteArray → Option ByteArray → ByteArray → ByteArray →
      Option (ByteArray × Option ByteArray)) : Option JweShared := do
  let encodedAad := jsonJweExternalAad aad encode
  let fullAad := jsonJweAuthenticationInput protectedHeader encodedAad
  let (ciphertext, tag) ← encrypt key iv content fullAad.toUTF8
  return ⟨protectedHeader, headers, encodedAad, encodeOptional encode iv,
    encode ciphertext, encodeOptional encode tag⟩

open JsonRoundTrip in
def jsonJweDecrypt (keySize : Nat) (packet : JwePacket)
    (unwrap : Option ByteArray → Option ByteArray)
    (authenticate : ByteArray → Option ByteArray → ByteArray → ByteArray → Option ByteArray →
      Option ByteArray)
    (decompress : Option (ByteArray → Option ByteArray)) : Option ByteArray := do
  let key ← unwrap packet.encryptedKey
  if key.size != keySize then none else
    let bytes ← authenticate key packet.iv packet.ciphertext packet.aad packet.tag
    match decompress with | none => some bytes | some expand => expand bytes
"#
    );
    Ok(())
}
