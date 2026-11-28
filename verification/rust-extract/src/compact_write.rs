use std::path::Path;

use quote::quote;
use syn::Block;

use super::{closure_body, method, require, rust_file, suffix, Check};

fn check_writer(
    root: &Path,
    path: &str,
    context: &str,
    error: &str,
    boundary: &str,
    source: &str,
) -> Check<()> {
    let file = rust_file(root, path)?;
    let method = method(&file, context, "serialize_compact_with_selector")?;
    let closure = closure_body(method, error)?;
    let tail = suffix(closure, 0, boundary, &[], context)?;
    let block: Block = syn::parse2(quote!({ #(#tail)* })).map_err(|err| err.to_string())?;
    require(&block, source, &format!("{context} Compact writer"))
}

pub(super) fn extract(root: &Path) -> Check<()> {
    check_writer(
        root,
        "src/jws/jws_context.rs",
        "JwsContext",
        "InvalidJwsFormat",
        "let mut message = String::with_capacity(capacity);",
        r#"{
            let mut message = String::with_capacity(capacity);
            util::encode_base64_urlsafe_nopad_buf(header_bytes, &mut message);
            message.push_str(".");
            if b64 {
                util::encode_base64_urlsafe_nopad_buf(payload, &mut message);
            } else {
                let payload = std::str::from_utf8(payload)?;
                if payload.contains(".") {
                    bail!("A JWS payload cannot contain dot.");
                }
                message.push_str(payload);
            }
            let signature = signer.sign(message.as_bytes())?;
            message.push_str(".");
            util::encode_base64_urlsafe_nopad_buf(signature, &mut message);
            Ok(message)
        }"#,
    )?;
    check_writer(
        root,
        "src/jwe/jwe_context.rs",
        "JweContext",
        "InvalidJweFormat",
        "let (ciphertext, tag) = cencryption.encrypt(&key, iv, content, header_b64.as_bytes())?;",
        r#"{
            let (ciphertext, tag) =
                cencryption.encrypt(&key, iv, content, header_b64.as_bytes())?;

            let mut capacity = 4;
            capacity += header_b64.len();
            if let Some(val) = &encrypted_key {
                capacity += util::ceiling(val.len() * 4, 3);
            }
            if let Some(val) = iv {
                capacity += util::ceiling(val.len() * 4, 3);
            }
            capacity += util::ceiling(ciphertext.len() * 4, 3);
            if let Some(val) = &tag {
                capacity += util::ceiling(val.len() * 4, 3);
            }

            let mut message = String::with_capacity(capacity);
            message.push_str(&header_b64);
            message.push_str(".");
            if let Some(val) = &encrypted_key {
                util::encode_base64_urlsafe_nopad_buf(val, &mut message);
            }
            message.push_str(".");
            if let Some(val) = iv {
                util::encode_base64_urlsafe_nopad_buf(val, &mut message);
            }
            message.push_str(".");
            util::encode_base64_urlsafe_nopad_buf(ciphertext, &mut message);
            message.push_str(".");
            if let Some(val) = &tag {
                util::encode_base64_urlsafe_nopad_buf(val, &mut message);
            }
            Ok(message)
        }"#,
    )?;

    println!(
        r#"def jwsCompactPayload (payload : ByteArray) (b64 : Bool)
    (encode : ByteArray → String) : Option String :=
  if b64 then some (encode payload) else do
    let text ← String.fromUTF8? payload
    if '.' ∈ text.toList then none else some text

def jwsCompactWriter (header payload : ByteArray) (b64 : Bool)
    (encode : ByteArray → String) (sign : ByteArray → Option ByteArray) : Trace ByteArray String := do
  let message := encode header ++ "."
  let segment ← liftOption (jwsCompactPayload payload b64 encode)
  let message := message ++ segment
  let signature ← event message.toUTF8 (sign message.toUTF8)
  return message ++ "." ++ encode signature

def jweCompactWriter (header : String) (encryptedKey iv : Option ByteArray)
    (key content : ByteArray) (encode : ByteArray → String)
    (encrypt : CompactFlow.JweWriteCall → Option (ByteArray × Option ByteArray)) :
    Trace CompactFlow.JweWriteCall String := do
  let call : CompactFlow.JweWriteCall := ⟨key, iv, content, header.toUTF8⟩
  let (ciphertext, tag) ← event call (encrypt call)
  let segment := fun bytes : Option ByteArray => (bytes.map encode).getD ""
  return header ++ "." ++ segment encryptedKey ++ "." ++ segment iv ++ "." ++
    encode ciphertext ++ "." ++ segment tag
"#
    );
    Ok(())
}
