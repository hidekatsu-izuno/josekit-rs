use std::borrow::Cow;
use std::io;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use josekit::jwe::{
    Dir, JweAlgorithm, JweCompression, JweContentEncryption, JweContext, JweDecrypter, JweHeader,
    A128KW,
};
use josekit::jws::{JwsAlgorithm, JwsContext, JwsHeader, JwsSigner, JwsVerifier, HS256};
use josekit::{JoseError, Value};
use serde_json::json;

use super::observe;

type Calls = Arc<Mutex<Vec<Value>>>;

fn record(calls: &Calls, value: Value) {
    calls.lock().expect("trace lock").push(value);
}

fn outcome(calls: &Calls, payload: Option<Vec<u8>>) -> Value {
    json!({"calls": *calls.lock().expect("trace lock"), "payload": payload})
}

fn rejected() -> JoseError {
    JoseError::InvalidSignature(anyhow::anyhow!("test backend rejected"))
}

#[derive(Clone, Debug)]
struct Verifier {
    calls: Calls,
    accepts: bool,
}

impl JwsVerifier for Verifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &HS256
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        record(&self.calls, json!(["verify", message, signature]));
        self.accepts.then_some(()).ok_or_else(rejected)
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}

fn jws_cases(cases: &mut Vec<Value>) {
    let context = JwsContext::new();
    // Noncanonical JSON whitespace must be passed to the verifier in its original encoding.
    let header = URL_SAFE_NO_PAD.encode(br#"{ "alg" : "HS256" }"#);
    for (name, payload, signature, accepts) in [
        ("accepts", "AA", "AQ", true),
        ("rejects", "AA", "AQ", false),
        ("invalid payload after verification", "!", "AQ", true),
        ("invalid signature encoding", "AA", "AQ=", true),
    ] {
        let wire = format!("{header}.{payload}.{signature}");
        let calls = Calls::default();
        let verifier = Verifier {
            calls: calls.clone(),
            accepts,
        };
        let actual = context
            .deserialize_compact(&wire, &verifier)
            .ok()
            .map(|(payload, _)| payload);
        observe(
            cases,
            format!("Compact JWS callback {name}"),
            json!({"kind":"jwsFlow", "wire":wire, "accepts":accepts}),
            outcome(&calls, actual),
        );
    }
}

#[derive(Clone, Debug)]
struct Unwrapper {
    calls: Calls,
    key: Option<Vec<u8>>,
}

impl JweDecrypter for Unwrapper {
    fn algorithm(&self) -> &dyn JweAlgorithm {
        &A128KW
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn decrypt(
        &self,
        encrypted_key: Option<&[u8]>,
        _: &dyn JweContentEncryption,
        _: &JweHeader,
    ) -> Result<Cow<'_, [u8]>, JoseError> {
        record(&self.calls, json!(["unwrap", encrypted_key]));
        self.key.as_deref().map(Cow::Borrowed).ok_or_else(rejected)
    }

    fn box_clone(&self) -> Box<dyn JweDecrypter> {
        Box::new(self.clone())
    }
}

#[derive(Clone, Debug)]
struct Authenticator {
    calls: Calls,
    output: Option<Vec<u8>>,
    iv_len: usize,
    tag: Option<Vec<u8>>,
}

impl JweContentEncryption for Authenticator {
    fn name(&self) -> &str {
        "TRACE"
    }

    fn key_len(&self) -> usize {
        2
    }

    fn iv_len(&self) -> usize {
        self.iv_len
    }

    fn encrypt(
        &self,
        key: &[u8],
        iv: Option<&[u8]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), JoseError> {
        record(&self.calls, json!(["encrypt", key, iv, plaintext, aad]));
        self.output
            .clone()
            .map(|bytes| (bytes, self.tag.clone()))
            .ok_or_else(rejected)
    }

    fn decrypt(
        &self,
        key: &[u8],
        iv: Option<&[u8]>,
        ciphertext: &[u8],
        aad: &[u8],
        tag: Option<&[u8]>,
    ) -> Result<Vec<u8>, JoseError> {
        record(
            &self.calls,
            json!(["authenticate", key, iv, ciphertext, aad, tag]),
        );
        self.output.clone().ok_or_else(rejected)
    }

    fn box_clone(&self) -> Box<dyn JweContentEncryption> {
        Box::new(self.clone())
    }
}

#[derive(Clone, Debug)]
struct Compression {
    calls: Calls,
    output: Option<Vec<u8>>,
}

impl JweCompression for Compression {
    fn name(&self) -> &str {
        "TRACE"
    }

    fn compress(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        unreachable!("decryption trace")
    }

    fn decompress(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        record(&self.calls, json!(["decompress", data]));
        self.output
            .clone()
            .ok_or_else(|| io::Error::other("test decompression rejected"))
    }

    fn box_clone(&self) -> Box<dyn JweCompression> {
        Box::new(self.clone())
    }
}

fn jwe_cases(cases: &mut Vec<Value>) {
    let wrapped_key = "AQ";
    let key = Some(&[5u8, 6][..]);
    let plaintext = Some(&[7u8, 8][..]);
    let decompressed = Some(&[9u8][..]);
    for (name, key, plaintext, zip, decompressed, encoded_iv) in [
        ("accepts", key, plaintext, true, decompressed, "Ag"),
        ("no compression", key, plaintext, false, None, ""),
        ("unwrap rejects", None, plaintext, true, decompressed, "Ag"),
        (
            "wrong key length",
            Some(&[5][..]),
            plaintext,
            true,
            decompressed,
            "Ag",
        ),
        (
            "authentication rejects",
            key,
            None,
            true,
            decompressed,
            "Ag",
        ),
        ("decompression rejects", key, plaintext, true, None, "Ag"),
        (
            "invalid IV encoding",
            key,
            plaintext,
            true,
            decompressed,
            "Ag=",
        ),
    ] {
        let header = if zip {
            br#"{ "zip" : "TRACE", "enc" : "TRACE", "alg" : "A128KW" }"#.as_slice()
        } else {
            br#"{ "enc" : "TRACE", "alg" : "A128KW" }"#.as_slice()
        };
        let protected = URL_SAFE_NO_PAD.encode(header);
        let wire = format!("{protected}.{wrapped_key}.{encoded_iv}.Aw.BA");
        let calls = Calls::default();
        let mut context = JweContext::new();
        context.add_content_encryption(Box::new(Authenticator {
            calls: calls.clone(),
            output: plaintext.map(<[u8]>::to_vec),
            iv_len: 1,
            tag: None,
        }));
        context.add_compression(Box::new(Compression {
            calls: calls.clone(),
            output: decompressed.map(<[u8]>::to_vec),
        }));
        let unwrapper = Unwrapper {
            calls: calls.clone(),
            key: key.map(<[u8]>::to_vec),
        };
        let actual = context
            .deserialize_compact(&wire, &unwrapper)
            .ok()
            .map(|(data, _)| data);
        observe(
            cases,
            format!("Compact JWE callback {name}"),
            json!({
                "kind":"jweFlow", "wire":wire, "keySize":2, "key":key, "plaintext":plaintext,
                "zip":zip, "decompressed":decompressed,
            }),
            outcome(&calls, actual),
        );
    }
}

#[derive(Clone, Debug)]
struct Signer {
    calls: Calls,
    accepts: bool,
}

impl JwsSigner for Signer {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &HS256
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn signature_len(&self) -> usize {
        1
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JoseError> {
        record(&self.calls, json!(["sign", message]));
        self.accepts.then(|| vec![42]).ok_or_else(rejected)
    }

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        Box::new(self.clone())
    }
}

fn write_cases(cases: &mut Vec<Value>) -> anyhow::Result<()> {
    for (name, b64, payload, segment, accepts) in [
        ("encoded payload", true, &[0, 255][..], Some("AP8"), true),
        ("raw payload", false, "あ".as_bytes(), Some("あ"), true),
        ("raw dot", false, &b"a.b"[..], None, true),
        ("raw invalid UTF-8", false, &[255][..], None, true),
        ("signer rejects", true, &[0, 255][..], Some("AP8"), false),
    ] {
        let mut header = JwsHeader::new();
        let protected = if b64 {
            br#"{"alg":"HS256"}"#.as_slice()
        } else {
            header.set_critical(&vec!["b64"]);
            header.set_base64url_encode_payload(false);
            br#"{"crit":["b64"],"b64":false,"alg":"HS256"}"#.as_slice()
        };
        let signer = Signer {
            calls: Calls::default(),
            accepts,
        };
        let wire = JwsContext::new()
            .serialize_compact(payload, &header, &signer)
            .ok();
        observe(
            cases,
            format!("Compact JWS writer {name}"),
            json!({"kind":"jwsWrite", "protected":URL_SAFE_NO_PAD.encode(protected), "segment":segment,
                "signature":accepts.then_some("Kg")}),
            json!({"calls":*signer.calls.lock().expect("trace lock"),"wire":wire}),
        );
    }

    let key = [5u8, 6];
    let payload = b"message";
    let encrypter = Dir.encrypter_from_bytes(key)?;
    for (name, output) in [
        ("empty ciphertext", Some(Vec::new())),
        ("ciphertext", Some(vec![3])),
        ("encrypter rejects", None),
    ] {
        let calls = Calls::default();
        let mut context = JweContext::new();
        context.add_content_encryption(Box::new(Authenticator {
            calls: calls.clone(),
            output: output.clone(),
            iv_len: 0,
            tag: Some(vec![4]),
        }));
        let mut header = JweHeader::new();
        header.set_content_encryption("TRACE");
        let wire = context.serialize_compact(payload, &header, &encrypter).ok();
        observe(
            cases,
            format!("Compact JWE writer {name}"),
            json!({"kind":"jweWrite", "protected":URL_SAFE_NO_PAD.encode(br#"{"enc":"TRACE","alg":"dir"}"#),
                "key":key,"plaintext":payload,"ciphertext":output.map(|bytes| URL_SAFE_NO_PAD.encode(bytes))}),
            json!({"calls":*calls.lock().expect("trace lock"),"wire":wire}),
        );
    }
    Ok(())
}

fn json_jwe_callback_round_trip(cases: &mut Vec<Value>) -> anyhow::Result<()> {
    let key = [5u8, 6];
    let encrypter = Dir.encrypter_from_bytes(key)?;
    let decrypter = Dir.decrypter_from_bytes(key)?;
    let mut header = JweHeader::new();
    header.set_algorithm("dir");
    header.set_content_encryption("TRACE");
    let aad = b"outside";
    for tag in [None, Some(Vec::new())] {
        for general in [false, true] {
            let calls = Calls::default();
            let mut context = JweContext::new();
            context.add_content_encryption(Box::new(Authenticator {
                calls: calls.clone(),
                output: Some(Vec::new()),
                iv_len: 0,
                tag: tag.clone(),
            }));
            let wire = if general {
                context.serialize_general_json(
                    b"",
                    None,
                    &[(Some(&header), &encrypter)],
                    Some(aad),
                )?
            } else {
                context.serialize_flattened_json(b"", None, Some(&header), Some(aad), &encrypter)?
            };
            let actual = context.deserialize_json(&wire, &decrypter)?.0;
            let document: Value = serde_json::from_str(&wire)?;
            assert!(document.get("protected").is_none());
            assert!(document.get("iv").is_none());
            assert!(document.get("tag").is_none());
            observe(
                cases,
                format!("JSON JWE callback round trip general={general} tag={tag:?}"),
                json!({"kind":"jsonJweRoundTripCalls","key":key,
                    "aad":URL_SAFE_NO_PAD.encode(aad),"wire":document}),
                outcome(&calls, Some(actual)),
            );
        }
    }
    Ok(())
}

pub(super) fn collect(cases: &mut Vec<Value>) -> anyhow::Result<()> {
    jws_cases(cases);
    jwe_cases(cases);
    write_cases(cases)?;
    json_jwe_callback_round_trip(cases)
}
