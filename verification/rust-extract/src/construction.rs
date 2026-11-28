use std::path::Path;

use super::{closure_body, method, require, rust_file, Check};

fn jwk_from_map(root: &Path) -> Check<()> {
    let sets = rust_file(root, "src/jwk/jwk_set.rs")?;
    let from_map = method(&sets, "JwkSet", "from_map")?;
    require(
        &from_map.sig,
        "fn from_map(map: Map<String, Value>) -> Result<Self, JoseError>",
        "JwkSet::from_map signature",
    )?;
    require(
        closure_body(from_map, "InvalidJwkFormat")?,
        r#"{
            let mut kid_map: BTreeMap<String, Vec<Arc<Jwk>>> = BTreeMap::new();
            let keys = match map.get("keys") {
                Some(Value::Array(vals)) => {
                    let mut vec = Vec::new();
                    for val in vals {
                        match val {
                            Value::Object(val) => {
                                let jwk = Arc::new(Jwk::from_map(val.clone())?);
                                if let Some(kid) = jwk.key_id() {
                                    kid_map.entry(kid.to_string()).or_default().push(Arc::clone(&jwk));
                                }
                                vec.push(jwk);
                            }
                            _ => {
                                bail!("An element of the JWK set keys parameter must be a object.")
                            }
                        }
                    }
                    vec
                }
                Some(_) => bail!("The JWT keys parameter must be a array."),
                None => bail!("The JWK set must have a keys parameter."),
            };
            Ok(Self { keys, params: map, kid_map: kid_map, })
        }"#,
        "JwkSet::from_map",
    )?;

    let keys = rust_file(root, "src/jwk/jwk.rs")?;
    require(
        &method(&keys, "Jwk", "from_map")?.block,
        r#"{
            let map: Map<String, Value> = map.into();
            Self::check_map(&map)?;
            Ok(Self { map })
        }"#,
        "Jwk::from_map preserves the input object",
    )?;
    require(
        &method(&keys, "Jwk", "key_id")?.block,
        r#"{
            match self.map.get("kid") {
                Some(Value::String(val)) => Some(val),
                None => None,
                _ => unreachable!(),
            }
        }"#,
        "Jwk::key_id",
    )?;
    println!(
        r#"def jwkReadMapKey (validate : Lean.Json → Bool) (value : Lean.Json) : Option Jwk := do
  let _ ← value.getObj?.toOption
  if !validate value then none else
    let kid ← optionalField value "kid" (fun field => field.getStr?.toOption)
    return ⟨value, kid⟩

def jwkLoad (state : State) (nextId : Nat) : List Jwk → State
  | [] => state
  | key :: keys => jwkLoad (jwkPush state ⟨nextId, key⟩) (nextId + 1) keys

def jwkMapValues (value : Lean.Json) : Option (Array Lean.Json) :=
  (value.getObjVal? "keys").toOption >>= (·.getArr?.toOption)

def jwkFromMap (value : Lean.Json) (validate : Lean.Json → Bool) :
    Option (State × List Lean.Json) := do
  let values ← jwkMapValues value
  let keys ← values.toList.mapM (jwkReadMapKey validate)
  return (jwkLoad jwkNew 0 keys, values.toList)
"#
    );
    Ok(())
}

fn jwt_validator(root: &Path) -> Check<()> {
    let validators = rust_file(root, "src/jwt/jwt_payload_validator.rs")?;
    let function = method(&validators, "JwtPayloadValidator", "validate")?;
    require(
        &function.sig,
        "fn validate(&self, payload: &JwtPayload) -> Result<(), JoseError>",
        "JWT payload validation signature",
    )?;
    require(
        closure_body(function, "InvalidClaim")?,
        r#"{
            #[cfg(all(target_arch = "wasm32", target_os = "unknown", feature = "wasm-js"))]
            let now = SystemTime::from(time::OffsetDateTime::now_utc());
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown", feature = "wasm-js")))]
            let now = SystemTime::now();
            let current_time = self.base_time().unwrap_or(&now);
            let min_issued_time = self.min_issued_time().unwrap_or(&SystemTime::UNIX_EPOCH);
            let max_issued_time = self.max_issued_time().unwrap_or(&now);

            if let Some(not_before) = payload.time_claim("nbf")? {
                if &not_before > current_time {
                    bail!("The token is not yet valid: {}", format_claim_time(not_before),);
                }
            }
            if let Some(expires_at) = payload.time_claim("exp")? {
                if &expires_at <= current_time {
                    bail!("The token has expired: {}", format_claim_time(expires_at),);
                }
            }
            if let Some(issued_at) = payload.time_claim("iat")? {
                if &issued_at < min_issued_time {
                    bail!("The issued time is too old: {}", format_claim_time(issued_at),);
                }
                if &issued_at > max_issued_time {
                    bail!("The issued time is too new: {}", format_claim_time(issued_at),);
                }
            }
            if let Some(audience) = &self.audience {
                if let Some(audiences) = payload.audience() {
                    if !audiences.contains(&audience.as_str()) {
                        bail!("Key aud is invalid: {}", audiences.join(", "));
                    }
                }
            }
            for (key, value1) in &self.claims {
                if let Some(value2) = payload.claim(key) {
                    if value1 != value2 {
                        bail!("Key {} is invalid: {}", key, value2);
                    }
                } else {
                    bail!("Key {} is missing.", key);
                }
            }
            Ok(())
        }"#,
        "JwtPayloadValidator::validate",
    )?;
    for (name, field) in [
        ("base_time", "base_time"),
        ("min_issued_time", "min_issued_time"),
        ("max_issued_time", "max_issued_time"),
    ] {
        require(
            &method(&validators, "JwtPayloadValidator", name)?.block,
            &format!("{{ self.{field}.as_ref() }}"),
            name,
        )?;
    }

    let payload = rust_file(root, "src/jwt/jwt_payload.rs")?;
    require(
        &method(&payload, "JwtPayload", "time_claim")?.block,
        r#"{ self.claim(key).map(|value| numeric_date(key, value)).transpose() }"#,
        "JwtPayload::time_claim",
    )?;
    require(
        &method(&payload, "JwtPayload", "claim")?.block,
        "{ self.claims.get(key) }",
        "JwtPayload::claim",
    )?;
    require(
        &method(&payload, "JwtPayload", "audience")?.block,
        r#"{
            match self.claims.get("aud") {
                Some(Value::Array(vals)) => {
                    let mut vec = Vec::with_capacity(vals.len());
                    for val in vals {
                        match val {
                            Value::String(val2) => { vec.push(val2.as_str()); }
                            _ => return None,
                        }
                    }
                    Some(vec)
                }
                Some(Value::String(val)) => Some(vec![val]),
                _ => None,
            }
        }"#,
        "JwtPayload::audience",
    )?;

    println!(
        r#"def jwtTimePolicy (now : Int) (base minIssued maxIssued : Option Int) : TimePolicy :=
  ⟨base.getD now, minIssued.getD 0, maxIssued.getD now⟩

def jwtCheckRequired (equal : Lean.Json → Lean.Json → Bool) (claim : String → Option Lean.Json) :
    List (String × Lean.Json) → Option Unit
  | [] => some ()
  | (key, expected) :: rest =>
    match claim key with
    | some actual => if !equal expected actual then none else jwtCheckRequired equal claim rest
    | none => none

def jwtValidateClaims (policy : TimePolicy) (times : String → Option (Option Int))
    (expectedAudience : Option String) (audiences : Option (List String))
    (equal : Lean.Json → Lean.Json → Bool)
    (required : List (String × Lean.Json)) (claim : String → Option Lean.Json) : Option Unit := do
  let notBefore ← times "nbf"
  if notBefore.any (fun t => t > policy.base) then none else
    let expiresAt ← times "exp"
    if expiresAt.any (fun t => t ≤ policy.base) then none else
      let issuedAt ← times "iat"
      if issuedAt.any (fun t => t < policy.minIssued || t > policy.maxIssued) then none else
        if expectedAudience.any (fun expected =>
            audiences.any (fun actual => !actual.contains expected)) then none
        else jwtCheckRequired equal claim required
"#
    );
    Ok(())
}

pub(super) fn extract(root: &Path) -> Check<()> {
    jwk_from_map(root)?;
    jwt_validator(root)
}
