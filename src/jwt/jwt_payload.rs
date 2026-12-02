use std::convert::Into;
use std::fmt::Display;
use std::time::{Duration, SystemTime};

use crate::{JoseError, Map, Number, Value};
use anyhow::bail;

#[derive(Debug, Eq, PartialEq, Clone, Default)]
pub struct JwtPayload {
    claims: Map<String, Value>,
    nested_jwt: Option<String>,
}

impl JwtPayload {
    /// Return a new JWT payload
    pub fn new() -> Self {
        Self {
            claims: Map::new(),
            nested_jwt: Default::default(),
        }
    }

    /// Return a new JWT payload from nested JWT string
    pub fn from_nested_jwt(jwt: &str) -> Self {
        Self {
            claims: Map::new(),
            nested_jwt: Some(jwt.to_string()),
        }
    }

    /// Return a nested JWT string as bytes
    pub fn nested_jwt_bytes(&self) -> Option<Vec<u8>> {
        self.nested_jwt.as_ref().map(|s| s.as_bytes().to_vec())
    }

    /// Return a nested JWT as string
    pub fn nested_jwt(&self) -> Option<&str> {
        self.nested_jwt.as_ref().map(|s| s.as_str())
    }

    /// Return the JWT payload from map.
    /// The `exp`, `nbf`, and `iat` claims must represent nonnegative times
    /// within the target's `SystemTime` range.
    ///
    /// # Arguments
    ///
    /// * `map` - JWT payload claims.
    pub fn from_map(map: impl Into<Map<String, Value>>) -> Result<Self, JoseError> {
        let map: Map<String, Value> = map.into();
        for (key, value) in &map {
            Self::check_claim(key, value)?;
        }

        Ok(Self {
            claims: map,
            nested_jwt: Default::default(),
        })
    }

    /// Set a value for issuer payload claim (iss).
    ///
    /// # Arguments
    ///
    /// * `value` - a issuer
    pub fn set_issuer(&mut self, value: impl Into<String>) {
        let value: String = value.into();
        self.claims.insert("iss".to_string(), Value::String(value));
    }

    /// Return the value for issuer payload claim (iss).
    pub fn issuer(&self) -> Option<&str> {
        match self.claims.get("iss") {
            Some(Value::String(val)) => Some(val),
            _ => None,
        }
    }

    /// Set a value for subject payload claim (sub).
    ///
    /// # Arguments
    ///
    /// * `value` - a subject
    pub fn set_subject(&mut self, value: impl Into<String>) {
        let value: String = value.into();
        self.claims.insert("sub".to_string(), Value::String(value));
    }

    /// Return the value for subject payload claim (sub).
    pub fn subject(&self) -> Option<&str> {
        match self.claims.get("sub") {
            Some(Value::String(val)) => Some(val),
            _ => None,
        }
    }

    /// Set values for audience payload claim (aud).
    ///
    /// # Arguments
    ///
    /// * `values` - a list of audiences
    pub fn set_audience(&mut self, values: Vec<impl Into<String>>) {
        let key = "aud".to_string();
        if values.len() == 1 {
            for val in values {
                let val: String = val.into();
                self.claims.insert(key, Value::String(val));
                break;
            }
        } else if values.len() > 1 {
            let mut vec1 = Vec::with_capacity(values.len());
            let mut vec2 = Vec::with_capacity(values.len());
            for val in values {
                let val: String = val.into();
                vec1.push(Value::String(val.clone()));
                vec2.push(val);
            }
            self.claims.insert(key.clone(), Value::Array(vec1));
        }
    }

    /// Return values for audience payload claim (aud).
    pub fn audience(&self) -> Option<Vec<&str>> {
        match self.claims.get("aud") {
            Some(Value::Array(vals)) => {
                let mut vec = Vec::with_capacity(vals.len());
                for val in vals {
                    match val {
                        Value::String(val2) => {
                            vec.push(val2.as_str());
                        }
                        _ => return None,
                    }
                }
                Some(vec)
            }
            Some(Value::String(val)) => Some(vec![val]),
            _ => None,
        }
    }

    /// Set a system time for expires at payload claim (exp).
    ///
    /// # Arguments
    ///
    /// * `value` - A expiration time on or after which the JWT must not be accepted for processing.
    pub fn set_expires_at(&mut self, value: &SystemTime) {
        self.set_time_claim("exp", value, true);
    }

    /// Return the system time for expires at payload claim (exp).
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.time_claim("exp").ok().flatten()
    }

    /// Set a system time for not before payload claim (nbf).
    ///
    /// # Arguments
    ///
    /// * `value` - A time before which the JWT must not be accepted for processing.
    pub fn set_not_before(&mut self, value: &SystemTime) {
        self.set_time_claim("nbf", value, false);
    }

    /// Return the system time for not before payload claim (nbf).
    pub fn not_before(&self) -> Option<SystemTime> {
        self.time_claim("nbf").ok().flatten()
    }

    /// Set a time for issued at payload claim (iat).
    ///
    /// # Arguments
    ///
    /// * `value` - a time at which the JWT was issued.
    pub fn set_issued_at(&mut self, value: &SystemTime) {
        self.set_time_claim("iat", value, false);
    }

    /// Return the time for a issued at payload claim (iat).
    pub fn issued_at(&self) -> Option<SystemTime> {
        self.time_claim("iat").ok().flatten()
    }

    /// Set a value for JWT ID payload claim (jti).
    ///
    /// # Arguments
    ///
    /// * `value` - a JWT ID
    pub fn set_jwt_id(&mut self, value: impl Into<String>) {
        let value: String = value.into();
        self.claims.insert("jti".to_string(), Value::String(value));
    }

    /// Return the value for JWT ID payload claim (jti).
    pub fn jwt_id(&self) -> Option<&str> {
        match self.claims.get("jti") {
            Some(Value::String(val)) => Some(val),
            _ => None,
        }
    }

    /// Set a value for payload claim of a specified key.
    ///
    /// # Arguments
    ///
    /// * `key` - a key name of payload claim
    /// * `value` - a typed value of payload claim
    pub fn set_claim(&mut self, key: &str, value: Option<Value>) -> Result<(), JoseError> {
        (|| -> anyhow::Result<()> {
            match value {
                Some(val) => {
                    Self::check_claim(key, &val)?;
                    self.claims.insert(key.to_string(), val);
                }
                None => {
                    self.claims.remove(key);
                }
            }

            Ok(())
        })()
        .map_err(|err| JoseError::InvalidJwtFormat(err))
    }

    /// Return a value for payload claim of a specified key.
    ///
    /// # Arguments
    ///
    /// * `key` - a key name of payload claim
    pub fn claim(&self, key: &str) -> Option<&Value> {
        self.claims.get(key)
    }

    /// Return values for payload claims set
    pub fn claims_set(&self) -> &Map<String, Value> {
        &self.claims
    }

    fn set_time_claim(&mut self, key: &str, value: &SystemTime, prefer_integer: bool) {
        // The JSON float parser can accumulate a trailing .0 before scaling
        // the mantissa, so both the integer seconds and ten times that value
        // must fit exactly in an f64 to guarantee a round trip.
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
    }

    pub(super) fn time_claim(&self, key: &str) -> anyhow::Result<Option<SystemTime>> {
        self.claim(key)
            .map(|value| numeric_date(key, value))
            .transpose()
    }

    fn check_claim(key: &str, value: &Value) -> Result<(), JoseError> {
        (|| -> anyhow::Result<()> {
            match key {
                "iss" | "sub" | "jti" => match &value {
                    Value::String(_) => {}
                    _ => bail!("The JWT {} payload claim must be a string.", key),
                },
                "aud" => match &value {
                    Value::String(_) => {}
                    Value::Array(vals) => {
                        for val in vals {
                            match val {
                                Value::String(_) => {}
                                _ => bail!(
                                    "An element of the JWT {} payload claim must be a string.",
                                    key
                                ),
                            }
                        }
                    }
                    _ => bail!("The JWT {} payload claim must be a string or array.", key),
                },
                "exp" | "nbf" | "iat" => {
                    numeric_date(key, value)?;
                }
                _ => {}
            }

            Ok(())
        })()
        .map_err(|err| JoseError::InvalidJwtFormat(err))
    }
}

impl AsRef<Map<String, Value>> for JwtPayload {
    fn as_ref(&self) -> &Map<String, Value> {
        &self.claims
    }
}

impl Into<Map<String, Value>> for JwtPayload {
    fn into(self) -> Map<String, Value> {
        self.claims
    }
}

impl Display for JwtPayload {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        let val = match self.nested_jwt().as_ref() {
            Some(jwt) => jwt.to_string(),
            None => serde_json::to_string(&self.claims).map_err(|_e| std::fmt::Error {})?,
        };
        fmt.write_str(&val)
    }
}

fn numeric_date(key: &str, value: &Value) -> anyhow::Result<SystemTime> {
    let number = value
        .as_number()
        .ok_or_else(|| anyhow::anyhow!("The JWT {key} payload claim must be a number."))?;
    let duration = match number.as_u64() {
        Some(seconds) => Some(Duration::from_secs(seconds)),
        None => number
            .as_f64()
            .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok()),
    };
    duration
        .and_then(|duration| SystemTime::UNIX_EPOCH.checked_add(duration))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "The JWT {key} payload claim must be a nonnegative time representable as SystemTime: {number}"
            )
        })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use anyhow::Result;
    use serde_json::{json, Number, Value};

    use super::JwtPayload;
    use crate::{jwt::JwtPayloadValidator, JoseError, Map};

    #[test]
    fn test_new_payload() -> Result<()> {
        let mut payload = JwtPayload::new();
        payload.set_issuer("iss");
        payload.set_subject("sub");
        payload.set_audience(vec!["aud0", "aud1"]);
        payload.set_expires_at(&SystemTime::UNIX_EPOCH);
        payload.set_not_before(&SystemTime::UNIX_EPOCH);
        payload.set_issued_at(&SystemTime::UNIX_EPOCH);
        payload.set_jwt_id("jti");
        payload.set_claim("payload_claim", Some(json!("payload_claim")))?;

        assert!(matches!(payload.issuer(), Some("iss")));
        assert!(matches!(payload.subject(), Some("sub")));
        assert!(
            matches!(payload.audience(), Some(ref vals) if vals == &vec!["aud0".to_string(), "aud1".to_string()])
        );
        assert!(matches!(payload.expires_at(), Some(ref val) if val == &SystemTime::UNIX_EPOCH));
        assert!(matches!(payload.not_before(), Some(ref val) if val == &SystemTime::UNIX_EPOCH));
        assert!(matches!(payload.issued_at(), Some(ref val) if val == &SystemTime::UNIX_EPOCH));
        assert!(matches!(payload.jwt_id(), Some("jti")));
        assert!(
            matches!(payload.claim("payload_claim"), Some(val) if val == &json!("payload_claim"))
        );

        Ok(())
    }

    #[test]
    fn test_f64_time_payload() -> Result<()> {
        let mut payload = JwtPayload::new();
        payload.set_issuer("iss");
        payload.set_subject("sub");
        payload.set_audience(vec!["aud0", "aud1"]);
        payload.set_expires_at(
            &SystemTime::UNIX_EPOCH
                .checked_add(Duration::new(1, 1))
                .unwrap(),
        );
        payload.set_not_before(
            &SystemTime::UNIX_EPOCH
                .checked_add(Duration::new(12, 12))
                .unwrap(),
        );
        payload.set_issued_at(
            &SystemTime::UNIX_EPOCH
                .checked_add(Duration::new(123, 123))
                .unwrap(),
        );
        payload.set_jwt_id("jti");
        payload.set_claim("payload_claim", Some(json!("payload_claim")))?;

        assert!(matches!(payload.issuer(), Some("iss")));
        assert!(matches!(payload.subject(), Some("sub")));
        assert!(
            matches!(payload.audience(), Some(ref vals) if vals == &vec!["aud0".to_string(), "aud1".to_string()])
        );
        assert!(
            matches!(payload.claim("exp"), Some(Value::Number(ref val)) if val == &Number::from_f64(1.000000001).unwrap())
        );
        assert!(
            matches!(payload.claim("nbf"), Some(Value::Number(ref val)) if val == &Number::from_f64(12.000000012).unwrap())
        );
        assert!(
            matches!(payload.claim("iat"), Some(Value::Number(ref val)) if val == &Number::from_f64(123.000000123).unwrap())
        );
        assert!(
            matches!(payload.expires_at(), Some(ref val) if val == &SystemTime::UNIX_EPOCH.checked_add(Duration::new(1, 1)).unwrap())
        );
        assert!(
            matches!(payload.not_before(), Some(ref val) if val == &SystemTime::UNIX_EPOCH.checked_add(Duration::new(12, 12)).unwrap())
        );
        assert!(
            matches!(payload.issued_at(), Some(ref val) if val == &SystemTime::UNIX_EPOCH.checked_add(Duration::new(123, 123)).unwrap())
        );
        assert!(matches!(payload.jwt_id(), Some("jti")));
        assert!(
            matches!(payload.claim("payload_claim"), Some(val) if val == &json!("payload_claim"))
        );

        Ok(())
    }

    #[test]
    fn test_invalid_numeric_dates() -> Result<()> {
        let mut invalid = vec![json!(-1), json!(-0.125), json!(1e100), json!("10")];
        if SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(u64::MAX))
            .is_none()
        {
            invalid.push(json!(u64::MAX));
        }
        for key in ["exp", "nbf", "iat"] {
            let mut payload = JwtPayload::new();
            payload.set_claim(key, Some(json!(10)))?;
            for value in &invalid {
                let claims = Map::from_iter([(key.to_owned(), value.clone())]);
                assert!(matches!(
                    JwtPayload::from_map(claims.clone()),
                    Err(JoseError::InvalidJwtFormat(_))
                ));
                assert!(matches!(
                    payload.set_claim(key, Some(value.clone())),
                    Err(JoseError::InvalidJwtFormat(_))
                ));
                assert_eq!(payload.claim(key), Some(&json!(10)));
                assert!(matches!(
                    JwtPayloadValidator::new().validate(&JwtPayload { claims }),
                    Err(JoseError::InvalidClaim(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn test_integral_numeric_date_above_f64_precision() -> Result<()> {
        let seconds = (1u64 << 53) + 1;
        if let Some(expected) = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)) {
            let mut payload = JwtPayload::new();
            payload.set_claim("exp", Some(json!(seconds)))?;
            assert_eq!(payload.expires_at(), Some(expected));
        }
        Ok(())
    }

    #[test]
    fn test_typed_numeric_date_setters_preserve_integer_seconds() -> Result<()> {
        let setters: [(&str, fn(&mut JwtPayload, &SystemTime)); 2] = [
            ("nbf", JwtPayload::set_not_before),
            ("iat", JwtPayload::set_issued_at),
        ];
        let epoch = SystemTime::UNIX_EPOCH;
        for (key, setter) in setters {
            let mut payload = JwtPayload::new();
            let ordinary = epoch + Duration::from_secs(10);
            setter(&mut payload, &ordinary);
            assert_eq!(payload.claim(key), Some(&json!(10.0)));
            for seconds in [9_007_199_254_740_993, 900_719_925_474_102_272] {
                if let Some(far_future) = epoch.checked_add(Duration::from_secs(seconds)) {
                    setter(&mut payload, &far_future);
                    assert_eq!(payload.claim(key), Some(&json!(seconds)));
                    assert_eq!(payload.time_claim(key)?, Some(far_future));
                    let claims: Map<String, Value> = serde_json::from_str(&payload.to_string())?;
                    let decoded = JwtPayload::from_map(claims)?;
                    assert_eq!(decoded.time_claim(key)?, Some(far_future));
                }
            }
        }
        Ok(())
    }
}
