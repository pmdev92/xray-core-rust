use serde::{Deserialize, Deserializer};

/// Deserialize `Option<u64>`, treating null, an empty/whitespace string as `None`,
/// and accepting either a JSON number or a numeric string.
pub fn deserialize_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        U64(u64),
        I64(i64),
        F64(f64),
        Str(String),
    }

    match Option::<Value>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Value::U64(n)) => Ok(Some(n)),
        Some(Value::I64(n)) if n >= 0 => Ok(Some(n as u64)),
        Some(Value::I64(_)) => Err(serde::de::Error::custom("expected a non-negative integer")),
        Some(Value::F64(n)) if n >= 0.0 && n.fract() == 0.0 => Ok(Some(n as u64)),
        Some(Value::F64(_)) => Err(serde::de::Error::custom("expected a non-negative integer")),
        Some(Value::Str(s)) => {
            let s = s.trim();
            if s.is_empty() {
                Ok(None)
            } else {
                s.parse::<u64>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}
