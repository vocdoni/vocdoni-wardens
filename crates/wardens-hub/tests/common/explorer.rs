//! Explorer API test helpers: a JSON client that checks every answer against the OpenAPI
//! document the hub serves (the subset of JSON Schema the document uses), and the error shape.
use serde_json::Value;

pub const PREFIX: &str = "/explorer/v1";

/// The served OpenAPI document and a client of one hub.
pub struct Explorer {
    pub base: String,
    pub doc: Value,
    client: reqwest::Client,
}

/// One answer: status, `Retry-After`, CORS origin and the JSON body.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub retry_after: Option<String>,
    pub content_type: Option<String>,
    pub body: Value,
    pub raw: Vec<u8>,
}

impl Answer {
    /// The error code of a non-200 answer.
    pub fn code(&self) -> u64 {
        self.body["code"].as_u64().expect("an error code")
    }
}

impl Explorer {
    pub async fn new(addr: std::net::SocketAddr) -> Explorer {
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();
        let raw = client
            .get(format!("{base}{PREFIX}/openapi.json"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let doc = serde_json::from_slice(&raw).expect("an OpenAPI document");
        Explorer { base, doc, client }
    }

    /// `GET PREFIX/path`, unchecked.
    pub async fn raw(&self, path: &str) -> Answer {
        let r = self
            .client
            .get(format!("{}{PREFIX}{path}", self.base))
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let header = |n: &str| r.headers().get(n).map(|v| v.to_str().unwrap().to_string());
        let (retry_after, content_type) = (header("retry-after"), header("content-type"));
        let raw = r.bytes().await.unwrap().to_vec();
        let body = serde_json::from_slice(&raw)
            .unwrap_or_else(|e| panic!("GET {path} ({status}): not JSON: {e}"));
        Answer {
            status,
            retry_after,
            content_type,
            body,
            raw,
        }
    }

    /// `GET PREFIX/path`, checked against the document's schema for `route` and the status.
    pub async fn get(&self, route: &str, path: &str) -> Answer {
        let a = self.raw(path).await;
        assert_eq!(
            a.content_type.as_deref(),
            Some("application/json"),
            "{path}"
        );
        let schema = self.response_schema(route, a.status);
        if let Err(e) = self.check(&schema, &a.body, "$") {
            panic!("GET {path} ({}): {e}\n{}", a.status, a.body);
        }
        if a.status == 503 {
            assert_eq!(a.retry_after.as_deref(), Some("1"), "{path}");
        }
        a
    }

    /// The 200 body of `GET PREFIX/path`.
    pub async fn ok(&self, route: &str, path: &str) -> Value {
        let a = self.get(route, path).await;
        assert_eq!(a.status, 200, "GET {path}: {}", a.body);
        a.body
    }

    /// The error code of `GET PREFIX/path`, which must have `status`.
    pub async fn err(&self, route: &str, path: &str, status: u16) -> u64 {
        let a = self.get(route, path).await;
        assert_eq!(a.status, status, "GET {path}: {}", a.body);
        a.code()
    }

    fn response_schema(&self, route: &str, status: u16) -> Value {
        let op = &self.doc["paths"][format!("{PREFIX}{route}")]["get"];
        assert!(op.is_object(), "{route} is not documented");
        let r = &op["responses"][status.to_string()];
        assert!(r.is_object(), "{route}: status {status} is not documented");
        r["content"]["application/json"]["schema"].clone()
    }

    fn resolve<'a>(&'a self, s: &'a Value) -> &'a Value {
        match s.get("$ref").and_then(Value::as_str) {
            Some(r) => {
                let name = r.strip_prefix("#/components/schemas/").expect("local ref");
                self.resolve(&self.doc["components"]["schemas"][name])
            }
            None => s,
        }
    }

    /// Properties `s` declares, through refs and `allOf`.
    fn properties(&self, s: &Value) -> Vec<String> {
        let s = self.resolve(s);
        let mut out: Vec<String> = s
            .get("properties")
            .and_then(Value::as_object)
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default();
        for part in s
            .get("allOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            out.extend(self.properties(part));
        }
        out
    }

    /// `v` against schema `s`; an object may hold only declared properties.
    pub fn check(&self, s: &Value, v: &Value, at: &str) -> Result<(), String> {
        self.check_in(s, v, at, true)
    }

    fn check_in(&self, s: &Value, v: &Value, at: &str, closed: bool) -> Result<(), String> {
        let s = self.resolve(s);
        if let Some(parts) = s.get("allOf").and_then(Value::as_array) {
            for p in parts {
                self.check_in(p, v, at, false)?;
            }
            if closed {
                self.closed(s, v, at)?;
            }
        }
        if let Some(parts) = s.get("oneOf").and_then(Value::as_array) {
            let ok = parts
                .iter()
                .filter(|p| self.check_in(p, v, at, closed).is_ok())
                .count();
            if ok != 1 {
                return Err(format!("{at}: {ok} oneOf branches match {v}"));
            }
        }
        if let Some(t) = s.get("type") {
            let types: Vec<&str> = match t {
                Value::String(t) => vec![t.as_str()],
                Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
                _ => return Err(format!("{at}: bad type {t}")),
            };
            let is = |t: &str| match t {
                "null" => v.is_null(),
                "boolean" => v.is_boolean(),
                "integer" => v.is_u64() || v.is_i64(),
                "number" => v.is_number(),
                "string" => v.is_string(),
                "array" => v.is_array(),
                "object" => v.is_object(),
                _ => false,
            };
            if !types.iter().any(|t| is(t)) {
                return Err(format!("{at}: {v} is not {types:?}"));
            }
        }
        if v.is_null() {
            return Ok(());
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array)
            && !e.contains(v)
        {
            return Err(format!("{at}: {v} not in {e:?}"));
        }
        if let Some(n) = v.as_f64() {
            if s.get("minimum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n < m)
            {
                return Err(format!("{at}: {n} below its minimum"));
            }
            if s.get("maximum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n > m)
            {
                return Err(format!("{at}: {n} above its maximum"));
            }
        }
        if let Some(text) = v.as_str() {
            if let Some(p) = s.get("pattern").and_then(Value::as_str)
                && !matches_pattern(p, text)
            {
                return Err(format!("{at}: {text:?} does not match {p}"));
            }
            if s.get("format").and_then(Value::as_str) == Some("date-time") && !is_time(text) {
                return Err(format!("{at}: {text:?} is not an RFC 3339 UTC time"));
            }
        }
        if let (Some(items), Some(arr)) = (s.get("items"), v.as_array()) {
            for (i, x) in arr.iter().enumerate() {
                self.check_in(items, x, &format!("{at}[{i}]"), true)?;
            }
        }
        if let Some(obj) = v.as_object() {
            for r in s
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let k = r.as_str().unwrap();
                if !obj.contains_key(k) {
                    return Err(format!("{at}: missing {k}"));
                }
            }
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                for (k, x) in obj {
                    if let Some(ps) = props.get(k) {
                        self.check_in(ps, x, &format!("{at}.{k}"), true)?;
                    }
                }
                if closed && s.get("allOf").is_none() {
                    self.closed(s, v, at)?;
                }
            }
        }
        Ok(())
    }

    fn closed(&self, s: &Value, v: &Value, at: &str) -> Result<(), String> {
        let known = self.properties(s);
        for k in v.as_object().into_iter().flat_map(|o| o.keys()) {
            if !known.contains(k) {
                return Err(format!("{at}: undeclared property {k}"));
            }
        }
        Ok(())
    }
}

/// The patterns the document uses on responses.
fn matches_pattern(p: &str, s: &str) -> bool {
    let hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match p {
        "^[0-9a-f]{64}$" => s.len() == 64 && hex(s),
        "^[0-9a-f]{4}$" => s.len() == 4 && hex(s),
        "^([0-9a-f]{2})*$" => s.len().is_multiple_of(2) && hex(s),
        "^(0|[1-9][0-9]*)$" => {
            s == "0"
                || (!s.starts_with('0') && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        }
        _ => panic!("pattern {p} is not supported by this checker"),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}
