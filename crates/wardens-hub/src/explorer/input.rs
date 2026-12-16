//! Strict request input: unknown, duplicate or empty query parameters, signs, whitespace,
//! exponents, overflow, bad percent-encoding and malformed hex are refused, never coerced.
use std::collections::BTreeMap;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use super::error::{Code, ExplorerError};

/// Default and largest `limit`.
pub const DEFAULT_LIMIT: u32 = 20;
pub const MAX_LIMIT: u32 = 100;

/// Path parameters, with axum's plain-text rejection turned into an explorer error.
pub struct ExPath<T>(pub T);

impl<T, S> FromRequestParts<S> for ExPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ExplorerError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(t)) => Ok(ExPath(t)),
            Err(e) => Err(ExplorerError::bad(format!("path: {}", e.body_text()))),
        }
    }
}

/// The decoded query parameters of a request, each named in the route's allowed list.
pub struct Query(BTreeMap<&'static str, String>);

impl Query {
    pub fn parse(raw: Option<&str>, allowed: &[&'static str]) -> Result<Query, ExplorerError> {
        let mut out = BTreeMap::new();
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return Ok(Query(out));
        };
        for pair in raw.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| ExplorerError::bad(format!("parameter {pair:?} has no value")))?;
            let (k, v) = (percent_decode(k)?, percent_decode(v)?);
            let name = allowed.iter().find(|a| **a == k).ok_or_else(|| {
                ExplorerError::new(Code::UnknownParameter, format!("unknown parameter {k:?}"))
            })?;
            if v.is_empty() {
                return Err(ExplorerError::bad(format!("parameter {k} is empty")));
            }
            if out.insert(*name, v).is_some() {
                return Err(ExplorerError::bad(format!("parameter {k} is repeated")));
            }
        }
        Ok(Query(out))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// `page` (default 0) and `limit` (1..=100, default 20).
    pub fn page(&self) -> Result<Page, ExplorerError> {
        let page = self.get("page").map(|v| u32_param("page", v)).transpose()?;
        let limit = self
            .get("limit")
            .map(|v| u32_param("limit", v))
            .transpose()?;
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(ExplorerError::bad(format!("limit must be 1..={MAX_LIMIT}")));
        }
        Ok(Page {
            page: page.unwrap_or(0),
            limit,
        })
    }
}

/// `%XX` escapes decoded, nothing else (`+` stays `+`); the result must be UTF-8.
fn percent_decode(s: &str) -> Result<String, ExplorerError> {
    let bad = || ExplorerError::bad("malformed percent-encoding in the query");
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let hi = bytes.next().and_then(hex_digit).ok_or_else(bad)?;
        let lo = bytes.next().and_then(hex_digit).ok_or_else(bad)?;
        out.push(hi << 4 | lo);
    }
    String::from_utf8(out).map_err(|_| bad())
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// A u32 in plain decimal digits: no sign, space, exponent or overflow.
pub fn u32_param(name: &str, v: &str) -> Result<u32, ExplorerError> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExplorerError::bad(format!("{name} must be decimal digits")));
    }
    v.parse()
        .map_err(|_| ExplorerError::bad(format!("{name} is over {}", u32::MAX)))
}

/// `len` bytes as `2 * len` hex digits, either case, with an optional `0x`.
pub fn hex_param(name: &str, v: &str, len: usize) -> Result<Vec<u8>, ExplorerError> {
    let digits = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    let bad = || {
        ExplorerError::new(
            Code::MalformedHex,
            format!("{name} must be {} hex digits", 2 * len),
        )
    };
    if digits.len() != 2 * len {
        return Err(bad());
    }
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [hi, lo] => Some(hex_digit(*hi)? << 4 | hex_digit(*lo)?),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(bad)
}

/// A 32-byte id or digest ([`hex_param`]).
pub fn hex32_param(name: &str, v: &str) -> Result<[u8; 32], ExplorerError> {
    let bytes = hex_param(name, v, 32)?;
    bytes
        .try_into()
        .map_err(|_| ExplorerError::internal("hex32 length"))
}

/// A requested page: `page` 0-based, `limit` items.
#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub page: u32,
    pub limit: u32,
}

impl Page {
    /// Items before this page.
    pub fn offset(&self) -> u64 {
        u64::from(self.page) * u64::from(self.limit)
    }

    /// The pagination of this page over `total` items; 4043 past the last page (an empty list
    /// has page 0 only).
    pub fn of(&self, total: u64) -> Result<super::dto::Pagination, ExplorerError> {
        let limit = u64::from(self.limit);
        let last = total.saturating_sub(1) / limit;
        let current = u64::from(self.page);
        if current > last {
            return Err(ExplorerError::new(
                Code::PageNotFound,
                format!("page {current} is past the last page, {last}"),
            ));
        }
        Ok(super::dto::Pagination {
            total_items: total,
            previous_page: current.checked_sub(1),
            current_page: current,
            next_page: (current < last).then_some(current + 1),
            last_page: last,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r: Result<Query, ExplorerError>) -> u16 {
        r.err().map(|e| e.code.number()).unwrap_or(0)
    }

    #[test]
    fn queries_are_strict() {
        let allowed = &["page", "limit", "q"];
        let q = Query::parse(Some("page=2&limit=5&q=a%2Fb+c"), allowed).unwrap();
        assert_eq!(q.get("q"), Some("a/b+c"));
        assert_eq!((q.page().unwrap().page, q.page().unwrap().limit), (2, 5));
        assert!(Query::parse(None, allowed).unwrap().get("page").is_none());
        assert!(
            Query::parse(Some(""), allowed)
                .unwrap()
                .get("page")
                .is_none()
        );
        for (raw, want) in [
            ("nope=1", 4001),
            ("page=1&page=2", 4000),
            ("page=", 4000),
            ("page", 4000),
            ("page=1&", 4000),
            ("&page=1", 4000),
            ("q=%2", 4000),
            ("q=%zz", 4000),
            ("q=%ff", 4000),
        ] {
            assert_eq!(code(Query::parse(Some(raw), allowed)), want, "{raw}");
        }
        for v in ["-1", "+1", " 1", "1 ", "1e3", "0x10", "4294967296", "1.0"] {
            let q = Query::parse(Some(&format!("page={v}")), allowed).unwrap();
            assert_eq!(q.page().unwrap_err().code, Code::BadParameter, "{v}");
        }
        for v in ["0", "101"] {
            let q = Query::parse(Some(&format!("limit={v}")), allowed).unwrap();
            assert_eq!(q.page().unwrap_err().code, Code::BadParameter, "{v}");
        }
        assert_eq!(
            Query::parse(Some("page=4294967295"), allowed)
                .unwrap()
                .page()
                .unwrap()
                .page,
            u32::MAX
        );
    }

    #[test]
    fn hex_takes_an_optional_prefix_and_either_case() {
        let id = [0xAB; 32];
        let lower = "ab".repeat(32);
        assert_eq!(hex32_param("id", &lower).unwrap(), id);
        assert_eq!(
            hex32_param("id", &format!("0x{}", lower.to_uppercase())).unwrap(),
            id
        );
        assert_eq!(hex32_param("id", &format!("0X{lower}")).unwrap(), id);
        for bad in [
            &lower[1..],
            &format!("{lower}00"),
            &"zz".repeat(32),
            "",
            "0x",
        ] {
            assert_eq!(hex32_param("id", bad).unwrap_err().code, Code::MalformedHex);
        }
    }

    #[test]
    fn pages_follow_vocdoni_node() {
        let p = |page, limit| Page { page, limit };
        let empty = p(0, 20).of(0).unwrap();
        assert_eq!(
            (empty.previous_page, empty.next_page, empty.last_page),
            (None, None, 0)
        );
        assert_eq!(p(1, 20).of(0).unwrap_err().code, Code::PageNotFound);
        let first = p(0, 10).of(25).unwrap();
        assert_eq!(
            (first.previous_page, first.next_page, first.last_page),
            (None, Some(1), 2)
        );
        let last = p(2, 10).of(25).unwrap();
        assert_eq!((last.previous_page, last.next_page), (Some(1), None));
        assert_eq!(p(3, 10).of(25).unwrap_err().code, Code::PageNotFound);
        assert_eq!(p(0, 10).of(10).unwrap().last_page, 0);
        assert_eq!(p(u32::MAX, 100).offset(), u64::from(u32::MAX) * 100);
    }
}
