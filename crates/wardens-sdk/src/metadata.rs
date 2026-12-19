//! Election descriptions (SPEC.md "Election metadata"): the `MetadataV1` document, its binding
//! to the params, the field layout it implies, ballot encoding and result reading. The wasm
//! exports, the CLI and the gate all call these; nothing else interprets a document.
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_protocol::Digest;
use wardens_protocol::metadata::plain_text_len;
use wardens_protocol::params::{ElectionParams, Eligibility, MAX_FIELDS};

pub use wardens_protocol::metadata::{MAX_METADATA_BYTES, MAX_TITLE_CHARS, metadata_nonce};

pub const VERSION: u64 = 1;
/// The version of a shard's description: [`VERSION`]'s document with a required `group`.
pub const VERSION_GROUP: u64 = 2;
pub const MAX_DESCRIPTION_CHARS: usize = 4000;
pub const MAX_QUESTION_TITLE_CHARS: usize = 200;
pub const MAX_QUESTION_DESCRIPTION_CHARS: usize = 2000;
pub const MAX_OPTION_TITLE_CHARS: usize = 120;
pub const MAX_OPTION_DESCRIPTION_CHARS: usize = 1000;
pub const MAX_QUESTIONS: usize = 8;
pub const MIN_OPTIONS: usize = 2;
pub const MAX_OPTIONS: usize = 12;
pub const MAX_GATE_URL_BYTES: usize = 256;
/// Hex characters of `salt` (16 random bytes).
pub const SALT_HEX_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// One link per voter, the voter key after `#`.
    Links,
    /// The organizer's gate mails each voter its link.
    Email,
    /// One link for everyone; a CSP gate issues credentials behind a challenge.
    Open,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuestionType {
    Single,
    Multiple,
    Ranked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerOption {
    pub title: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub title: String,
    pub description: String,
    #[serde(rename = "type")]
    pub kind: QuestionType,
    pub options: Vec<AnswerOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blank: Option<bool>,
}

/// The group a shard's description (`v: 2`) binds its election to: the election id then fixes
/// the group, its index, the shard count and the attempt (0 = the original).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRef {
    /// The group id, 64 lowercase hex characters.
    pub id: String,
    pub shard: u16,
    pub shards: u16,
    pub attempt: u16,
}

/// The stored document, `v: 1`, or `v: 2` with `group` (SPEC.md "Election groups"). Serde
/// refuses unknown and repeated keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataV1 {
    pub v: u64,
    pub salt: String,
    pub title: String,
    pub description: String,
    pub questions: Vec<Question>,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupRef>,
}

/// What an organizer writes: a document without `v` and `salt`, which [`build_metadata`] adds;
/// with `group` it is a shard's (`v: 2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataDraft {
    pub title: String,
    pub description: String,
    pub questions: Vec<Question>,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("document over {MAX_METADATA_BYTES} bytes")]
    TooLarge,
    #[error("document is not UTF-8")]
    NotUtf8,
    #[error("document is not a MetadataV1 JSON object: {0}")]
    Json(String),
    #[error("unsupported version {0}")]
    Version(u64),
    #[error("{path}: {reason}")]
    Field { path: String, reason: &'static str },
    #[error("the description lays out {got} fields, the params {params}")]
    NumFields { got: usize, params: u8 },
    #[error("the description's largest value is {got}, the params' max_value {params}")]
    MaxValue { got: u64, params: u64 },
    #[error("access {0:?} does not match the params' eligibility")]
    Access(Access),
    #[error("the document's hash is not the params' organizer nonce")]
    NonceMismatch,
    #[error("answer to question {question}: {reason}")]
    Answer {
        question: usize,
        reason: &'static str,
    },
    #[error("{0} answers for {1} questions")]
    AnswerCount(usize, usize),
    #[error("tally has {got} fields, the params {params}")]
    TallyLength { got: usize, params: u8 },
}

fn field(path: impl Into<String>, reason: &'static str) -> MetadataError {
    MetadataError::Field {
        path: path.into(),
        reason,
    }
}

/// One question's place in the ballot: fields `first..first + fields`, the blank option last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionLayout {
    pub kind: QuestionType,
    pub first: usize,
    /// Options plus the blank option.
    pub fields: usize,
    pub blank: bool,
    pub min: u32,
    pub max: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    pub num_fields: usize,
    pub max_value: u64,
    pub questions: Vec<QuestionLayout>,
}

/// The document's bytes and the nonce to put in `ElectionSpec::organizer_nonce`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltMetadata {
    pub bytes: Vec<u8>,
    pub nonce: Digest,
    pub layout: Layout,
}

fn text(path: &str, s: &str, min: usize, max: usize, newline: bool) -> Result<(), MetadataError> {
    match plain_text_len(s, newline) {
        None => Err(field(path, "holds a control or bidi character")),
        Some(n) if n < min => Err(field(path, "is empty")),
        Some(n) if n > max => Err(field(path, "is too long")),
        Some(_) => Ok(()),
    }
}

/// `http(s)://host[:port][/path]`; no credentials, query or fragment, at most
/// [`MAX_GATE_URL_BYTES`]. The scheme is the operator's: a page served over https cannot reach
/// an http gate, and apps only use a gate their operator configured.
pub fn gate_url_ok(url: &str) -> bool {
    if url.len() > MAX_GATE_URL_BYTES
        || !url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return false;
    }
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    host_of(rest.split('/').next().unwrap_or("")).is_some()
}

/// The host of `host[:port]` or `[v6][:port]`; `None` if empty or the port is not digits.
fn host_of(authority: &str) -> Option<&str> {
    let split = if authority.starts_with('[') {
        authority.find(']')? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port) = (authority.get(..split)?, authority.get(split..)?);
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    (port_ok && !host.is_empty()).then_some(host)
}

/// The layout of a structurally valid document's questions; refuses more than `MAX_FIELDS`.
fn layout_of(questions: &[Question]) -> Result<Layout, MetadataError> {
    let mut first = 0usize;
    let mut max_value = 0u64;
    let mut out = Vec::with_capacity(questions.len());
    for q in questions {
        let blank = q.blank == Some(true);
        let n = q.options.len();
        let fields = n + usize::from(blank);
        let (min, max, top) = match q.kind {
            QuestionType::Single => (1, 1, 1),
            QuestionType::Multiple => (q.min.unwrap_or(1), q.max.unwrap_or(n as u32), 1),
            QuestionType::Ranked => (n as u32, n as u32, n as u64 - 1),
        };
        max_value = max_value.max(top);
        out.push(QuestionLayout {
            kind: q.kind,
            first,
            fields,
            blank,
            min,
            max,
        });
        first += fields;
    }
    if first > usize::from(MAX_FIELDS) {
        return Err(field("questions", "lay out more than 64 fields"));
    }
    Ok(Layout {
        num_fields: first,
        max_value,
        questions: out,
    })
}

fn check_questions(questions: &[Question]) -> Result<Layout, MetadataError> {
    if questions.is_empty() || questions.len() > MAX_QUESTIONS {
        return Err(field("questions", "must hold 1 to 8 questions"));
    }
    for (i, q) in questions.iter().enumerate() {
        let p = format!("questions[{i}]");
        text(
            &format!("{p}.title"),
            &q.title,
            1,
            MAX_QUESTION_TITLE_CHARS,
            false,
        )?;
        text(
            &format!("{p}.description"),
            &q.description,
            0,
            MAX_QUESTION_DESCRIPTION_CHARS,
            true,
        )?;
        let n = q.options.len();
        if !(MIN_OPTIONS..=MAX_OPTIONS).contains(&n) {
            return Err(field(format!("{p}.options"), "must hold 2 to 12 options"));
        }
        for (j, o) in q.options.iter().enumerate() {
            let op = format!("{p}.options[{j}]");
            text(
                &format!("{op}.title"),
                &o.title,
                1,
                MAX_OPTION_TITLE_CHARS,
                false,
            )?;
            text(
                &format!("{op}.description"),
                &o.description,
                0,
                MAX_OPTION_DESCRIPTION_CHARS,
                true,
            )?;
        }
        match q.kind {
            QuestionType::Multiple => {
                let min = q.min.unwrap_or(1);
                let max = q.max.unwrap_or(n as u32);
                if min < 1 || min > max || max as usize > n {
                    return Err(field(p, "needs 1 <= min <= max <= options"));
                }
            }
            _ if q.min.is_some() || q.max.is_some() => {
                return Err(field(p, "min and max are for multiple questions only"));
            }
            _ => {}
        }
        if q.kind == QuestionType::Ranked && q.blank.is_some() {
            return Err(field(p, "a ranked question has no blank option"));
        }
    }
    layout_of(questions)
}

/// A `v: 2` document's group: a lowercase hex id, `shard < shards ≤ 1024`, census access.
fn check_group(doc: &MetadataV1) -> Result<(), MetadataError> {
    match (doc.v, &doc.group) {
        (VERSION, None) => Ok(()),
        (VERSION, Some(_)) => Err(field("group", "is for version 2 only")),
        (_, None) => Err(field("group", "is required in version 2")),
        (_, Some(g)) => {
            let hex_ok = g.id.len() == 64
                && g.id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !hex_ok {
                return Err(field("group.id", "must be 64 lowercase hex characters"));
            }
            if g.shards == 0 || g.shards > wardens_protocol::group::MAX_SHARDS {
                return Err(field("group.shards", "must be 1 to 1024"));
            }
            if g.shard >= g.shards {
                return Err(field("group.shard", "must be below shards"));
            }
            if doc.access == Access::Open {
                return Err(field("access", "a group shard is census only"));
            }
            Ok(())
        }
    }
}

/// The group a valid document binds its election to: `(group id, shard, shards, attempt)`.
pub fn group_of(doc: &MetadataV1) -> Option<(Digest, u16, u16, u16)> {
    let g = doc.group.as_ref()?;
    let id = wardens_protocol::wire::parse_hex32(&g.id).ok()?;
    Some((id, g.shard, g.shards, g.attempt))
}

/// The document's own rules, without the params; returns its layout.
pub fn check_document(doc: &MetadataV1) -> Result<Layout, MetadataError> {
    if doc.v != VERSION && doc.v != VERSION_GROUP {
        return Err(MetadataError::Version(doc.v));
    }
    check_group(doc)?;
    if doc.salt.len() != SALT_HEX_LEN
        || !doc
            .salt
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(field("salt", "must be 32 lowercase hex characters"));
    }
    text("title", &doc.title, 1, MAX_TITLE_CHARS, false)?;
    text(
        "description",
        &doc.description,
        0,
        MAX_DESCRIPTION_CHARS,
        true,
    )?;
    match (&doc.access, &doc.gate) {
        (Access::Open, Some(g)) if gate_url_ok(g) => {}
        (Access::Open, Some(_)) => return Err(field("gate", "must be an http or https URL")),
        (Access::Open, None) => return Err(field("gate", "is required for open access")),
        (_, Some(_)) => return Err(field("gate", "is for open access only")),
        (_, None) => {}
    }
    check_questions(&doc.questions)
}

/// Parses `bytes` as a document and checks its own rules: size, UTF-8, a `MetadataV1` object
/// with no unknown or repeated key, then [`check_document`].
pub fn parse_metadata(bytes: &[u8]) -> Result<(MetadataV1, Layout), MetadataError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(MetadataError::TooLarge);
    }
    std::str::from_utf8(bytes).map_err(|_| MetadataError::NotUtf8)?;
    let doc: MetadataV1 =
        serde_json::from_slice(bytes).map_err(|e| MetadataError::Json(e.to_string()))?;
    let layout = check_document(&doc)?;
    Ok((doc, layout))
}

/// `bytes` as the description of the election of `params` (authenticated by the caller): the
/// hash is the params' nonce, the document is valid, its layout is the params' fields and
/// largest value, and open access goes with CSP eligibility. Any failure means "no description".
pub fn validate_metadata(
    bytes: &[u8],
    params: &ElectionParams,
) -> Result<(MetadataV1, Layout), MetadataError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(MetadataError::TooLarge);
    }
    if metadata_nonce(bytes) != params.organizer_nonce {
        return Err(MetadataError::NonceMismatch);
    }
    let (doc, layout) = parse_metadata(bytes)?;
    if layout.num_fields != usize::from(params.num_fields) {
        return Err(MetadataError::NumFields {
            got: layout.num_fields,
            params: params.num_fields,
        });
    }
    if layout.max_value != params.max_value {
        return Err(MetadataError::MaxValue {
            got: layout.max_value,
            params: params.max_value,
        });
    }
    let csp = matches!(params.eligibility, Eligibility::Csp { .. });
    if (doc.access == Access::Open) != csp {
        return Err(MetadataError::Access(doc.access));
    }
    Ok((doc, layout))
}

/// The document of `draft` with `v = 1` (`v = 2` with a group) and a fresh 16-byte `salt` from
/// `rng`, so two elections never share an id; its bytes, nonce and layout.
pub fn build_metadata<R: CryptoRng + ?Sized>(
    draft: MetadataDraft,
    rng: &mut R,
) -> Result<BuiltMetadata, MetadataError> {
    let mut salt = [0u8; SALT_HEX_LEN / 2];
    rng.fill_bytes(&mut salt);
    let doc = MetadataV1 {
        v: if draft.group.is_some() {
            VERSION_GROUP
        } else {
            VERSION
        },
        salt: hex::encode(salt),
        title: draft.title,
        description: draft.description,
        questions: draft.questions,
        access: draft.access,
        gate: draft.gate,
        group: draft.group,
    };
    let bytes = serde_json::to_vec(&doc).map_err(|e| MetadataError::Json(e.to_string()))?;
    let (_, layout) = parse_metadata(&bytes)?;
    Ok(BuiltMetadata {
        nonce: metadata_nonce(&bytes),
        bytes,
        layout,
    })
}

/// The ballot field values of `answers`, one list of option indices per question (the blank
/// option is index `options.len()`): single = one index; multiple = `min..=max` distinct
/// options, or the blank option alone; ranked = every option once, first = `n - 1` points.
pub fn encode_answers(layout: &Layout, answers: &[Vec<u32>]) -> Result<Vec<u64>, MetadataError> {
    if answers.len() != layout.questions.len() {
        return Err(MetadataError::AnswerCount(
            answers.len(),
            layout.questions.len(),
        ));
    }
    let mut votes = vec![0u64; layout.num_fields];
    for (qi, (q, a)) in layout.questions.iter().zip(answers).enumerate() {
        let bad = |reason| MetadataError::Answer {
            question: qi,
            reason,
        };
        let n = q.fields - usize::from(q.blank);
        let mut seen = vec![false; q.fields];
        for &i in a {
            let i = i as usize;
            match seen.get_mut(i) {
                Some(s) if !*s => *s = true,
                Some(_) => return Err(bad("an option is chosen twice")),
                None => return Err(bad("no such option")),
            }
        }
        let blank_alone = q.blank && a.len() == 1 && a.first() == Some(&(n as u32));
        match q.kind {
            QuestionType::Single if a.len() != 1 => return Err(bad("choose exactly one option")),
            QuestionType::Multiple if !blank_alone => {
                if a.iter().any(|&i| i as usize >= n) {
                    return Err(bad("the blank option goes alone"));
                }
                if a.len() < q.min as usize || a.len() > q.max as usize {
                    return Err(bad("too few or too many options"));
                }
            }
            QuestionType::Ranked if a.len() != n => return Err(bad("rank every option")),
            _ => {}
        }
        for (rank, &i) in a.iter().enumerate() {
            let v = match q.kind {
                QuestionType::Ranked => (n - 1 - rank) as u64,
                _ => 1,
            };
            if let Some(slot) = votes.get_mut(q.first + i as usize) {
                *slot = v;
            }
        }
    }
    Ok(votes)
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionTally {
    pub value: u64,
    /// `value / Σ` (single) or `value / counted` (multiple); `None` for ranked questions, a
    /// question whose total is 0 and a question that fails its sum check.
    pub share: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionTally {
    pub kind: QuestionType,
    /// One entry per field of the question, the blank option last.
    pub options: Vec<OptionTally>,
    pub blank: bool,
    /// The sum check passed. It proves nothing: a cheat can keep the sums right.
    pub consistent: bool,
}

/// The tally of `params` per question, with the sum checks of SPEC.md "Election metadata" for
/// `counted` ballots of weight 1. `layout` must be the one [`validate_metadata`] returned.
pub fn decode_tally(
    layout: &Layout,
    params: &ElectionParams,
    tally: &[u64],
    counted: u64,
) -> Result<Vec<QuestionTally>, MetadataError> {
    if tally.len() != usize::from(params.num_fields) || layout.num_fields != tally.len() {
        return Err(MetadataError::TallyLength {
            got: tally.len(),
            params: params.num_fields,
        });
    }
    let c = u128::from(counted);
    let mut out = Vec::with_capacity(layout.questions.len());
    for q in &layout.questions {
        let values = tally
            .get(q.first..q.first + q.fields)
            .ok_or(MetadataError::TallyLength {
                got: tally.len(),
                params: params.num_fields,
            })?;
        let n = (q.fields - usize::from(q.blank)) as u128;
        let sum: u128 = values.iter().map(|&v| u128::from(v)).sum();
        let cap = match q.kind {
            QuestionType::Ranked => c * n.saturating_sub(1),
            _ => c,
        };
        let in_range = values.iter().all(|&v| u128::from(v) <= cap);
        let sum_ok = match q.kind {
            QuestionType::Single => sum == c,
            QuestionType::Ranked => sum == c * n * n.saturating_sub(1) / 2,
            // A blank ballot adds 1 to the question, which min >= 1 already allows.
            QuestionType::Multiple => {
                let lo = if q.blank { c } else { c * u128::from(q.min) };
                lo <= sum && sum <= c * u128::from(q.max)
            }
        };
        let consistent = in_range && sum_ok;
        let denom = match q.kind {
            QuestionType::Single => sum,
            QuestionType::Multiple => c,
            QuestionType::Ranked => 0,
        };
        let shares = consistent && sum > 0 && denom > 0;
        out.push(QuestionTally {
            kind: q.kind,
            options: values
                .iter()
                .map(|&v| OptionTally {
                    value: v,
                    share: shares.then(|| v as f64 / denom as f64),
                })
                .collect(),
            blank: q.blank,
            consistent,
        });
    }
    Ok(out)
}
