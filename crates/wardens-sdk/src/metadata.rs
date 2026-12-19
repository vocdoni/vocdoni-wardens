//! Election descriptions (SPEC.md "Election metadata"): the version 3 document (4 for a
//! shard), its binding to the election's id and ballot policy, the ballot mode its layout
//! implies, ballot encoding and result reading. The wasm exports, the CLI and the gate all call
//! these; nothing else interprets a document.
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_protocol::Digest;
use wardens_protocol::metadata::plain_text_len;
use wardens_protocol::params::Eligibility;

pub use wardens_protocol::metadata::{MAX_METADATA_BYTES, MAX_TITLE_CHARS, metadata_nonce};

/// Versions 1 and 2 described stock elections' fields; a reader treats them as absent.
pub const VERSION: u64 = 3;
/// The version of a shard's description: [`VERSION`]'s document with a required `group`.
pub const VERSION_GROUP: u64 = 4;
pub const MAX_DESCRIPTION_CHARS: usize = 4000;
pub const MAX_STATEMENT_TITLE_CHARS: usize = 200;
pub const MAX_STATEMENT_DESCRIPTION_CHARS: usize = 2000;
pub const MAX_OPTION_TITLE_CHARS: usize = 120;
pub const MAX_OPTION_DESCRIPTION_CHARS: usize = 1000;
pub const MIN_OPTIONS: usize = 2;
pub const MAX_OPTIONS: usize = 12;
pub const MIN_STATEMENTS: usize = 2;
pub const MAX_STATEMENTS: usize = 64;
/// Upper bound of `groupSize`, a presentation hint (after Davinci) that no check reads.
pub const MAX_GROUP_SIZE: u8 = 64;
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

/// The four ballot layouts an election can have; each is exactly one ballot mode ([`mode_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LayoutKind {
    /// One option of n, or the blank option (last field) when the layout has one.
    Single,
    /// `min..=max` distinct options of n; no blank option (`min = 0` allows none).
    Multiple,
    /// Every option ranked: the first gets n − 1 points, the last 0 (a Borda count).
    Ranked,
    /// k statements, each approved (1) or not (0).
    Yesno,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerOption {
    pub title: String,
    pub description: String,
}

/// The ballot of a document, tagged by `type`. The election's title and description are the
/// question; a `yesno` layout lists statements instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum BallotLayout {
    Single {
        options: Vec<AnswerOption>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blank: Option<bool>,
    },
    Multiple {
        options: Vec<AnswerOption>,
        min: u32,
        max: u32,
    },
    Ranked {
        options: Vec<AnswerOption>,
    },
    Yesno {
        statements: Vec<AnswerOption>,
    },
}

/// The group a shard's description (`v: 4`) binds its election to: the election id then fixes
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

/// The stored document, `v: 3`, or `v: 4` with `group` (SPEC.md "Election groups"). Serde
/// refuses unknown and repeated keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub v: u64,
    pub salt: String,
    pub title: String,
    pub description: String,
    pub layout: BallotLayout,
    #[serde(rename = "groupSize", default, skip_serializing_if = "Option::is_none")]
    pub group_size: Option<u8>,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupRef>,
}

/// What an organizer writes: a document without `v` and `salt`, which [`build_metadata`] adds;
/// with `group` it is a shard's (`v: 4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataDraft {
    pub title: String,
    pub description: String,
    pub layout: BallotLayout,
    #[serde(rename = "groupSize", default, skip_serializing_if = "Option::is_none")]
    pub group_size: Option<u8>,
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
    #[error("document is not a version 3 JSON object: {0}")]
    Json(String),
    #[error("unsupported version {0}")]
    Version(u64),
    #[error("{path}: {reason}")]
    Field { path: String, reason: &'static str },
    #[error("the description's layout is not the election's ballot mode")]
    Mode,
    #[error("access {0:?} does not match the params' eligibility")]
    Access(Access),
    #[error("the document's hash is not the params' organizer nonce")]
    NonceMismatch,
    #[error("answer: {0}")]
    Answer(&'static str),
    #[error("tally has {got} lanes, the policy {policy}")]
    TallyLength { got: usize, policy: u8 },
    #[error("tally: {0}")]
    Tally(String),
}

fn field(path: impl Into<String>, reason: &'static str) -> MetadataError {
    MetadataError::Field {
        path: path.into(),
        reason,
    }
}

/// A document's ballot as the checks read it: the layout, its choices (options or statements),
/// whether a blank option ends the fields, and `min..=max` choices (`multiple`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    pub kind: LayoutKind,
    pub choices: usize,
    pub blank: bool,
    pub min: u32,
    pub max: u32,
    /// Choices plus the blank option: the ballot's fields.
    pub num_fields: usize,
    pub group_size: Option<u8>,
}

/// The document's bytes and the nonce to put in `ElectionSpec::organizer_nonce`; `mode` is
/// [`mode_of`] its layout, the `ElectionSpec::mode` the election must take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltMetadata {
    pub bytes: Vec<u8>,
    pub nonce: Digest,
    pub layout: Layout,
    pub mode: BallotMode,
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

/// The ballot mode a layout's election must have (SPEC.md "Election metadata"): unweighted,
/// cost exponent 1, with the field range and sum bounds of its layout.
pub fn mode_of(layout: &Layout) -> BallotMode {
    let n = layout.num_fields as u64;
    let (max_value, unique, min_sum, max_sum) = match layout.kind {
        LayoutKind::Single => (1, false, 1, 1),
        LayoutKind::Multiple => (1, false, u64::from(layout.min), u64::from(layout.max)),
        LayoutKind::Ranked => {
            let points = n * n.saturating_sub(1) / 2;
            (n.saturating_sub(1), true, points, points)
        }
        LayoutKind::Yesno => (1, false, 0, n),
    };
    BallotMode {
        num_fields: u8::try_from(layout.num_fields).unwrap_or(u8::MAX),
        min_value: 0,
        max_value,
        unique_values: unique,
        cost_exponent: 1,
        max_value_sum: max_sum,
        min_value_sum: min_sum,
        cost_from_weight: false,
        weighted: false,
    }
}

/// The layout of a `<kind>:<n>` string (`single:4`, `multiple:6`, `ranked:5`, `yesno:8`): no
/// blank option, `multiple` allows `0..=n` choices. For tools that pick a mode by name; the
/// size is checked as a document's would be.
pub fn parse_layout_spec(spec: &str) -> Result<Layout, MetadataError> {
    let bad = || field("layout", "expected <single|multiple|ranked|yesno>:<n>");
    let (kind, n) = spec.split_once(':').ok_or_else(bad)?;
    let n: usize = n.parse().map_err(|_| bad())?;
    let kind: LayoutKind =
        serde_json::from_value(serde_json::Value::String(kind.into())).map_err(|_| bad())?;
    let (lo, hi) = match kind {
        LayoutKind::Yesno => (MIN_STATEMENTS, MAX_STATEMENTS),
        _ => (MIN_OPTIONS, MAX_OPTIONS),
    };
    if !(lo..=hi).contains(&n) {
        return Err(field("layout", "holds too few or too many entries"));
    }
    let k = n as u32;
    let (min, max) = match kind {
        LayoutKind::Single => (1, 1),
        LayoutKind::Multiple | LayoutKind::Yesno => (0, k),
        LayoutKind::Ranked => (k, k),
    };
    Ok(Layout {
        kind,
        choices: n,
        blank: false,
        min,
        max,
        num_fields: n,
        group_size: None,
    })
}

fn check_choices(
    path: &str,
    list: &[AnswerOption],
    (min, max): (usize, usize),
    (title, description): (usize, usize),
) -> Result<(), MetadataError> {
    if !(min..=max).contains(&list.len()) {
        return Err(field(path, "holds too few or too many entries"));
    }
    for (j, o) in list.iter().enumerate() {
        text(&format!("{path}[{j}].title"), &o.title, 1, title, false)?;
        text(
            &format!("{path}[{j}].description"),
            &o.description,
            0,
            description,
            true,
        )?;
    }
    Ok(())
}

/// The layout of a document's ballot, once its own rules pass.
fn check_layout(layout: &BallotLayout, group_size: Option<u8>) -> Result<Layout, MetadataError> {
    if group_size.is_some_and(|g| g == 0 || g > MAX_GROUP_SIZE) {
        return Err(field("groupSize", "must be 1 to 64"));
    }
    let options = (MIN_OPTIONS, MAX_OPTIONS);
    let option_text = (MAX_OPTION_TITLE_CHARS, MAX_OPTION_DESCRIPTION_CHARS);
    let (kind, choices, blank, min, max) = match layout {
        BallotLayout::Single { options: o, blank } => {
            check_choices("layout.options", o, options, option_text)?;
            (LayoutKind::Single, o.len(), *blank == Some(true), 1, 1)
        }
        BallotLayout::Multiple {
            options: o,
            min,
            max,
        } => {
            check_choices("layout.options", o, options, option_text)?;
            if *max < 1 || min > max || *max as usize > o.len() {
                return Err(field(
                    "layout",
                    "needs 0 <= min <= max <= options and max >= 1",
                ));
            }
            (LayoutKind::Multiple, o.len(), false, *min, *max)
        }
        BallotLayout::Ranked { options: o } => {
            check_choices("layout.options", o, options, option_text)?;
            let n = o.len() as u32;
            (LayoutKind::Ranked, o.len(), false, n, n)
        }
        BallotLayout::Yesno { statements } => {
            check_choices(
                "layout.statements",
                statements,
                (MIN_STATEMENTS, MAX_STATEMENTS),
                (MAX_STATEMENT_TITLE_CHARS, MAX_STATEMENT_DESCRIPTION_CHARS),
            )?;
            let k = statements.len() as u32;
            (LayoutKind::Yesno, statements.len(), false, 0, k)
        }
    };
    Ok(Layout {
        kind,
        choices,
        blank,
        min,
        max,
        num_fields: choices + usize::from(blank),
        group_size,
    })
}

/// A `v: 4` document's group: a lowercase hex id, `shard < shards ≤ 1024`, census access.
fn check_group(doc: &Metadata) -> Result<(), MetadataError> {
    match (doc.v, &doc.group) {
        (VERSION, None) => Ok(()),
        (VERSION, Some(_)) => Err(field("group", "is for version 4 only")),
        (_, None) => Err(field("group", "is required in version 4")),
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
pub fn group_of(doc: &Metadata) -> Option<(Digest, u16, u16, u16)> {
    let g = doc.group.as_ref()?;
    let id = wardens_protocol::wire::parse_hex32(&g.id).ok()?;
    Some((id, g.shard, g.shards, g.attempt))
}

/// The document's own rules, without the election; returns its layout. Versions 1 and 2 are
/// refused: their fields were a stock election's.
pub fn check_document(doc: &Metadata) -> Result<Layout, MetadataError> {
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
    check_layout(&doc.layout, doc.group_size)
}

/// Parses `bytes` as a document and checks its own rules: size, UTF-8, a [`Metadata`] object
/// with no unknown or repeated key, then [`check_document`].
pub fn parse_metadata(bytes: &[u8]) -> Result<(Metadata, Layout), MetadataError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(MetadataError::TooLarge);
    }
    std::str::from_utf8(bytes).map_err(|_| MetadataError::NotUtf8)?;
    let doc: Metadata =
        serde_json::from_slice(bytes).map_err(|e| MetadataError::Json(e.to_string()))?;
    let layout = check_document(&doc)?;
    Ok((doc, layout))
}

/// `bytes` as the description of `policy`'s election (`policy` already bound to the signed
/// params): its hash is the nonce, its layout's [`mode_of`] is the policy's mode field for field,
/// and open access goes with CSP eligibility. Any failure means "no description".
pub fn validate_metadata(
    bytes: &[u8],
    policy: &StarkElectionParams,
) -> Result<(Metadata, Layout), MetadataError> {
    let params = &policy.wardens;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(MetadataError::TooLarge);
    }
    if metadata_nonce(bytes) != params.organizer_nonce {
        return Err(MetadataError::NonceMismatch);
    }
    let (doc, layout) = parse_metadata(bytes)?;
    if policy.mode != mode_of(&layout) {
        return Err(MetadataError::Mode);
    }
    let csp = matches!(params.eligibility, Eligibility::Csp { .. });
    if (doc.access == Access::Open) != csp {
        return Err(MetadataError::Access(doc.access));
    }
    Ok((doc, layout))
}

/// The document of `draft` with `v = 3` (`v = 4` with a group) and a fresh 16-byte `salt` from
/// `rng`, so two elections never share an id; its bytes, nonce, layout and ballot mode.
pub fn build_metadata<R: CryptoRng + ?Sized>(
    draft: MetadataDraft,
    rng: &mut R,
) -> Result<BuiltMetadata, MetadataError> {
    let mut salt = [0u8; SALT_HEX_LEN / 2];
    rng.fill_bytes(&mut salt);
    let doc = Metadata {
        v: if draft.group.is_some() {
            VERSION_GROUP
        } else {
            VERSION
        },
        salt: hex::encode(salt),
        title: draft.title,
        description: draft.description,
        layout: draft.layout,
        group_size: draft.group_size,
        access: draft.access,
        gate: draft.gate,
        group: draft.group,
    };
    let bytes = serde_json::to_vec(&doc).map_err(|e| MetadataError::Json(e.to_string()))?;
    let (_, layout) = parse_metadata(&bytes)?;
    Ok(BuiltMetadata {
        nonce: metadata_nonce(&bytes),
        mode: mode_of(&layout),
        bytes,
        layout,
    })
}

/// The ballot field values of `answer`, choice indices (the blank option is index `choices`):
/// single = one index; multiple = `min..=max` distinct options; ranked = every option once,
/// first = `n − 1` points; yesno = the approved statements, any number.
pub fn encode_answers(layout: &Layout, answer: &[u32]) -> Result<Vec<u64>, MetadataError> {
    let mut seen = vec![false; layout.num_fields];
    for &i in answer {
        match seen.get_mut(i as usize) {
            Some(s) if !*s => *s = true,
            Some(_) => return Err(MetadataError::Answer("a choice is made twice")),
            None => return Err(MetadataError::Answer("no such choice")),
        }
    }
    let n = layout.choices;
    let count = answer.len();
    match layout.kind {
        LayoutKind::Single if count != 1 => {
            return Err(MetadataError::Answer("choose exactly one option"));
        }
        LayoutKind::Multiple if count < layout.min as usize || count > layout.max as usize => {
            return Err(MetadataError::Answer("too few or too many options"));
        }
        LayoutKind::Ranked if count != n => return Err(MetadataError::Answer("rank every option")),
        _ => {}
    }
    let mut votes = vec![0u64; layout.num_fields];
    for (rank, &i) in answer.iter().enumerate() {
        let v = match layout.kind {
            LayoutKind::Ranked => (n - 1 - rank) as u64,
            _ => 1,
        };
        if let Some(slot) = votes.get_mut(i as usize) {
            *slot = v;
        }
    }
    Ok(votes)
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionTally {
    /// Ballots that chose it (single, multiple), its points (ranked) or its approvals (yesno).
    pub value: u64,
    /// `value / Σ` (single) or `value / counted` (multiple, yesno); `None` for ranked, a total
    /// of 0 and a tally that fails its sum check.
    pub share: Option<f64>,
    /// Yesno: counted ballots that did not approve it, which cannot tell "no" from blank.
    pub not_approved: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LayoutTally {
    pub kind: LayoutKind,
    /// One entry per field, the blank option last.
    pub options: Vec<OptionTally>,
    pub blank: bool,
    /// The sum checks of SPEC.md "Election metadata" passed; the ballot proofs make them hold
    /// for honest wardens, so a failure means a proof or an opening was unsound.
    pub consistent: bool,
}

/// The lane tally of `policy`'s election read per layout field, with the sum checks for
/// `counted` ballots. `layout` must be the one [`validate_metadata`] returned for `policy`.
pub fn decode_tally(
    layout: &Layout,
    policy: &StarkElectionParams,
    lanes: &[u64],
    counted: u64,
) -> Result<LayoutTally, MetadataError> {
    let packing = policy.packing();
    if lanes.len() != usize::from(packing.lanes) {
        return Err(MetadataError::TallyLength {
            got: lanes.len(),
            policy: packing.lanes,
        });
    }
    if layout.num_fields != usize::from(policy.mode.num_fields) {
        return Err(MetadataError::Mode);
    }
    let values = packing
        .decode_tally(policy.mode.num_fields, lanes)
        .map_err(|e| MetadataError::Tally(e.to_string()))?;
    let c = u128::from(counted);
    let n = layout.choices as u128;
    let sum: u128 = values.iter().map(|&v| u128::from(v)).sum();
    let cap = match layout.kind {
        LayoutKind::Ranked => c * n.saturating_sub(1),
        _ => c,
    };
    let in_range = values.iter().all(|&v| u128::from(v) <= cap);
    let sum_ok = match layout.kind {
        LayoutKind::Single => sum == c,
        LayoutKind::Ranked => sum == c * n * n.saturating_sub(1) / 2,
        LayoutKind::Multiple => {
            c * u128::from(layout.min) <= sum && sum <= c * u128::from(layout.max)
        }
        LayoutKind::Yesno => true,
    };
    let consistent = in_range && sum_ok;
    let denom = match layout.kind {
        LayoutKind::Single => sum,
        LayoutKind::Multiple | LayoutKind::Yesno => c,
        LayoutKind::Ranked => 0,
    };
    let shares = consistent && sum > 0 && denom > 0;
    let yesno = layout.kind == LayoutKind::Yesno;
    Ok(LayoutTally {
        kind: layout.kind,
        options: values
            .iter()
            .map(|&v| OptionTally {
                value: v,
                share: shares.then(|| v as f64 / denom as f64),
                not_approved: (yesno && consistent).then(|| counted - v),
            })
            .collect(),
        blank: layout.blank,
        consistent,
    })
}
