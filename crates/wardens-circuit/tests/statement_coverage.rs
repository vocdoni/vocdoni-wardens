//! AC3 and audit F14: every constraint group of STATEMENT.md is wired to a kill switch, has a
//! negative test `neg_<id_snake>_…` and a test that turns its switch off; the mandatory groups
//! (R-SHA, R-PACK, R-MASK, R-COM, R-CRED, R-HANDLE, SPONGE and the R-MLDSA range checks) also
//! have a `kill_<id_snake>_…` test.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// R-MLDSA range checks whose kill test STATEMENT.md §R-MLDSA names.
const MLDSA_RANGES: [&str; 4] = ["POLY-ZR", "POLY-QR", "POLY-DEC", "POLY-HSUM"];

/// Sections whose every group needs a `kill_` test (audit F14).
const KILL_SECTIONS: [&str; 7] = [
    "R-SHA", "R-PACK", "R-MASK", "R-COM", "R-CRED", "R-HANDLE", "SPONGE",
];

/// Test helpers that run their body with group switches off; `with_ring_disabled` takes none.
const KILL_CALLS: [&str; 5] = [
    "with_disabled",
    "assert_caught_by",
    "assert_caught_by_all",
    "assert_bus_caught",
    "assert_killed_by",
];

struct Group {
    id: String,
    section: String,
}

/// Rows of every table whose header's first cell is `ID`, with the `## §` section they sit in.
fn statement_groups(md: &str) -> Vec<Group> {
    let mut out = Vec::new();
    let (mut section, mut in_ids) = (String::new(), false);
    for line in md.lines() {
        if let Some(s) = line.strip_prefix("## §") {
            section = s.trim().to_string();
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if !line.starts_with('|') || cells.len() < 3 {
            in_ids = false;
            continue;
        }
        if cells[1] == "ID" {
            in_ids = true;
        } else if in_ids && !cells[1].starts_with("---") {
            let id = cells[1].trim_matches('`');
            assert!(
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'),
                "malformed group ID {:?} in §{section}",
                cells[1]
            );
            out.push(Group {
                id: id.to_string(),
                section: section.clone(),
            });
        }
    }
    out
}

fn rust_sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            out.push((path.display().to_string(), text));
        }
    }
}

fn snake(id: &str) -> String {
    id.to_ascii_lowercase().replace('-', "_")
}

fn ident_end(s: &str) -> usize {
    s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len())
}

/// `pub const NAME: &str = "LITERAL";` declarations.
fn str_consts(src: &str, out: &mut BTreeMap<String, String>) {
    for line in src.lines() {
        let Some(rest) = line.trim_start().strip_prefix("pub const ") else {
            continue;
        };
        let name = &rest[..ident_end(rest)];
        if let Some(lit) = rest.split_once(": &str = \"").map(|(_, r)| r) {
            out.insert(name.to_string(), lit[..lit.find('"').unwrap()].to_string());
        }
    }
}

/// Every `fn` item: its name and byte offset, and whether `#[test]` is among its attributes.
fn fns(src: &str) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    let (mut offset, mut test) = (0, false);
    for line in src.split_inclusive('\n') {
        let t = line.trim();
        if t == "#[test]" {
            test = true;
        } else if let Some(i) = t.find("fn ").filter(|&i| {
            t[..i]
                .split_whitespace()
                .all(|w| matches!(w, "pub" | "pub(crate)" | "const" | "async" | "unsafe"))
        }) {
            let rest = &t[i + 3..];
            out.push((offset, rest[..ident_end(rest)].to_string(), test));
            test = false;
        } else if !(t.is_empty() || t.starts_with("#[") || t.starts_with("//")) {
            test = false;
        }
        offset += line.len();
    }
    out
}

/// Text between the parenthesis at `open` and its match.
fn call_args(src: &str, open: usize) -> &str {
    let mut depth = 0;
    for (i, c) in src[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &src[open + 1..]
}

/// Group IDs a `#[test]` function passes to a kill-switch helper, by constant or literal.
fn killed_groups(src: &str, consts: &BTreeMap<String, String>, out: &mut BTreeSet<String>) {
    let items = fns(src);
    let in_test = |pos: usize| {
        items
            .iter()
            .rev()
            .find(|(o, _, _)| *o <= pos)
            .is_some_and(|(_, _, t)| *t)
    };
    for (pos, _) in src.match_indices('(') {
        let head = &src[..pos];
        let name_start = head
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let name = &head[name_start..];
        if name == "with_ring_disabled" && in_test(pos) {
            out.insert("BLIND-RING".into());
        }
        if !KILL_CALLS.contains(&name) || head[..name_start].ends_with("fn ") || !in_test(pos) {
            continue;
        }
        let args = call_args(src, pos);
        for (i, _) in args.match_indices(|c: char| c.is_ascii_uppercase() || c == '"') {
            if i > 0 && args[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let rest = &args[i..];
            if let Some(lit) = rest.strip_prefix('"') {
                out.insert(lit[..lit.find('"').unwrap_or(lit.len())].to_string());
            } else if let Some(id) = consts.get(&rest[..ident_end(rest)]) {
                out.insert(id.clone());
            }
        }
    }
}

#[test]
fn every_statement_group_has_negative_and_kill_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let md = std::fs::read_to_string(root.join("STATEMENT.md")).unwrap();
    let groups = statement_groups(&md);
    assert_eq!(
        groups.len(),
        61,
        "STATEMENT.md group count changed; update this test"
    );

    let mut sources = Vec::new();
    rust_sources(&root.join("src"), &mut sources);
    let mut consts = BTreeMap::new();
    for (_, s) in &sources {
        str_consts(s, &mut consts);
    }
    let all = sources.iter().map(|(_, s)| s.as_str()).collect::<String>();
    let tests: Vec<String> = (sources.iter())
        .flat_map(|(_, s)| fns(s))
        .filter(|(_, _, t)| *t)
        .map(|(_, n, _)| n)
        .collect();
    let mut killed = BTreeSet::new();
    for (_, s) in &sources {
        killed_groups(s, &consts, &mut killed);
    }

    let mut missing = Vec::new();
    let ids: BTreeSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    for g in &groups {
        let id = g.id.as_str();
        let wired = (consts.iter())
            .any(|(name, lit)| lit == id && all.contains(&format!("groups::on({name})")));
        if !wired {
            missing.push(format!("{id}: no `groups::on` switch"));
        }
        let neg = format!("neg_{}_", snake(id));
        if !tests.iter().any(|t| t.starts_with(&neg)) {
            missing.push(format!("{id}: no #[test] fn {neg}…"));
        }
        if !killed.contains(id) {
            missing.push(format!("{id}: no #[test] turns its switch off"));
        }
        let mandatory = KILL_SECTIONS.contains(&g.section.as_str()) || MLDSA_RANGES.contains(&id);
        let kill = format!("kill_{}_", snake(id));
        if mandatory && !tests.iter().any(|t| t.starts_with(&kill)) {
            missing.push(format!("{id}: no #[test] fn {kill}…"));
        }
    }
    for id in MLDSA_RANGES {
        assert!(ids.contains(id), "{id} is not a STATEMENT.md group");
    }
    // The other direction: every switch in the AIRs is a documented group.
    for (name, lit) in &consts {
        if all.contains(&format!("groups::on({name})")) && !ids.contains(lit.as_str()) {
            missing.push(format!(
                "{lit}: switched in the code but not in STATEMENT.md"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "statement coverage gaps:\n{}",
        missing.join("\n")
    );
}

/// The checker itself fails on a group without tests.
#[test]
fn a_group_without_tests_is_reported() {
    let md = "## §R-X\n\n| ID | Constraint |\n|---|---|\n| `X-NEW` | something |\n\ntext\n";
    let g = statement_groups(md);
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].id.as_str(), g[0].section.as_str()), ("X-NEW", "R-X"));
    let src = "pub const X_NEW: &str = \"X-NEW\";\n\
               #[test]\nfn neg_x_new_cheat() {\n    assert_caught_by(X_NEW, &c);\n}\n\
               fn helper() {\n    with_disabled(&[OTHER], || ());\n}\n";
    let mut consts = BTreeMap::new();
    str_consts(src, &mut consts);
    assert_eq!(consts.get("X_NEW").map(String::as_str), Some("X-NEW"));
    let mut killed = BTreeSet::new();
    killed_groups(src, &consts, &mut killed);
    assert_eq!(killed, BTreeSet::from(["X-NEW".to_string()]));
    let names: Vec<_> = fns(src).into_iter().map(|(_, n, t)| (n, t)).collect();
    assert_eq!(
        names,
        [("neg_x_new_cheat".into(), true), ("helper".into(), false)]
    );
    // A negative test that never turns the switch off is not a kill test.
    let mut killed = BTreeSet::new();
    let src = src.replace("assert_caught_by(X_NEW", "assert_rejected(X_NEW");
    killed_groups(&src, &consts, &mut killed);
    assert!(killed.is_empty(), "{killed:?}");
}
