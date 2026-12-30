#!/usr/bin/env bash
# Fails unless each vendored crate equals its upstream 0.8.0 release except for its recorded
# upstream-src.diff: p3-goldilocks minus the Poseidon removals, p3-batch-stark plus the
# quotient-degree cache of crates/wardens-circuit/UPSTREAM-p3-batch-stark.md and the local fix and
# compact openings of its UPSTREAM.md. See each UPSTREAM.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/target/vendor-check"

die() { echo "check-vendor: $*" >&2; exit 1; }

# fetch <crate> <version> <sha256>: unpacks the registry archive (or a download) into $WORK/<crate>.
fetch() {
  local name="$1-$2.crate" crate=
  for f in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$name"; do
    [ -f "$f" ] && { crate="$f"; break; }
  done
  if [ -z "$crate" ]; then
    crate="$WORK/$name"
    curl -fsSL --retry 2 -o "$crate" "https://static.crates.io/crates/$1/$name" \
      || die "registry copy of $name missing and download failed"
  fi
  echo "$3  $crate" | sha256sum -c --quiet - || die "sha256 mismatch for $crate (expected $3)"
  rm -rf "${WORK:?}/$1"
  mkdir "$WORK/$1"
  tar -xzf "$crate" -C "$WORK/$1" --strip-components=1
}

# check_src <crate> <files>: the vendored tree holds only src/ and <files> (the license texts
# come from the Plonky3 repo, the crates ship none), the changelog and any README are
# byte-identical and src/ differs from upstream exactly by the recorded diff.
check_src() {
  local up="$WORK/$1" v="$ROOT/vendor/$1" files
  files="$(cd "$v" && find . -type f ! -path './src/*' | LC_ALL=C sort | tr '\n' ' ')"
  [ "$files" = "$2" ] || die "$1: unexpected vendored files: $files"
  for f in CHANGELOG.md README.md; do
    [ ! -e "$v/$f" ] || cmp "$up/$f" "$v/$f" || die "$1: $f differs from upstream"
  done
  # Paths normalised via symlinks so the diff text does not depend on this machine.
  rm -rf "${WORK:?}/cmp"
  mkdir "$WORK/cmp"
  ln -s "$up" "$WORK/cmp/upstream"
  ln -s "$v" "$WORK/cmp/vendored"
  (cd "$WORK/cmp" && { LC_ALL=C command diff -ru upstream/src vendored/src || [ $? -eq 1 ]; } \
    | sed -E '/^(---|\+\+\+) /s/\t.*//') > "$WORK/$1.diff"
  cmp "$WORK/$1.diff" "$v/upstream-src.diff" \
    || die "$1: vendored src/ differs from upstream other than by the recorded diff"
}

# Dependency names of a manifest written with `[dependencies.<name>]` tables (crates.io style).
dep_tables() { sed -nE 's/^\[dependencies\.([^]]+)\]$/\1/p' "$1" | LC_ALL=C sort; }

mkdir -p "$WORK"

# --- p3-goldilocks: Poseidon removals only.
G="$ROOT/vendor/p3-goldilocks"
fetch p3-goldilocks 0.8.0 325a854e1232dd1ce270245d9c978b71897c286f072d2fa31740956a800e70c5
check_src p3-goldilocks "./CHANGELOG.md ./Cargo.toml ./LICENSE-APACHE ./LICENSE-MIT ./UPSTREAM.md ./upstream-src.diff "
# Pure removals: no added line, no file only on the vendored side.
if grep -E '^\+' "$G/upstream-src.diff" | grep -vqE '^\+\+\+ '; then die "p3-goldilocks: recorded diff adds lines"; fi
if grep -q '^Only in vendored' "$G/upstream-src.diff"; then die "p3-goldilocks: recorded diff adds files"; fi
# [dependencies] names: upstream minus p3-poseidon1/2.
up="$(dep_tables "$WORK/p3-goldilocks/Cargo.toml" | grep -vxE 'p3-poseidon1|p3-poseidon2')"
ve="$(awk '/^\[/{s=($0=="[dependencies]");next} s&&/^[A-Za-z0-9_-]+ *=/{print $1}' "$G/Cargo.toml" | LC_ALL=C sort)"
[ -n "$up" ] && [ "$up" = "$ve" ] || die "p3-goldilocks: dependency names differ from upstream minus poseidon"

# --- p3-batch-stark: the quotient-degree cache patch, as written in the PR text, and the local fix.
B="$ROOT/vendor/p3-batch-stark"
fetch p3-batch-stark 0.8.0 3de9ea6d9df5aaa3bcd70a2deb1be64b88281f0908f7b5032079dc1b1b1ead02
# README.md is the crate's doc (`include_str!` in src/lib.rs).
check_src p3-batch-stark "./CHANGELOG.md ./Cargo.toml ./LICENSE-APACHE ./LICENSE-MIT ./README.md ./UPSTREAM.md ./upstream-src.diff "
if grep -q '^Only in' "$B/upstream-src.diff"; then die "p3-batch-stark: recorded diff adds or removes files"; fi
# The recorded hunks are the PR's plus the local fix of UPSTREAM.md, line for line (headers
# aside); one sorted line per hunk, since the two interleave in prover.rs.
hunks() {
  awk '/^(diff |index |--- |\+\+\+ |@@ )/{if(h!="")print h; h=""; next} {h=h "\001" $0}
       END{if(h!="")print h}' | LC_ALL=C sort
}
blocks() { awk '/^```diff$/{f=1;next} /^```$/{f=0} f' "$1"; }
blocks "$ROOT/crates/wardens-circuit/UPSTREAM-p3-batch-stark.md" > "$WORK/pr.diff"
[ -s "$WORK/pr.diff" ] || die "p3-batch-stark: no diff found in UPSTREAM-p3-batch-stark.md"
blocks "$B/UPSTREAM.md" > "$WORK/local.diff"
[ -s "$WORK/local.diff" ] || die "p3-batch-stark: no local fix found in UPSTREAM.md"
cat "$WORK/pr.diff" "$WORK/local.diff" | hunks > "$WORK/expected.hunks"
# The compact openings are recorded against the tree above: undo them exactly (no fuzz), then the
# rest must be the PR's and the local fix's hunks.
awk '/^```diff compact$/{f=1;next} /^```$/{f=0} f' "$B/UPSTREAM.md" > "$WORK/compact.diff"
[ -s "$WORK/compact.diff" ] || die "p3-batch-stark: no compact-openings diff in UPSTREAM.md"
rm -rf "${WORK:?}/base" "${WORK:?}/cmp-base"
mkdir -p "$WORK/base" "$WORK/cmp-base"
cp -r "$B/src" "$WORK/base/src"
(cd "$WORK/base" && patch -R -p1 -F0 -s --no-backup-if-mismatch < "$WORK/compact.diff") \
  || die "p3-batch-stark: the compact-openings diff does not undo cleanly"
ln -s "$WORK/p3-batch-stark" "$WORK/cmp-base/upstream"
ln -s "$WORK/base" "$WORK/cmp-base/vendored"
(cd "$WORK/cmp-base" && { LC_ALL=C command diff -ru upstream/src vendored/src || [ $? -eq 1 ]; } \
  | sed -E '/^(---|\+\+\+) /s/\t.*//') | hunks | cmp -s - "$WORK/expected.hunks" \
  || die "p3-batch-stark: recorded diff is not UPSTREAM-p3-batch-stark.md's plus UPSTREAM.md's"
# Same dependencies and features as upstream.
[ "$(dep_tables "$WORK/p3-batch-stark/Cargo.toml")" = "$(dep_tables "$B/Cargo.toml")" ] \
  || die "p3-batch-stark: dependency names differ from upstream"
features() { sed -n '/^\[features\]$/,/^$/p' "$1"; }
[ "$(features "$WORK/p3-batch-stark/Cargo.toml")" = "$(features "$B/Cargo.toml")" ] \
  || die "p3-batch-stark: features differ from upstream"

# Both license texts are the Plonky3 repository's.
for f in LICENSE-MIT LICENSE-APACHE; do
  cmp "$G/$f" "$B/$f" || die "$f differs between the vendored crates"
done

echo "check-vendor: ok"
