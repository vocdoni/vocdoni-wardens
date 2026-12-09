#!/usr/bin/env bash
# Fails unless vendor/p3-goldilocks equals p3-goldilocks 0.8.0 minus the Poseidon removals
# recorded in vendor/p3-goldilocks/upstream-src.diff. See vendor/p3-goldilocks/UPSTREAM.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$ROOT/vendor/p3-goldilocks"
WORK="$ROOT/target/vendor-check"
SHA=325a854e1232dd1ce270245d9c978b71897c286f072d2fa31740956a800e70c5
NAME=p3-goldilocks-0.8.0.crate
URL=https://static.crates.io/crates/p3-goldilocks/$NAME

die() { echo "check-vendor: $*" >&2; exit 1; }

mkdir -p "$WORK"
rm -rf "$WORK/upstream" "$WORK/cmp"
CRATE=
for f in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$NAME"; do
  [ -f "$f" ] && { CRATE="$f"; break; }
done
if [ -z "$CRATE" ]; then
  CRATE="$WORK/$NAME"
  curl -fsSL --retry 2 -o "$CRATE" "$URL" || die "registry copy missing and download of $URL failed"
fi
echo "$SHA  $CRATE" | sha256sum -c --quiet - || die "sha256 mismatch for $CRATE (expected $SHA)"

mkdir "$WORK/upstream"
tar -xzf "$CRATE" -C "$WORK/upstream" --strip-components=1

# Vendored tree: only these files besides src/ (the license texts come from the Plonky3 repo,
# the crate ships none); the changelog is byte-identical.
FILES="$(cd "$V" && find . -type f ! -path './src/*' | LC_ALL=C sort | tr '\n' ' ')"
[ "$FILES" = "./CHANGELOG.md ./Cargo.toml ./LICENSE-APACHE ./LICENSE-MIT ./UPSTREAM.md ./upstream-src.diff " ] \
  || die "unexpected vendored files: $FILES"
cmp "$WORK/upstream/CHANGELOG.md" "$V/CHANGELOG.md" || die "CHANGELOG.md differs from upstream"

# Paths normalised via symlinks so the diff text does not depend on this machine.
mkdir "$WORK/cmp"
ln -s "$WORK/upstream" "$WORK/cmp/upstream"
ln -s "$V" "$WORK/cmp/vendored"
(cd "$WORK/cmp" && { LC_ALL=C command diff -ru upstream/src vendored/src || [ $? -eq 1 ]; } \
  | sed -E '/^(---|\+\+\+) /s/\t.*//') > "$WORK/actual.diff"

cmp "$WORK/actual.diff" "$V/upstream-src.diff" \
  || die "vendored src/ differs from upstream other than by the recorded diff"
# Pure removals: no added line, no file only on the vendored side.
if grep -E '^\+' "$V/upstream-src.diff" | grep -vqE '^\+\+\+ '; then die "recorded diff adds lines"; fi
if grep -q '^Only in vendored' "$V/upstream-src.diff"; then die "recorded diff adds files"; fi

# [dependencies] names: upstream minus p3-poseidon1/2.
up="$(sed -nE 's/^\[dependencies\.([^]]+)\]$/\1/p' "$WORK/upstream/Cargo.toml" \
  | grep -vxE 'p3-poseidon1|p3-poseidon2' | LC_ALL=C sort)"
ve="$(awk '/^\[/{s=($0=="[dependencies]");next} s&&/^[A-Za-z0-9_-]+ *=/{print $1}' "$V/Cargo.toml" | LC_ALL=C sort)"
[ -n "$up" ] && [ "$up" = "$ve" ] || die "dependency names differ from upstream minus poseidon"

echo "check-vendor: ok"
