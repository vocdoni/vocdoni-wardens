[package]
name = "vocdoni_wardens_js"
edition = "v0.13.3"
version = "0.1.0"

[dependencies]
ael = { path = ".gen/ael" }
packs = { path = ".gen/packs" }

[ael]
# Repository-relative globs excluded from source indexing.
ignore = ["packages/wardens-ui/.eslintrc.cjs", "apps/explorer/src/vite-env.d.ts", "apps/explorer/vite.config.ts", "packages/wardens-sdk-js/src/runtime/glue.d.ts"]
