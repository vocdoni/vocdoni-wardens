# Wardens voting app

A demo web app for a [vocdoni-wardens](../../README.md) test network. It creates a stock election on a hub, with voters it makes up, and casts their ballots from the browser, so that the [explorer](../explorer/README.md) has an election, batches, ballots and a result to show. Everything that touches the protocol goes through [`@vocdoni/wardens-sdk`](../../packages/wardens-sdk-js/README.md): keys, the election's parameters and census, the ballots and the hub calls. The app adds forms, a list of the elections it created and links into the explorer.

It is a demo for development and tests. It holds throwaway keys in the browser's storage, labels nothing it shows as verified and must not be used for a real election.

## What it does

- **Create an election.** The app makes an ML-DSA-65 organizer key and one voter key per voter, builds a census of those voters (plus any voter ids you paste), and asks the hub to create a stock election with the fields, maximum value, committee (ν, θ, q) and duration you give. The wardens then run the key ceremony; the page polls until voting opens.
- **Vote.** Each voter is a row with one number input per field and a Cast button. The ballot is checked against the rules, Shamir-shared, sealed and signed in the browser's WASM runtime, and sent to the hub, which has the wardens acknowledge it in a batch. The row then shows the batch, the package digest, a link to the ballot in the explorer and a link to check its receipt. A voter may vote again; the latest cast counts. "Cast random ballots for everyone" fills the log quickly.
- **Close and read.** The organizer key closes voting from the election page. Once the hub publishes the tally the page shows it per field, marked as reported by the hub, with a link to verify it in the explorer.

The app creates stock elections only. A verified election needs a policy file installed on the hub and every committee warden before it is created, which a browser cannot do; the form says so on a verified hub.

## Trust

Every signed call (create, close, cast) is checked by the SDK against a trusted-wardens list: the committee and the key set must carry the signatures of listed wardens. The list comes from the same sources and the same hub menu as the explorer's: one you paste or upload, or one this app's operator configured for a preset hub. Without a list the create and cast buttons are disabled. The test network presets both hubs with their lists.

What the pages show about an election (state, counts, result) is the hub's word, as in the explorer. The verdict belongs to the explorer's verifier or `wardens-cli`.

## Keys in this browser

The elections the app created, with their organizer and voter seeds, are kept in `localStorage` under `wardens-votingapp.elections.v1`, per hub URL, so a page reload or a later visit can still vote or close. Signing restores a key into the SDK's keys worker for one call and destroys it afterwards. "Forget" on an election page removes it and its keys from the browser; the election stays on the hub. Clearing site data does the same for every election.

## Development

Node 22 and pnpm (through corepack). Install once at the repository root; the workspace links the SDK. The app imports the SDK's build (`dist/`), so build it once, and again after changing the SDK; that needs Rust and `wasm-bindgen-cli` (the script names the version).

```bash
pnpm install                                  # repository root
scripts/sdk-wasm-build.sh production          # repository root: the SDK's .wasm
pnpm --filter @vocdoni/wardens-sdk build      # repository root: the SDK's dist/
cd apps/votingapp
pnpm dev             # http://localhost:3001 against a real hub (VITE_HUB_URL, default http://localhost:8700)
pnpm lint            # tsc --noEmit + eslint, zero warnings
pnpm test            # vitest unit tests
pnpm build           # production build in dist/
```

The hub must allow the page to read and write: `--cors-origin <origin>` and `--cors-write-origin <origin>` (`*` for development). The Docker test network starts its hubs that way and runs this app beside the explorer ([Docker test network](../../README.md#docker-test-network)).

The theme, the layout, the shared components and the hub and trust handling come from [`@vocdoni/wardens-ui`](../../packages/wardens-ui), which the explorer uses too: the two apps look the same and keep their hub and trust settings the same way, under storage keys of their own.

## Configuration

The hub URL is taken, in this order, from: the reader's choice in the hub menu (localStorage), the runtime config, the build-time `VITE_HUB_URL`, then `http://localhost:8700`. The explorer URL comes from the runtime config, then `VITE_EXPLORER_URL`, then `http://localhost:8080`.

| Runtime (container env) | Build time | Meaning |
|---|---|---|
| `VOTINGAPP_HUB_URL` | `VITE_HUB_URL` | The hub the app opens on |
| `VOTINGAPP_HUBS` | `VITE_HUBS` | Preset hubs: `Name=hubUrl\|trustedListUrl,...`. The list URL is optional and makes that list the operator's trust anchor for the hub. It must be readable from the browser |
| `VOTINGAPP_EXPLORER_URL` | `VITE_EXPLORER_URL` | The explorer the election and ballot links open, as the browser reaches it |
| `VOTINGAPP_GATE_URL` | | The `wardens-gate` of the default hub (invitation mail and open-mode credentials), as the browser reaches it; written to the runtime config as `GATE_URL` |

`docker/webapp/runtime-config.sh` (repository root) writes `runtime-config.js` from the runtime variables at container start, JSON-encoded, so one image serves any network. `docker/webapp/default.conf` is shared with the explorer: history fallback and `.wasm` as `application/wasm`.

## Docker

`docker/webapp.Dockerfile` with `--build-arg APP=votingapp` (repository root) builds the SDK's WASM, the SDK and this app and serves it with nginx on port 8080, configured by the runtime variables above. `docker/compose.testnet.yml` runs it as `votingapp` on port 8090 (`VOTINGAPP_PORT`) beside the explorer, with both hubs preset and their trusted lists served at `/trusted/stock.txt` and `/trusted/verified.txt`.
