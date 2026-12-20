# Wardens explorer

A read-only web explorer for a [vocdoni-wardens](../../README.md) hub. It browses what a hub publishes (elections, batches, ballots, results, wardens) and re-checks it in the browser: a whole election, or one ballot receipt, with the protocol's Rust verifier compiled to WebAssembly.

The explorer is a static single-page app. It talks to no backend of its own, only to the hub it is pointed at, and that hub can be changed in the UI.

The theme, layout, generic components and hub and trust handling live in [`@vocdoni/wardens-ui`](../../packages/wardens-ui), shared with the [voting app](../votingapp/README.md). They derive from [explorer-ng](https://github.com/vocdoni/explorer-ng), Vocdoni's explorer for its voting chain. Vocdoni owns that code and relicenses the copied parts under this repository's BUSL-1.1; neither this app nor that package has a licence of its own. All hub access and verification goes through [`@vocdoni/wardens-sdk`](../../packages/wardens-sdk-js), which lives in the same pnpm workspace; its [README](../../packages/wardens-sdk-js/README.md) and guides cover the API the explorer uses. The hub side is the [explorer API](../../SPEC.md#135-explorer-api) under `/explorer/v1`, whose OpenAPI document is committed as [`openapi.json`](openapi.json).

## Reading is not verifying

Two kinds of information are on screen, and the UI keeps them apart:

- **Reported by the hub.** Every list, figure and status comes from the hub's JSON API as it is. A hub can show anything. These sections carry a "Reported by the hub" label.
- **Checked by the verifier.** "Verify this election" and "Check a receipt" download the election's data and check it in a Web Worker: the log chain, the wardens' custody certificates, each ballot's eligibility, the exclusions and the tally. Checking every ballot proof again is optional ("Check every ballot proof"): it adds about 0.6 MB to download and 3 ms of work per ballot, and the page states that estimate before the run. A pass without it carries the warning "Ballot proofs not checked" (the hub and every warden checked each proof on admission). A proof check on an election whose hub serves no ballot policy ends `incomplete`, and the page says why. The verdict is `verified`, `refuted`, `incomplete`, `not closed yet` or `cancelled`, and it belongs to that one run. A finished election whose check downloads at most 4 MB is checked as its page opens; a larger one waits for the button, and `?check=manual` opens any election unchecked. A receipt whose election parameters are not the ones the trusted wardens and the organizer signed is shown as "This receipt does not match the election's signed parameters", in the warning colour: receipts are unsigned, so it says nothing against the hub: changing the hub, the election, the trusted list or the proof option removes it.

### Fields, lanes and layouts

Every election is verified: each ballot carries a proof that it follows the election's ballot policy. An election packs its ballot's fields into lanes: the `numFields` and `maxValue` of its signed parameters, the partial sums and every tally are the lanes'. The explorer shows the ballot instead. It reads the election's policy from the hub (`GET /v1/elections/{id}/policy`) and decodes the lanes in WASM (`sdk.verifier.decodeTally`, `sdk.verifier.describePolicy`, and `decodeTally` for a description):

- An election with a description is read per its layout ([SPEC.md 4.5](../../SPEC.md)): `single` (votes and shares, the blank vote last), `multiple` (shares of the counted ballots; how many picked none is not known), `ranked` (Borda points, never an instant-runoff or Condorcet winner) and `yesno` (per statement the approvals and "did not approve", never a "No" count). A description's `groupSize` only groups the statements on screen.
- Without one, the Result section decodes the published tally into fields with the hub's policy and says so: it is the hub's word. A check's report decodes its own tally only with a policy of the parameters the check authenticated.
- Parameters show the layout, the ballot mode of the policy (fields, value range, sums, weighting, maximum voter weight) and its rules, and the signed numbers as "Packed lanes" and "Lane maximum".

The packed lanes stay one click away. If the policy cannot be read or does not decode, the lanes are shown and named as lanes.

### The trust anchor

A check needs to know which wardens are genuine. That is the **trusted-wardens list**: one `<SLH-DSA public key hex> <name>` per line, the same file the wardens and the Rust SDK use. Where it comes from decides what a pass is worth:

| Source | How | What a pass means |
|---|---|---|
| Your list | Paste or upload it in the hub menu (header), per hub | An independent check, as independent as the place you got the list from |
| The operator's list | The explorer's operator configured a list URL for this hub | You trust whoever runs this explorer; the UI says "supplied by this explorer's operator" |
| None | You run a "self-consistency check" | Only that the hub agrees with the warden list it serves itself. The UI never says "verified" for it; it says "Consistent with this hub's own warden list (not an independent check)", and a receipt's fate reads "Counted according to this hub's own warden list", never a green "Counted" |

The UI shows the list's source and SHA-256 before a run, wherever a check can be started; the SHA-256 comes from the WASM, which is loaded only on pages that show the trust anchor (an election, the receipt page, the wardens page or the hub menu). Lists are stored per hub in this browser; switching hub never carries a list over, and a missing or malformed list is an error, never a reason to use another one. Get the list from the election's organizer or from the wardens, not from the hub you are checking.

A verdict is also only as honest as the site that served you this code. If you need independence, host the explorer yourself or run `wardens-cli verify election` and `wardens-cli verify receipt` ([CLI](../../README.md#cli)); they exit 0 for `verified` (for a receipt: verified and counted), 1 for `refuted`, 3 for a verified check whose receipt is not counted, and 2 for anything else.

### Limits

- The browser refuses elections above 100,000 ballots, or 2,000 when every ballot proof is checked, and shows the equivalent `wardens-cli` command. The limit is a browser tab's memory: the SDK in Node and `wardens-cli` have none.
- A pass covers the counted set the hub served and authenticated. It does not show that every election is listed, or that every submitted ballot was admitted.
- The hub sees which ballot you check and from which address. The "Check your vote" page keeps the verification code in the URL fragment (`/verify#<code>`; the older `/verify#<electionId>/<pkgDigest>` still works), so the site hosting the explorer does not.

## Pages

- **Dashboard** (`/`): hub figures, elections by state, the wardens and who is online, the latest elections by title, and the way into "How it works".
- **How it works** (`/how-it-works`): the path of a vote, one election step by step, what a check can and cannot prove, the four ballot layouts and how their results read, and the glossary. Every technical word on the site opens its definition where it is used.
- **Election** (`/elections/<id>`, tab in `?tab=`): the title and description (shown only when they open against the election id), then Results, Participation, Committee, Log and Technical. The totals are drawn once, in the result block; a check marks that block and never adds a second tally.
- **Check your vote** (`/verify`): takes a verification code, an old `id/digest` link or a receipt file, and shows the ballot's path: sent, logged in a batch, counted. The page answers for one code at a time: a new code in the box or after the `#` drops the previous answer and its checks, and the page prints the code it is answering for.
- **Wardens** (`/wardens`, `/wardens/<id>`): the registry, and for each warden its connection, the elections it guards and its part in each.
- **Group** (`/groups/<id>?digest=<manifest digest>`): the shards of an election group, their totals per field as their hubs serve them, and "Verify group", whose verdict is complete, incomplete (the totals are then a partial sum) or error.

A link may carry `?hub=<url>` on the election and verify pages. It is followed only to a hub in the configured list; any other gets "This link names a hub this site does not use". On a hub older than schema 17 the missing data (titles, step times, activity, warden pages) reads "not available".

## Development

Node 22 and pnpm (through corepack). Install once at the repository root; the workspace links the SDK. The explorer imports the SDK's build (`dist/`), so build it once, and again after changing the SDK; that needs Rust and `wasm-bindgen-cli` (the script names the version).

```bash
pnpm install                                  # repository root
scripts/sdk-wasm-build.sh production          # repository root: the verifier's .wasm
pnpm --filter @vocdoni/wardens-sdk build      # repository root: the SDK's dist/
cd apps/explorer
pnpm dev:mock        # http://localhost:3000 with mock hubs and a scripted verifier, no hub needed
pnpm dev             # against a real hub (VITE_HUB_URL, default http://localhost:8700)
pnpm lint            # tsc --noEmit + eslint, zero warnings
pnpm test            # vitest unit tests
pnpm build           # production build in dist/
pnpm e2e:mock        # Playwright against vite with the mocks (pnpm exec playwright install chromium once)
pnpm e2e             # Playwright against a deployed explorer and real hubs
pnpm screenshots     # page gallery, light/dark, desktop/phone, into SCREENSHOT_DIR
```

`pnpm e2e` reads `EXPLORER_URL`, `HUB_URL`, `TRUSTED_URL`, and optionally `RECEIPT_FILE` and `E2E_DEMO_FILE` (the SDK e2e's `demo.json`: the census election and one election per layout) (see `e2e/env.ts`). The hub URL must be the one the browser can reach. `docker/e2e.sh` runs it on the test network with `E2E_STRICT=1`, which requires all of them and fails the run on any skipped test; its Playwright container uses host networking, which Docker Desktop must have enabled ([Docker test network](../../README.md#docker-test-network)).

The mock hubs (`src/mocks`) are a test hub at `http://localhost:8700` and a second hub at `http://localhost:8701` (an older schema) with elections in every state, one per layout, a failed inconsistent election, revotes, exclusions, complaints, quarantined and rejected ballots, an election too large to verify, elections whose policy is not served, and elections whose scripted verifier answers `refuted` and `incomplete`. They are left out of normal builds.

### The verifier

The in-browser checks run on `@vocdoni/wardens-sdk`, whose WASM module is built by `scripts/sdk-wasm-build.sh` and bundled by Vite as an asset with its sha256 pinned in the SDK. `pnpm build` builds the module, then the SDK, then the app; `docker/webapp.Dockerfile` does the same.

## Configuration

The hub URL is taken, in this order, from: the reader's choice in the hub menu (localStorage), the runtime config, the build-time `VITE_HUB_URL`, then `http://localhost:8700`. It is never read from the page address.

| Runtime (container env) | Build time | Meaning |
|---|---|---|
| `EXPLORER_HUB_URL` | `VITE_HUB_URL` | The hub the explorer opens on |
| `EXPLORER_HUBS` | `VITE_HUBS` | Preset hubs: `Name=hubUrl\|trustedListUrl,...`. The list URL is optional and makes that list the operator's trust anchor for the hub. It must be readable from the browser (same origin, or with CORS) |
| | `VITE_API_MOCK`, `VITE_VERIFY_MOCK` | Development only: mock hubs, scripted verifier |

`docker/webapp/runtime-config.sh` (repository root) writes `runtime-config.js` from the two runtime variables at container start, JSON-encoded, so one image serves any hub. `docker/webapp/default.conf` serves the app with history fallback, `.wasm` as `application/wasm` and a Content-Security-Policy that the same script writes: it lets the page reach its own origin, any https hub and the plain-http origins of the two variables only. The hub must allow the explorer's origin (`--cors-origin`, repeatable, `*` or a bare `http(s)://host[:port]`); an https explorer needs an https hub, or the browser blocks the requests as mixed content. A hub without the flag sends no CORS headers, and the browser reports a network error that looks like an outage. The explorer only reads, so it never needs `--cors-write-origin`.

## Docker

`docker/webapp.Dockerfile` with `--build-arg APP=explorer` (repository root) builds the verifier, the SDK and this app and serves it with nginx on port 8080, configured by the two runtime variables above. `docker/compose.hub.yml` runs it beside one hub, and `docker/compose.testnet.yml` runs one hub with its wardens and the explorer, with the hub preset and its trusted list served at `/trusted/hub.txt` as the operator's list. The test network uses throwaway keys and no TLS, for development and tests only ([Docker test network](../../README.md#docker-test-network)).
