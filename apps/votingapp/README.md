# Wardens voting app

A web app to run a vote on a [vocdoni-wardens](../../README.md) test network: an organizer writes the question and shares the vote, each voter opens a page of their own, votes and can change the vote until it closes, and everyone reads the result. Everything that touches the protocol goes through [`@vocdoni/wardens-sdk`](../../packages/wardens-sdk-js/README.md): keys, the election's parameters, ballot policy, description and census, the ballots and their proofs, verification codes and the hub and gate calls.

It is for development and tests. It keeps keys unencrypted in the browser's storage and must not be used for a real election.

## Pages

- **`/new`, the editor.** One page: title, description, the ballot and when voting ends. A vote asks one question, its title, in one of four layouts (below); an organizer who has several questions creates one vote for each. All text is plain text. The editor also asks who can vote (below) and, under "Advanced", the committee. Every election is created with `maxWeight` 1, and the SDK sends its ballot policy with the create request.
- **`/manage/:id`, the organizer's page.** The vote's state, how many voted and how many changed their vote, the share panel of its access mode, "Close voting now" behind a confirmation, and the results. Only the browser that created a vote can open this page: it holds the organizer key.
- **`/vote/:id`, the voter's page.** Its own frame, without navigation. Title, status line and description, the options or statements as cards (radio, checkbox with the rule in words, tap to rank), and one Vote action that stays disabled until the ballot follows its rule. While the ballot is sent the page lists the steps, the proof among them (below); then it shows the verification code, with a copy button and a link that opens `/verify#<code>` on the explorer. A voter who comes back sees the code again and can change the vote. Once voting is over the page shows the results.
- **`/`, my votes.** The votes this browser created on the hub in use.

## Ballot layouts

An election has one ballot mode, so a vote is one of the four layouts of SPEC.md "Election metadata". The SDK derives the mode from the layout (`modeOfLayout`) and refuses a description whose layout is not the election's mode.

| Layout | The voter | The result |
|---|---|---|
| Single choice | Picks one of 2 to 12 options, or the blank vote when the organizer added one | Votes per option; the blank votes on a line of their own, which never leads |
| Multiple choice | Picks "at least" to "at most" of 2 to 12 options. "At least 0" lets a voter select none; there is no blank vote | Votes per option as a share of the ballots. The number of ballots that selected none is not shown: the tally cannot give it |
| Ranking | Puts all of 2 to 12 options in order | Points per option, labelled as points: n-1 for a first place down to 0 (a Borda count). It is not a runoff |
| Yes/no list | Ticks the statements they approve, of 2 to 64, each on its own | Per statement, "approved" and "did not approve" (counted ballots minus approved). Never "No": a ballot cannot tell a no from a blank |

## Proving in the browser

Every ballot carries a proof that it follows the ballot rules, built by the SDK's WASM in a Web Worker, so the page stays responsive. The sending screen shows it as a step, "Sealing your ballot and proving it follows the rules", with the seconds it has run. If the worker runs out of memory, dies or does not load, nothing is sent: the page keeps the voter's choices, says what to try and offers "Try again".

## Who can vote

| Mode | How voters get in | What to know |
|---|---|---|
| Personal links | The organizer's browser makes one key per voter (up to 50) and shows a link per voter, `/vote/<id>#<key>`, to copy one by one, all at once or as a CSV file | Whoever holds a link can vote with it, and the organizer's browser keeps every key |
| E-mail invitations | The same links, sent by the gate to up to 50 addresses. The organizer page shows each address as sent, failed or over the limit, and sends again to the failed ones | The organizer's browser, the gate (in memory) and the mail provider all see every voter's key: any of them can cast or replace that voter's ballot, and none can read a ballot |
| Open link | One link, `/vote/<id>`. The voter's browser makes its own key, solves the gate's challenge ("Checking you are not a robot") and gets a credential | The challenge identifies nobody: one person can vote many times and a script can take every place. For informal polls only |

The key of a link travels after `#`, which browsers do not send to servers; the voter page reads it and drops it from the address bar, keeping it for the tab so a reload still works. Another voter's link opened in the same tab replaces that key, so the page then shows that voter's ballot. In open mode the key stays in the browser's storage, so a revote reuses it, and the page offers a private link to change the vote from another device.

The two gate modes need a gate (`GATE_URL`). Before offering them the app asks the gate for its configuration and refuses both when the gate serves another hub, and e-mail when the gate cannot send mail. A voter page uses the gate named in an election's description only if it is the configured one. A page served over https refuses a gate served over http.

## What the pages can and cannot say

- An election's title and options are shown only after the SDK has checked that they are the description the election id is bound to and that its layout is the mode of the election's ballot policy. If the check fails the pages say "This election's description does not match its settings" and show "Election <short id>" and "Field i", never a label of the document.
- If the hub did not take the description when the vote was created, the organizer page says "The description is not stored yet" and offers to try again; links and invitations wait for it.
- Results are the hub's published totals, read by the vote's layout. On a finished vote the page runs the SDK's whole-election check (`verifyElection`) against the trusted list by itself when the download is small (up to 5 MB, else behind a button) and says "Checked by your browser: these totals are the sum of the counted ballots"; without a trusted list it is a self-consistency check and reads "Consistent with this hub's own data, not independently checked". The check verifies every ballot proof for votes of up to 2,000 ballots (the SDK's browser limit) and says so; above that it says "Ballot proofs were not checked by this page". The verifier's warnings are said in plain words, with its own terms under "The check's own words". Totals that fail their sum check are shown as exact numbers, without bars or percentages, under "These totals do not add up, which a correct count never does. Do not rely on them."
- A link may name its hub with `?hub=<url>`; it is accepted only for a hub of the configured list. The organizer page adds it when the vote is not on the default hub.

## Trust

Every signed call (create, close, cast, invite) is checked by the SDK against a trusted-wardens list: the committee and the key set must carry the signatures of listed wardens. The list comes from the same sources and the same hub menu as the explorer's: one you paste or upload, or one this app's operator configured for a preset hub. A voter page has no hub menu, so voters depend on the operator's list.

## Keys in this browser

The votes the app created, with their organizer and voter seeds, are kept in `localStorage` under `wardens-votingapp.elections.v2`, per hub URL. A voter's browser keeps, under `wardens-votingapp.voter.v1`, the key and credential of each open vote and the last verification code per voter with the choices of that ballot, which show the voter's current vote and pre-fill a change of vote; they are never sent anywhere. "Forget my choices on this device" on the voter page removes the choices and keeps the code. "Forget" on the organizer page removes a vote and its keys from the browser; the election stays on the hub.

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
pnpm e2e             # Playwright against the Docker test network (strict, with an axe-core check of each page)
```

`pnpm e2e` is run by `docker/e2e.sh` as the step `votingapp playwright`: each ballot layout and each access mode from the editor to the result, with ballots proven in the browser, a revote, a failed proof that is retried and the accessibility check ([Docker test network](../../README.md#docker-test-network)).

The hub must allow the page to read and write: `--cors-origin <origin>` and `--cors-write-origin <origin>` (`*` for development). The Docker test network starts its hub that way and runs this app beside the explorer ([Docker test network](../../README.md#docker-test-network)).

The theme, the layout, the shared components and the hub and trust handling come from [`@vocdoni/wardens-ui`](../../packages/wardens-ui), which the explorer uses too: the two apps look the same and keep their hub and trust settings the same way, under storage keys of their own.

## Configuration

The hub URL is taken, in this order, from: the reader's choice in the hub menu (localStorage), the runtime config, the build-time `VITE_HUB_URL`, then `http://localhost:8700`. A link with `?hub=<url>` switches to that hub when it is a preset one. The explorer URL comes from the runtime config, then `VITE_EXPLORER_URL`, then `http://localhost:8080`.

| Runtime (container env) | Build time | Meaning |
|---|---|---|
| `VOTINGAPP_HUB_URL` | `VITE_HUB_URL` | The hub the app opens on |
| `VOTINGAPP_HUBS` | `VITE_HUBS` | Preset hubs: `Name=hubUrl\|trustedListUrl,...`. The list URL is optional and makes that list the operator's trust anchor for the hub. It must be readable from the browser |
| `VOTINGAPP_EXPLORER_URL` | `VITE_EXPLORER_URL` | The explorer the election and ballot links open, as the browser reaches it |
| `VOTINGAPP_GATE_URL` | `VITE_GATE_URL` | The `wardens-gate` of the default hub (invitation mail and open-mode credentials), as the browser reaches it; written to the runtime config as `GATE_URL` |

`docker/webapp/runtime-config.sh` (repository root) writes `runtime-config.js` from the runtime variables at container start, JSON-encoded, so one image serves any network. `docker/webapp/default.conf` is shared with the explorer: history fallback, `.wasm` as `application/wasm` and the Content-Security-Policy the same script writes, which lets the page reach its own origin, any https hub and the plain-http origins of the hub and gate variables only.

## Docker

`docker/webapp.Dockerfile` with `--build-arg APP=votingapp` (repository root) builds the SDK's WASM, the SDK and this app and serves it with nginx on port 8080, configured by the runtime variables above. `docker/compose.testnet.yml` runs it as `votingapp` on port 8090 (`VOTINGAPP_PORT`) beside the explorer, with the hub preset and its trusted list served at `/trusted/hub.txt`.
