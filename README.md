# Bashboard loader — 3.4.0

The page a guest opens to see a board someone shares with them:
**https://loader.bashboard.org**. You make a code, send it to the person who wants to
share a board, and accept the board that comes back. The board comes from the owner's own
machine over an encrypted WebRTC connection; this page checks that the machine answering is
the one the invite named, and runs the board in a sandboxed frame. There are no usernames
and no passwords: this browser's key is your account.

Companion to Bashboard v0.1.0. [Bashboard](https://github.com/7db9a/bashboard) ·
[Loader source](https://github.com/7db9a/bashboard-loader) ·
[Project site](https://bashboard.org) · [MIT License](LICENSE).

Version 3.4.0 pins the offline Ed25519 public key used to verify signed
release manifests for updates. The shell and Mode 1 use
plain JavaScript and browser APIs. Only an explicit Mode 2 bootstrap or KEM
rekey loads the optional same-origin WebAssembly module.

| File | What it is |
| --- | --- |
| `index.html` | The page, with its Content Security Policy and the SRI hashes of `loader.js` and `loader.css` |
| `loader.js` | Everything the loader does (3,610 lines in 3.0.0) |
| `frame.html` | The frame a board runs in (142 lines in 3.0.0) |
| `sw.js` | The service worker: the loader's files, offline |
| `loader.css`, `manifest.webmanifest`, `icon.svg` | Looks, "Add to home screen", the icon |
| `test/` | A self-test page: the v3 and Unified FSR-v4 Mode 1 protocol KATs and ratchet tests, run against `loader.js` |

**Post-quantum v4 transport (Loader 3.0.0):** In-person QR invites (`0x11`), copied links (`0x12`), in-person QR re-seeds (`0x13`), and 32-byte add-device vouch QRs (`0x14`) establish a 256-bit post-quantum PSK root (`CK_e`) stored in IndexedDB (`psks` store, coordinated across tabs with `navigator.locks`, transactional Compare-And-Swap, and `BroadcastChannel`). On `"bashboard-v4"` DataChannels, every post-hello frame (`bind`, `pending`, `ready`, `all`, `req`, `res`, `cont`, `add-device`, and Layer A/B ratchet control frames) uses binary AES-256-GCM framing with directional 96-bit counter nonces, RAM-only traffic rekeying, two-phase `CK_e` checkpoints, ephemeral per-call DTLS certificates, and fail-closed `pq_mode` downgrade pinning.

The HNDL (harvest-now-decrypt-later) guarantee requires the PSK to remain secret:
establish or re-seed it with an in-person QR or another confidential channel.
A copied link exposes its PSK to anyone who can read that link; comparing safety
codes authenticates a peer but cannot restore secrecy to a leaked PSK. Legacy
v3 / BB1 paths remain available and do not automatically become PQ channels.

**Post-quantum `SLH-DSA-SHA2` identities (Loader 3.2.0):** Pure dependency-free JavaScript
NIST FIPS 205 `SLH-DSA-SHA2` (`128f` / `192s` / `256s`, pure context `"bashboard-id-v1"`,
cross-verified byte-for-byte against NIST ACVP tcId 21/81, Gandalf, and OpenSSL 3.5.9
KATs). New browser profiles default to stateless **`slh-dsa-sha2-128f`** device keys in
IndexedDB (`kv.device`, hedged randomized signing with zero index counter — safe across
concurrent tabs and backup/restore; measured headless Chrome latency: ~2.6 ms keygen,
~61 ms sign, ~3.9 ms verify; Node: ~3.1 ms keygen, ~72 ms sign, ~4.3 ms verify), while
existing Ed25519 and P-256 browser profiles continue to work seamlessly. Supports v4 PQ
owner QR invites (`82/98/114 B` for `128f`/`192s`/`256s`), `0x14` PQ vouch QRs
(`0x11`/`0x12`/`0x13`), `InviteSeal.owner_alg`, `bind.alg` pinning, PQ `spent` &
`add-device`, and `64 KiB` signed DataChannel frames (`MAX_SIGNED_FRAME = 65536`). Mode 1
+ `SLH-DSA-SHA2` protects PSK-established transport and authentication without ECC/RSA;
it does not protect a compromised browser, publishing origin, or endpoint.

**Mode 2 remote KEM (`pq-kem.wasm`, optional lazy-loaded):** Mode 1 (`pq_mode = "psk"`)
remains 100% zero-dependency WebCrypto JS and **never** fetches, compiles, or instantiates
`pq-kem.wasm`. When Mode 2 (`pq_mode = "kem"`, e.g. a `0x15` Profile 2C `S_auth` invite or
Profile 2A `BB-SAS-v4` remote pairing) is explicitly triggered, `loader.js` lazily fetches
`pq-kem.wasm`, verifies its SHA-256 digest via WebCrypto **before** `WebAssembly.compile`,
enforces `WebAssembly.Module.imports(mod).length === 0` and `abi_version() === 3`, creates a
fresh single-use `WebAssembly.Instance` per handshake, and unconditionally calls `kem_wipe()`
on completion, rejection, timeout, or error (strictly after `fhqc2_finalize_2a()` for 2A).

**Pairing and recovery in 3.4.0**

* The tag `0x15` fragment carries an invite UUID, a random owner UUID, a
  project ID and a one-time secret. The Loader looks up exactly one accepted
  route for that project. A missing or ambiguous route stops the attempt.
  The secret stays in memory for the handshake. The signed owner bind must
  verify against the account and any prior identity pin before the browser
  writes the new root and pin in one strict IndexedDB transaction.
* Trusted provisioning can call `startMode2Board(invite, config)` with a
  signaling target and the Mode 2 UUIDs, project ID, `pqMode` and `authMode`.
  Profile 2A requires a human comparison of the session code. Paired PCS uses
  `rekey: true`, the paired slot and gate secret. Normal reconnects for
  `sas`, `slhdsa` and `sauth` use the pinned root without WebAssembly.
  Production ABI v3 supports bootstrap for 2A and 2C only.
* Traffic rekeys are directional. The guest keeps the current key and a
  pending key until it verifies a commit, authenticates the first frame at
  the new epoch or verifies the reconnect bind. A lost symmetric checkpoint
  permits at most one derivation. QR and KEM re-seeds require fresh input.
* The owner algorithm is part of the safety code and fingerprint for SLH-DSA
  identities. Existing Ed25519 comparisons stay unchanged. Loading a stored
  SLH-DSA key recomputes its public root from the seeds.

**Publish blockers.** The owner service must register the gate and invite,
provision signaling routes and supply the 2A and 2C approval callbacks.
Paired 2C rekeys also need the matching authentication secret on the owner.
Before release, configure the offline signing public key, supply and test
the pinned ABI v3 artifact, and verify a complete pairing on the target
deployment. The release helper includes a local `pq-kem.wasm` in the signed
manifest and immutable staging tree only if it matches the JavaScript pin.
The service worker never precaches it.

Reproducible Gandalf `ba5f88d` dual-suite `pq-kem.wasm` build (`FrodoKEM-1344-AES/SHAKE + HQC-5`, ABI v3):
```sh
cd ~/projects/gandalf && ./scripts/build_wasm.sh <dest>/pq-kem.wasm
```
Expected SHA-256: `1559dcae872bbd5e5c4ea45a4755576cba61fc1b2bd11a3e35ea28c09ab09dd0`.
Run the Mode 2 unit test suite with `node --test test/mode2.test.mjs` (set `PQ_KEM_WASM_PATH=/path/to/pq-kem.wasm` on a build host to also smoke-test the live artifact). IndexedDB `readwrite` transactions writing `psks` or `pins` request `{ durability: "strict" }` with fallback for older browsers on single-store operations. Mode 2 bind requires the strict two-store transaction.

## What you see

Signed out, just the welcome: a name, and **Make my code**, calm in the middle. Signed in, the page has the bashboard's
shape and look (round two: its colours and type, Light, Dark or Auto as the device is set):
a pane on the left, and the open board filling the rest, with **one top band, the board's**:
the loader's round opener at its left, the board's name once and whose it is, the board's
own round buttons at its right. On a laptop the pane is a rail beside the board, folded away
(the opener then floats at the top left) or open as this browser left it; on a phone it is a
drawer over the board, opened from the round opener and closed by ✕, a tap on the strip of
board beside it, Esc, back or a swipe to the left. With no board open, a laptop shows one
calm line beside the pane, and a phone the list of your boards itself. The pane holds quiet
rows under small headings, in order:

- **Your boards**: every board you are a guest of, across owners and projects, and the ones
  open now, each with whose it is and, in a word, how it stands (open, connecting, waiting,
  compare the code, not connected); the one you are looking at is marked. A click opens one.
  **Invites** waiting for you sit below, with **Accept** and **Decline**.
- **This board**, while one is open: **Close it** (here only: ends its connection) and
  **Leave it** (for good: asks the rendezvous to drop you from it; the owner would have to
  invite you again).
- **This device**: **Your invite code** (the current `BB1` code, its Copy/Send and QR),
  **This browser** (its id, its name, the add-device code, "Adding a device", and whether
  this browser has promised to keep the page's storage) and **Owners pinned** (each owner's
  name and key fingerprint, and Forget), each opening in place.
- **Settings**: **Look** (Light, Dark, Auto; the boards follow it), **Cached files**
  (live cached count & size, default-on toggle, and 1-tap **Clear cache**), **About the
  loader** (the version and the file hashes this browser runs) and **Sign out**, with who
  is signed in.

A board page from before 1.2.0's bashboard draws no band of its own for the opener; the
loader then keeps its own band above it on a phone, and the opener beside it on a laptop.

## How a guest starts

1. Open https://loader.bashboard.org and pick the name people will see. Tap **Make my code**:
   this browser makes a key it can never export, and shows a `BB1-…` code.
2. Send that code to the person who wants to share a board (Copy, Send, or let their phone
   scan the QR if you are together). The code works once.
3. Their machine sends back a sealed invite. The board appears under **Your boards**.
   - If the code was sent (or copied), compare the 12 digits the loader shows with the
     owner's machine before you tap **Accept**.
   - If they scanned your QR in person, Accept is enough; the sealed invite and the
     encrypted connection are the proof.
4. The board opens. A new code is shown straight away, for the next person. Next time,
   your boards open without a code.

**By a QR or a one-time link.** An owner can also show a QR or send a
`https://loader.bashboard.org/#…` link. The fragment carries only opaque ids, a one-time
secret and the owner's public key; this page wipes it before anything else (and on a
second link in the same tab). A copied link waits for the owner's approval; if they are
not pinned yet, this page asks you to check the same 12 digits they see. An in-person QR
admits you after one tap, "you scanned this from the owner's screen", when the owner is not
pinned yet. The invite works once and for 10 minutes, and the owner can cancel it; the
loader keeps a pending one until then, and your `BB1` code is untouched.

**A passkey enrollment link.** The laptop's owner-lease panel shows the one-time code as a
QR above the 10 characters. Scanning it opens the board this device already has pinned and
fills the code into the board's “Add a passkey” dialog, so a tap on **Continue** and Face
ID/Touch ID is enough; the manual code below the QR still works. The server keeps the same
5-minute life, single use and five wrong tries.

The loader asks the browser to keep this page's storage (`navigator.storage.persist()`)
when you make your code. If it hasn't promised to (a private window, or a browser that
clears storage), This device says so, and so does one short line by the 12-digit code and
by the add-device code: a code match or a vouch done there could be lost with the device key.

## Connections

- **One at a time.** Boards set up their connections one after another (reopening the
  saved boards after a reload, or several reconnecting at once): an owner's machine takes
  eight calls per guest (sixteen per owner), and a burst would fill them. A refusal backs the line off (2 s,
  doubling, up to a minute) and the board tries again, up to six times, saying so in one
  quiet line ("waiting for the owner's machine to free a slot"); then the plain error and
  **Reconnect**.
- **A board that drops reconnects by itself**, in its place: the frame stays, one quiet
  line says why and that it is reconnecting, and the board carries on over the new
  connection. Also when the page comes back from the background or the network comes
  back. Never after the alarm (a changed key), removal, Close or Sign out.
- **The signaling line** (the WebSocket to the rendezvous) can drop and come back without
  touching an open board (one new socket, after its own backoff, however many boards ask): a small "reconnecting…" shows in the pane until it is back, and
  invites sent meanwhile show then. Only the connection's own end (its channel closing,
  or the WebRTC connection failing) ends a board.
- **What failed, in plain words**: the rendezvous refusing (named with its code, for
  example `owner-offline` or `not-allowed`), no answer from the owner's machine, no route to
  it (neither a direct path nor the relay, TURN, got through), the secure handshake
  failing, or a connection that was up and dropped. A board whose connection is up but
  whose page doesn't come (refused, or not within 30 s) says so too, with **Reconnect**:
  never a blank board, never "Loading the board…" for ever.

On a phone, "Add to home screen" gives the loader an icon of its own.

## What it trusts, and what it doesn't

- **The publisher of this page.** A browser runs whatever this address serves, so whoever
  can change this repository (or the DNS name `loader.bashboard.org`, which points at its
  GitHub Pages site) could change the loader. That is why it is small, why its file
  hashes are listed below. `bashboard-link` probes the live origin on a jittered
  schedule and on demand against Bashboard's reviewed `link/loader.json`. The
  sensitive owner-lease policy is tri-state `ok` / `mismatch` / `unknown`, failing
  closed on mismatch or unknown. Pins detect global tampering; a targeted split-view
  can still serve different code to one browser. SRI protects the referenced JS/CSS
  relative to `index.html`; a compromised publisher can replace both HTML and SRI.
- **First contact on a legacy BB1 path, until you compare the code.** The sealed
  invite carries the owner key through the rendezvous; acceptance pins it. v4 QR
  paths instead carry the owner key and PSK out of band. A rendezvous that
  lied could hand you a key of its own; comparing the safety code with the owner is what
  catches that. After that, every connection must be signed by the pinned key, and
  anything else is a loud error: "this owner's key changed, or someone tampered with the
  connection", and the board does not load. An error that comes before the owner's
  machine has proved its key is shown as only that ("the connection ended before … proved
  itself"), never as the owner's word: the owner always proves itself first.
- **Not the rendezvous** (`dash.bashboard.org`). It introduces you to owners and passes
  on the WebRTC connection set-up, and it sees opaque account/project ids, who connects to whom, when
  you connect and from which IP address. It never sees a board, a note or a chat line, and
  it can't take part in a connection: v3 binds both negotiated DTLS fingerprints with pinned device signatures;
  v4 additionally authenticates and encrypts post-hello frames with the PSK-derived
  keys, before a single board request. It can stop working.
- **Not the boards.** Each board runs in its own sandboxed frame with an opaque origin:
  it can't read the loader's storage (your keys, your pins, your session), can't reach
  another owner's board. Its CSP blocks fetch/WebSocket; WebRTC and self-navigation
  remain browser sandbox limits, described below. It talks only to the
  loader, which sends its requests down that owner's connection and no other, and only
  the requests a board needs.

Your device key is made in this browser with WebCrypto as non-extractable (Ed25519 where
the browser has it, else ECDSA P-256): the loader can sign with it, but nothing can read
it out, the loader included. The device key, session and pins live in this origin's IndexedDB. v4 roots
live in its separate `psks` store; each call generates a fresh ephemeral DTLS
certificate rather than reusing a persisted identity certificate. The session token is never put in a URL or
logged.

## The files and their hashes

Compare these with the ones the loader computes under **About the loader** (from the files your
browser is actually running), or with `sha256sum` on a copy you fetched yourself:

<!-- hashes -->
| File | SHA-256 |
| --- | --- |
| `index.html` | `400dbbb27d200bea07881681e78f3654f396f55db47ed432d20857840fadb909` |
| `loader.js` | `920ee8e1d07b1729e2aa6ab0019c610a58fda60a5db99c08b009dc0690775616` |
| `loader.css` | `48491e356ef2d66a75250b38d1a6cd81064b616c909489ca9213b149669237e3` |
| `frame.html` | `97ccb0122cad843a288bc463c7d9f575fa32cabf6920d68a223da1798f6e684a` |
| `sw.js` | `6367b6d96974271c2490fc78f27f4118e3f244d5c40d49f1e3b8e90bd3435d21` |
| `manifest.webmanifest` | `0297eb03091548bd11c4f4b7775a8c8a114118dc490c3dfc7f27b464f7ae3992` |
| `icon.svg` | `ae01b16b79ec050b5f69f2f5ada469048007149a9f80050e6f34289d16d953b9` |
| `test/index.html` | `f7c94252ddd3295122a9726f07e6a8dfef58e7f7472e09adc2abe68c71ab949c` |
| `test/test.js` | `ab066b7ee82b51e8f0a2a913905bda60443f6d1a5917665acd86e46ce4e2011d` |
<!-- /hashes -->

## The board's frame

The loader's own policy is strict and lives in a `<meta>` tag (GitHub Pages can't send
headers): `default-src 'none'`, scripts and styles only from this site, network only to
the rendezvous (and this site, for the hashes under About the loader).

A board is one HTML file with inline scripts and styles. A `srcdoc` frame would inherit
the loader's policy, which blocks them; loosening the loader's policy to let them run
would weaken the one page that must stay tight. So a board runs in
`<iframe sandbox="allow-scripts" src="frame.html">`: a separate file of this site with
**its own** policy, `default-src 'none'; script-src 'unsafe-inline'; style-src
'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action
'none'; base-uri 'none'`. Inline code may run there, but it can fetch nothing and open
no socket. The sandbox has no `allow-same-origin`, so the frame's origin is opaque: its
storage and cookies throw, and it can't touch the loader's. No `allow-forms`,
`allow-modals`, `allow-popups` or `allow-top-navigation` (the board sends its chat from
the button and asks with its own dialogs). `allow="clipboard-write"` lets a board copy
text when you click a copy button.

`frame.html` asks its parent for the board once (`{t: "boot"}`), receives the HTML with a
`MessagePort`, defines `window.DASH_LOADER` and writes the board into itself with
`document.write`. The loader answers only the first `boot` from that frame's own window,
and from then on talks to it only over that port, which nothing else holds. A frame that
reloads or navigates itself boots again: the loader then throws it away and builds a
fresh one from the board it already has, over the same connection. The loader refuses
to run inside another page.

Measured in Chrome 157 and Firefox 160: a `srcdoc` frame's inline script is blocked;
inside `frame.html` the board's inline script and style run, `DASH_LOADER` and the port
survive `document.open`, `self.origin` is `"null"`, `localStorage` and `document.cookie`
throw, `fetch` and `WebSocket` are blocked, `eval` is blocked, `history.pushState` with a
hash works, `confirm()` returns false and a form's submit event never fires.

What the sandbox doesn't stop: a board may open its own WebRTC connection (CSP doesn't
cover WebRTC) or navigate its own frame elsewhere. A board is its owner's page and data;
what the sandbox guarantees is that it can't reach yours, or another owner's.

## The loader and the board: the frame protocol (v1)

A board finds `window.DASH_LOADER` when it runs inside the loader (the frame protocol is
still v1; the channel behind it is legacy v3 or Unified FSR-v4 Mode 1):

```js
DASH_LOADER = { v: 1, ownerName: "ann", project: "demo", user: "bo",
                owner: { get(options), create(options) },  // since 2.1.0: WebAuthn, top level
                request(method, path, body),    // → Promise of {status, type, body}
                band(),                         // since 1.2.0: "I draw the top band"
                download(name, bytes),          // since 2.4.0: top-level attachment download
                viewPdf(name, bytes),           // since 2.4.0: top-level PDF viewer
                openHtml(name, bytesOrText) }   // since 2.5.0: top-level sandboxed HTML preview
```

`download(name, bytes)` (since 2.4.0) lets the active open board save a fetched chat
attachment without loosening `<iframe sandbox="allow-scripts">` (no `allow-downloads`).
The loader checks that the board is the active one, checks `1 <= bytes.byteLength <= 5 MiB`,
sanitizes the filename itself, and triggers a browser download of an `application/octet-stream`
Blob (never trusting a page-supplied MIME type).

`viewPdf(name, bytes)` (since 2.4.0) views a verified PDF (`%PDF-` magic bytes, up to 5 MiB)
in a top-level `<dialog>` (since Chrome blocks PDFs inside `sandbox="allow-scripts"`).
The loader generates an unguessable 32-hex token, hands the bytes in memory to `sw.js`,
loads `./artifact/<token>` (served by `sw.js` with `Content-Type: application/pdf`,
`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, never cached or forwarded to
the network; falling back to a `blob:` URL if the service worker isn't controlling yet),
and revokes the token as soon as the dialog or board closes.

`openHtml(name, bytesOrText)` (since 2.5.0) previews an HTML attachment (UTF-8, up to 5 MiB)
in the same top-level `<dialog>` with a `Sandboxed · offline` badge, a `View source` /
`Rendered` toggle, and a Download button. The preview renders inside `<iframe
sandbox="allow-scripts" referrerpolicy="no-referrer" src="frame.html">` via a one-shot
`{v: 1, t: "preview", html}` message (no `MessagePort`, no `DASH_LOADER`) with a strict
zero-network CSP `<meta>` prepended (`default-src 'none'; script-src 'unsafe-inline';
style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:;
connect-src 'none'; form-action 'none'; base-uri 'none'`), so `index.html` keeps its strict
`script-src 'self'` policy and the preview works identically with or without a service
worker. Closing the dialog or switching boards tears down the iframe synchronously.

`owner` (since 2.1.0) is the owner lease's step-up ceremony. The board's frame has an opaque
origin and cannot run WebAuthn, so it asks the loader, at the loader's own origin, to run
`navigator.credentials.get` or `.create`; the loader shows its own dialog, runs the call
from the button's click (the browser's user activation), and returns the credential. The
owner's machine issued the challenge and verifies the result, so the loader only does the
origin-correct ceremony. A board that has no owner lease never calls it.

`band()` (since 1.2.0; a board checks that it is there) says the board draws its own top
band with the opener's place kept free at its left (48 px round; 14 px from the left and 12 px
from the top on a laptop, 12 and 11 under the safe area on a phone: the bashboard's own band): the loader then gives it the whole window and floats its round opener over
that place. From then on the loader tells the frame its Look and whether the rail is open
(the band needs no room for the opener then), as a `dash-loader` event on the frame's
window with `detail: {look: "light" | "dark" | "auto", rail}`. It is only about the look of
things: the opener stays the loader's own element, over the frame, so a board can't hide it
or stand in for it.

`request` takes `GET`, `POST` or `DELETE`, a path, and a body string (JSON text) or
nothing; it resolves with the HTTP status, content type and body text of the answer, and
rejects only when the connection has ended. Only `frame.html` defines `DASH_LOADER`, and
no URL can turn it on: a board uses it to pick its transport, never to grant anything
(what a guest may do is decided by the owner's machine).

Between `frame.html` and the loader, over the port, every message carries `v: 1`:

| From | Message |
| --- | --- |
| frame → loader (window) | `{t: "boot"}`, once |
| loader → frame (window) | `{v: 1, t: "page", owner, project, user, html}` with the port; since 2.5.0 also `{v: 1, t: "preview", html}` (one-shot HTML preview, no port) |
| frame → loader (port) | `{v: 1, t: "req", id, method, path, body?}`; since 1.2.0 also `{v: 1, t: "band"}`; since 2.1.0 `{v: 1, t: "owner", id, kind: "get"\|"create", options}`; since 2.4.0 `{v: 1, t: "download", id, name, bytes}` and `{v: 1, t: "view-pdf", id, name, bytes}`; since 2.5.0 `{v: 1, t: "open-html", id, name, text}` |
| loader → frame (port) | `{v: 1, t: "res", id, status, type, body}`, or `{v: 1, t: "gone", id, code}`; since 1.2.0, after `band`, `{v: 1, t: "ui", look, rail}`; since 2.1.0 `{v: 1, t: "owner-result", id, ok, credential}` or `{v: 1, t: "owner-result", id, ok: false, error, message}`; since 2.4.0 `{v: 1, t: "download-result", id, ok, error?}` and `{v: 1, t: "view-pdf-result", id, ok, error?}`; since 2.5.0 `{v: 1, t: "open-html-result", id, ok, error?}` |

The owner messages travel over that board's own private `MessagePort` (the one `request`
uses), and the loader accepts them only for the active open board whose channel is ready,
only for its own `location.hostname`, and one at a time. The `get` options carry the
challenge and `allowCredentials`; `create` carries the challenge, the user handle and
`excludeCredentials`. The result is base64url: `get` returns `clientDataJSON`,
`authenticatorData`, `signature` and `userHandle`; `create` returns `clientDataJSON` and
`attestationObject`.

The loader sends on only the methods and paths a board needs, for that frame's project
(`GET /`, `/index.html`, `/p/P`, `/api/projects`, `/api/p/P/state`,
`/api/p/P/chat/<thread>`, `/api/p/P/chat/<thread>/files/<id>/b64`, `/api/p/P/changes/<card>`; `POST /api/p/P/notes`,
`/api/p/P/notes/<note>`, `/api/p/P/chat`, `/api/p/P/kickoff`, `/api/p/P/land`,
`/api/p/P/merge`, `/api/p/P/manager`, `/api/p/P/lander`, `/api/p/P/skip`,
`/api/p/P/owner/challenge`, `/api/p/P/owner/stepup`, `/api/p/P/owner/enroll/challenge`,
`/api/p/P/owner/enroll`; `DELETE /api/p/P/notes/<note>`), answering anything else itself
with 403 `{"error": "not-allowed"}`. The owner's machine checks the same list again, and
decides whether the device may do each one: the loader never grants an owner action.

The guest channel itself (the binding, frames, pieces, adding devices) is specified in
the bashboard's `link/PROTOCOL.md`; `loader.js` implements it.

## Multi-host directory & LRU channel pool (2.6.0)

- **IndexedDB directory:** Alongside `acceptedBoards` and `pins`, the loader maintains a
  unified multi-host directory (`directory` in `kv`) of pinned servers (`servers[]`) and
  boards (`boards[]`, including projects discovered via `/api/projects?counts=1` on
  All-boards leases, per-board owner leases, and guest boards), reusing this browser's
  existing non-extractable device key with zero migration loss.
- **LRU channel pool (`N = 3`, 5-minute idle TTL):** At most 3 warm WebRTC DataChannels
  stay open simultaneously across servers/boards. Opening a 4th evicts the least-recently-used
  idle channel cleanly with `bye`, and any non-active channel idle for 5 minutes is closed
  cleanly. Switching back to an evicted or cold server redials directly on demand without
  requiring any hub server to be online.
- **Strict per-server frame isolation & scoped `DASH_LOADER.plane()`:** Each server's board
  page runs in its own sandboxed `frame.html` (`sandbox="allow-scripts"`) bound to its own
  `MessagePort`. `DASH_LOADER.plane()` returns a read-only, strictly redacted snapshot
  (server labels, tiers, online/warm status, and board list — never `owner_key`, private
  keys, tokens, or other servers' channels/ports), and `DASH_LOADER.switchServer(ownerId,
  pathOrProject)` validates the target strictly against known directory entries and rejects
  stale or non-active frame requests. Zero-GM users holding only per-board leases and/or
  guest boards get the same direct switching without needing an All-boards lease.

## Bounded on-device artifact cache (3.2.0)

- **What IndexedDB stores:** IndexedDB `"bashboard-loader"` (version 3) adds an
  `artifactCache` object store alongside `kv`, `pins`, and `psks` (zero migration loss).
  It transparently caches only `200` OK responses for immutable 24-hex attachment fetches
  (`GET /api/p/<proj>/chat/<thread>/files/<id>/b64` and `GET /api/all/chat/files/<id>/b64`),
  keyed strictly by `(ownerID, projectID, thread, attID)` so different owners, boards, and
  threads can never collide. Mutable endpoints (`progress-report`, `/state`, `/chat`
  message text, auth/step-up replies, and non-200 errors) are never cached.
- **Bounds & defaults:** Default-ON (persisted in `kv` as `artifactCacheEnabled`), with a
  7-day TTL (`7 × 86,400,000 ms`), a 50 MiB total LRU byte cap (evicting least-recently-used
  entries before inserting), and a 5 MiB per-item cap (`MAX_DOWNLOAD`). Expired entries are
  swept on startup, on board open, and periodically.
- **Controls & security invariants:** **Settings → Cached files** shows the live cached
  count and size (`Cached files: N (X MB)`), an on/off toggle, and a 1-tap **Clear cache**
  button. Toggling caching off immediately wipes `artifactCache` and stops further caching.
  Cached images, Markdown, PDFs, SVGs, and HTML still pass through the exact same
  sandboxed preview paths (`openHtmlArtifact`, `openPdfArtifact`, `<img>`, sanitized
  Markdown) and are only served while the board's channel is authenticated and ready.
- **Automatic privacy & revocation purge:** Cached entries are purged immediately when
  you close, leave, or forget a board (or an All-boards entry, which clears all cached
  entries for that owner), when the host refuses or revokes your guest/device (`removed`,
  `device-removed`, `owner-refused`, `not-allowed`, or key/security alarms), when an owner
  lease ends or is revoked (`lease_ended` or `403` on `_all`), when a chat thread is
  cleared or `/state`/`/chat` shows an attachment is no longer present, when you forget a
  pinned owner key, or when you sign out.

## Keys, codes and pins

- **Your key is your account.** This browser makes a non-extractable key (Ed25519, or
  ECDSA P-256 where Ed25519 is missing). Its 32-hex `account_id` is the first 16 bytes of
  `SHA-256(alg + "\n" + base64(raw public key))`. Nothing leaves this browser but the
  public key and signatures; there is no username or password.
- **The code.** A `BB1-…` code holds your account id, a fresh 16-byte secret, and your
  picked name (at most 24 UTF-8 bytes, cut on a whole character), in Crockford base32 with
  a checksum. Copy or Send marks it **shared**; a QR scanned in person does not. A shared
  code always needs the 12-digit comparison, even if an invite claims to be a QR or vouch
  one.
- **The sealed invite.** The owner seals the owner key, the owner's name, the project id
  and the project name with a key derived from the code's secret (HKDF-SHA-256, then
  AES-256-GCM; the AAD binds your account id, the owner id and the project id). The
  rendezvous only carries the sealed blob. This loader opens it only with the current or
  a recently spent code's secret, checks `owner_key` hashes to `owner_id`, and otherwise
  shows nothing, pins nothing and spends nothing.
- **One use.** The first board that opens on a code spends it and a new code appears at
  once. A second board on a spent code is flagged **Two boards came for one code**, the
  loader sends the owner a signed "spent", and both boards need the 12 digits before
  either can be accepted. An exact replay of an accepted board is ignored.
- **12 digits.** The loader computes the code itself from the sealed owner key and this
  device's key, and shows it before Accept when the code was shared, when it was a code
  invite, or when a second board came. A name clash with a different owner id shows it
  too, except on an in-person QR, where it warns you to open only if you scanned their
  screen. The owner's machine sees the same code; the owner confirms on its side. The
  `code` in a `pending` frame is never trusted or shown.
- **Pins.** Per `owner_id`, the key in the sealed invite is pinned when you accept. Every
  connection must prove that key over the DTLS fingerprints (`bashboard-bind-v3`); a different
  key is the loud **Stop: key changed** alarm. A different `owner_id` with the same name
  is not merged: a copied link shows the 12 digits, and an in-person QR warns you to open
  only if you scanned their screen.
- **Replacing a pin.** If an owner tells you, in person or by phone, that they set up
  their machine again, open **Owners pinned** (under This device), find them, type their
  name and tap **Forget this key**. The next invite pins the new key, and you compare the
  code again. Never do this because the loader said the key changed: that is exactly what
  an attack looks like.

## Adding a device

Once an owner's machine knows one of your devices, it won't trust a new one on first use;
one of yours vouches for it. On the **new** device, open **Your invite code** (under This
device) and copy the `BB1` code it shows. On a device the owner already knows, with a board
open, paste it under **This browser → Add a device**. The loader fetches the new device's
key, checks it hashes to the code's id, and tells every owner's machine you have a board
with over a `bashboard-device-v3` signature. Each owner's machine seals a `via: "vouch"` invite
for the new device; it shows **added by your <device>** and opens without the 12 digits if
the code was scanned in person, or with them if it was copied or sent. An owner whose
machine is asleep is remembered and retried when you next open that board.

The new device's own code is the same `BB1` code; the old device decodes it, not a
username. The wire messages are in the bashboard's `link/PROTOCOL.md` v3.

## Offline and the service worker update gate

The service worker caches the loader's own files (`index.html`, `loader.js`,
`loader.css`, `frame.html`, the manifest and the icon) under a versioned cache name
(`bashboard-loader-<VERSION>`), verifies every file's SHA-256 against `FILE_HASHES`
during `install` and again before serving from cache, and leaves every other request
alone. The worker never caches rendezvous or board data. The optional artifact
cache uses IndexedDB. A board itself needs its owner's machine online.

**Explicit update gate (`updateViaCache: "none"`, no automatic `skipWaiting()`):**
`loader.js` registers `sw.js` with `{ updateViaCache: "none" }` so HTTP caches cannot
serve a stale worker script, and `sw.js` deliberately omits `self.skipWaiting()` during
`install`. When a returning visitor's browser downloads a new `sw.js`, the new worker
waits while the active page fetches `release.json`, `release.json.sig`, and the incoming
live files with `{ cache: "no-store" }`, verifies the domain-separated Ed25519 signature
against the pinned `RELEASE_ED25519_PUBKEYS`, checks that the version is strictly newer
than `VERSION` (rejecting downgrades and replays), and checks every live file's SHA-256.
Only when verification passes does the page offer an explicit **Update now** prompt that
messages `{ t: "activate-update", version }` to promote the waiting worker; if
verification fails, the page warns the user and never activates the waiting worker. If a
cached entry fails its serve-time SHA-256 check (for example, cache poisoning by a
waiting worker), `sw.js` deletes the corrupted entry, returns HTTP `503`, and alerts the
page.

**What this protects — and its limits:**
- **Protects against:** partial compromise (a CDN/mirror serving a modified asset without
  a matching signed manifest), cache poisoning by an unactivated waiting worker, and
  accidental or unsigned deploys for returning visitors who already have an honest worker
  installed.
- **Does NOT protect against:** a full origin compromise (an attacker who controls
  `loader.bashboard.org` can serve a malicious `sw.js`, return HTTP 404/410 for `sw.js`
  to unregister the honest worker, or serve malicious `index.html` to a first-time
  visitor or a browser whose storage was evicted — e.g. iOS Safari after 7 days without
  home-screen installation). A service worker cannot intercept its own browser-initiated
  update check; this gate is defense in depth, not a replacement for origin integrity.

## Signed releases, immutable `/v/<version>/`, and `_headers`

`tools/hashes.py` supports offline-signed releases in addition to the default SRI/hash
sync:

- `python3 -I tools/hashes.py keygen --out /path/outside/repo/loader-release.key`:
  generates an offline mode-`0600` Ed25519 signing key and `.pub` file (refusing to write
  inside a git worktree).
- `python3 -I tools/hashes.py manifest --sync --out release.json`: runs the
  zero-circularity pipeline (update SRI in `index.html` → update `FILE_HASHES` in `sw.js`
  → hash all 7 live files + 2 test files → update `README.md`) and emits canonical
  `release.json` (`schema: 1`, `version`, `versioned_path: "/v/<version>"`, `commit`,
  `built`, `files`, `test_files`).
- `python3 -I tools/hashes.py sign --manifest release.json --key /path/to/key [--slhdsa-key /path/to/slhdsa.key] [--pin /path/to/bashboard/link/loader.json]`:
  writes domain-separated `release.json.sig` (`bashboard-loader-release-v1\0` + raw
  `release.json` bytes), optional FIPS 205 `SLH-DSA-SHA2-256s` dual signature
  `release.json.slhdsa.sig` (reusing Bashboard's `srv/slh_dsa.py`), and an optional
  signed `link/loader.json` pin (`manifest_sha256`, `release_pubkeys`, `require_signed`,
  `versioned_path`, optional `slhdsa_pubkeys`).
- `python3 -I tools/hashes.py stage --out /path/to/stage --manifest release.json --sig release.json.sig --pubkey /path/to/key.pub [--include-headers]`:
  stages immutable `/v/<version>/` copies alongside the root files and post-validates
  every staged SHA-256.
- `_headers` is a static-edge response header template (for Cloudflare Pages, Netlify, or
  Caddy) adding header-enforced `Content-Security-Policy` with `frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, HSTS, `X-Content-Type-Options: nosniff`, COOP/CORP, and
  `Cache-Control: public, max-age=31536000, immutable` on `/v/*`. GitHub Pages ignores
  `_headers`.

Taking a new loader release on stays the owner's explicit decision: never publish
`bashboard-loader` or land a bumped `link/loader.json` pin without explicit owner
approval.

## Auditing it

1. Read `index.html`, `loader.js`, `frame.html` and `sw.js`. Nothing else runs.
2. Check that the hashes above match the files in this repository, and that the ones
   under **About the loader** match them in your browser.
3. Check `index.html`'s SRI attributes: `openssl dgst -sha256 -binary loader.js | base64`.
4. Run Bashboard's `python3 tests/check.py --suite loader-pin --loader /path/to/bashboard-loader`
   to compare every pinned file with `link/loader.json`. This is a local checkout
   comparison, not a live-origin probe. Use `bashboard link status` and the
   on-demand loader check for the live origin; investigate mismatch/unknown rather
   than accepting changed pins blindly.

## Self-hosting

Use a dedicated HTTPS static origin: its publisher is part of the trusted computing
base. No server-side loader code or build step is needed. For your own rendezvous:

1. Clone [this repository](https://github.com/7db9a/bashboard-loader) and a matching
   [Bashboard checkout](https://github.com/7db9a/bashboard). Review the release and pins.
2. Change `const DASH` in `loader.js` to your rendezvous HTTPS origin. Update
   `index.html`'s `connect-src` CSP to allow that origin and its `wss://` equivalent.
   There is deliberately no runtime query parameter for redirecting signaling.
3. Configure Bashboard's rendezvous endpoints as in the
   [self-hosting guide](https://github.com/7db9a/bashboard/blob/main/docs/self-hosting.md).
   Regenerate the JS/CSS SRI, README hash table and Bashboard pin together:
   ```sh
   python3 -I tools/hashes.py --pin /path/to/bashboard/link/loader.json
   ```
   The helper writes the canonical hosted URL; **after** running it, set `url` in
   your fork's `link/loader.json` to your own HTTPS static origin. For owner
   Passkeys, also configure `BASHBOARD_OWNER_RP_ID` / `BASHBOARD_OWNER_ORIGIN`.
   Rebuild/restart your fork's link helper so it embeds the accepted pin.
   This changes pinned runtime bytes: review and commit both repositories together.
   It is needed for a modified fork, not for documentation-only changes.
4. Serve the directory on GitHub Pages or Cloudflare Pages (no build), or with
   Caddy/Nginx static hosting over HTTPS. Keep `frame.html`'s own restrictive CSP;
   do not add `allow-same-origin` or inject analytics/scripts. Allow the new loader
   origin in the rendezvous `-origins` configuration.
5. Verify the pin against the served release, exercise invites and owner step-up,
   and follow the [loader operations checklist](https://github.com/7db9a/bashboard/blob/main/docs/loader-ops-checklist.md)
   for DNS, publishing, monitoring and recovery. **Origin migration & passkey warning:**
   moving the loader to a new HTTPS origin creates fresh origin-scoped browser storage
   (existing guests become new devices and need a fresh invite/vouch) and changes the
   WebAuthn RP ID (`BASHBOARD_OWNER_RP_ID` / `BASHBOARD_OWNER_ORIGIN`), so existing owner
   passkeys cannot migrate and must be re-enrolled on the new origin. Configure
   `BASHBOARD_LOADER_URL` on `bashboard-link`, `-loader-url` for live probing, and
   `rendezvous -origins` to allow the new origin.

For local-only development, loopback HTTP is a secure-context exception. Use the
rewritten-copy instructions below; do not weaken production CSP or republish a
local-test loader under the production pin.

## Testing it

- **The self-test:** open `/test/` (here, or a local copy served over http on
  `127.0.0.1`). It runs `loader.js`'s own functions against the v3 worked examples (account
  ids, the `BB1` codes, the code hash, the sealed blob and its AAD, the 12-digit codes,
  the spent and bind signatures, the add-device signature, and the P-256 vector), plus
  code rejections, wrong-secret/wrong-id seals, the anti-downgrade and single-use
  decisions, base64, pieces and paths, and prints PASS or FAIL.
- **End to end:** the bashboard's `tests/loader-test.mjs` (`node tests/loader-test.mjs
  <this folder>`) starts a local rendezvous, an owner's machine and headless Chrome, and
  plays a guest from her code to removal.
- **A copy against a local rendezvous.** The published loader has no switch for its
  rendezvous: no query parameter, no setting. A test serves a rewritten copy instead:
  1. in `loader.js`, change `const DASH = "https://dash.bashboard.org";` to the local
     rendezvous, for example `http://127.0.0.1:8080`;
  2. in `index.html`'s policy, change `https://dash.bashboard.org wss://dash.bashboard.org`
     to `http://127.0.0.1:8080 ws://127.0.0.1:8080`;
  3. make the `integrity` of `loader.js` in `index.html` the new file's hash (step 3 of
     Auditing);
  4. serve the folder on `http://127.0.0.1:<port>` and start the rendezvous with
     `-origins http://127.0.0.1:<port>`.

## Releasing a new version

1. Change `VERSION` in both `loader.js` and `sw.js` (the service worker installs the new
   files only when `sw.js` changes).
2. Run `python3 -I tools/hashes.py --pin <the bashboard's checkout>/link/loader.json`
   (standard library only). It refuses two different versions, writes the SRI hashes into
   `index.html` and the table above into this file, and writes the bashboard's pin.
3. Run the self-test and the bashboard's `tests/loader-test.mjs`, then commit here.
4. On the bashboard side, the changed `link/loader.json` is a commit there, reviewed like
   any other; each owner's `bashboard-link` takes it on when it restarts (it is rebuilt
   with the new pin). Until then their boards report a mismatch, which is the point.

`tools/` is served by GitHub Pages too, but nothing in the loader loads it, so it isn't
pinned.
