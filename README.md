# Bashboard loader

The page a guest opens to see a board someone shares with them:
**https://loader.bashboard.org**. You sign in, see the invites you got, accept one, compare
a 12-digit safety code with the owner, and then use that owner's board. The board comes
from the owner's own machine over an encrypted WebRTC connection; this page checks that
the machine answering is the one you pinned, and runs the board in a sandboxed frame.

Version 1.0.0. Plain JavaScript, no build step, no dependencies, nothing loaded from any
other site. It is small on purpose, so that you can read all of it:

| File | What it is |
| --- | --- |
| `index.html` | The page, with its Content Security Policy and the SRI hashes of `loader.js` and `loader.css` |
| `loader.js` | Everything the loader does (about 540 lines) |
| `frame.html` | The frame a board runs in (about 40 lines) |
| `sw.js` | The service worker: the loader's files, offline |
| `loader.css`, `manifest.webmanifest`, `icon.svg` | Looks, "Add to home screen", the icon |
| `test/` | A self-test page: the worked example of the protocol, run against `loader.js` |

## How a guest starts

1. Open https://loader.bashboard.org and make an account: a username and a password.
2. Tell the owner your username. They invite you to a board from their machine.
3. The invite shows up here. Tap **Accept**.
4. The loader shows a 12-digit code; the owner sees one on their machine. Compare them
   in person or by phone (not by a message, which the rendezvous could carry), and tap
   **Codes match** if they are the same. The owner confirms on their side.
5. The board opens. Next time, it opens straight away.

On a phone, "Add to home screen" gives the loader an icon of its own.

## What it trusts, and what it doesn't

- **The publisher of this page.** A browser runs whatever this address serves, so whoever
  can change this repository (or the DNS name `loader.bashboard.org`, which points at its
  GitHub Pages site) could change the loader. That is why it is small, why its file
  hashes are listed below, and why each owner's machine fetches the live loader once a
  day and compares it with the hashes the owner accepted; a change shows on the owner's
  board.
- **The first key exchange, until you compare the code.** The first time you connect to
  an owner, the loader learns their key from the rendezvous and pins it. A rendezvous that
  lied could hand you a key of its own; comparing the safety code with the owner is what
  catches that. After that, every connection must be signed by the pinned key, and
  anything else is a loud error: "this owner's key changed, or someone tampered with the
  connection", and the board does not load. An error that comes before the owner's
  machine has proved its key is shown as only that ("the connection ended before … proved
  itself"), never as the owner's word: the owner always proves itself first.
- **Not the rendezvous** (`dash.bashboard.org`). It introduces you to owners and passes
  on the WebRTC connection set-up, and it sees who shares with whom, project names, when
  you connect and from which IP address. It never sees a board, a note or a chat line, and
  it can't take part in a connection: both ends sign the DTLS fingerprints they actually
  negotiated with their long-term keys, before a single request. It can stop working.
- **Not the boards.** Each board runs in its own sandboxed frame with an opaque origin:
  it can't read the loader's storage (your keys, your pins, your session), can't reach
  another owner's board, and can reach nothing on the network. It talks only to the
  loader, which sends its requests down that owner's connection and no other, and only
  the requests a board needs.

Your device key is made in this browser with WebCrypto as non-extractable (Ed25519 where
the browser has it, else ECDSA P-256): the loader can sign with it, but nothing can read
it out, the loader included. It, the DTLS certificate, your session and your pins live in
this browser's IndexedDB for this site. The session token is never put in a URL or
logged.

## The files and their hashes

Compare these with the ones the loader computes under **About** (from the files your
browser is actually running), or with `sha256sum` on a copy you fetched yourself:

<!-- hashes -->
| File | SHA-256 |
| --- | --- |
| `index.html` | `51285fba72305b28ac61269dcf5ce351f44b5c0b3d4554bee02ad4f8abdba497` |
| `loader.js` | `e73c3a0d31816e9dab907280e630d6d80fe5dc00cc82b3a28537eeb35ac9260f` |
| `loader.css` | `ccbd2f2229059386cba9e7194fb803ac4eecddc2ce37d6ac11fbc8b8e25a6997` |
| `frame.html` | `a2ae73d7edf4db732dd7ac1322e521d3472f0bfbfd53cde4af4d96aad2a9149a` |
| `sw.js` | `2c2a158abdd94fbdaf71dc8f9df1ab3dcb95592ee1ce056cbf62ca3c563d31b8` |
| `manifest.webmanifest` | `6e6e8d4f57d7c3163faa123f96da5922ce84773700f07b9da22f7dd3f5fa441a` |
| `icon.svg` | `97aec55443ae61e87e53edc466502667d5c2da80f1ec5c86ded2caa765dc5b6e` |
| `test/index.html` | `d6d5fbd74d289cafaa2ad0c1e9aded67803248f9085be4121a7cf864a6b4dc9e` |
| `test/test.js` | `adadc1deb7cd012c5a2c32bd26e0bc4fd05d854647482424d2b8b1f1a84ca8d0` |
<!-- /hashes -->

## The board's frame

The loader's own policy is strict and lives in a `<meta>` tag (GitHub Pages can't send
headers): `default-src 'none'`, scripts and styles only from this site, network only to
the rendezvous (and this site, for the hashes under About).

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

## The loader and the board: protocol v1

A board finds `window.DASH_LOADER` when it runs inside the loader:

```js
DASH_LOADER = { v: 1, owner: "ann", project: "demo", user: "bo",
                request(method, path, body) }   // → Promise of {status, type, body}
```

`request` takes `GET`, `POST` or `DELETE`, a path, and a body string (JSON text) or
nothing; it resolves with the HTTP status, content type and body text of the answer, and
rejects only when the connection has ended. Only `frame.html` defines `DASH_LOADER`, and
no URL can turn it on: a board uses it to pick its transport, never to grant anything
(what a guest may do is decided by the owner's machine).

Between `frame.html` and the loader, over the port, every message carries `v: 1`:

| From | Message |
| --- | --- |
| frame → loader (window) | `{t: "boot"}`, once |
| loader → frame (window) | `{v: 1, t: "page", owner, project, user, html}` with the port |
| frame → loader (port) | `{v: 1, t: "req", id, method, path, body?}` |
| loader → frame (port) | `{v: 1, t: "res", id, status, type, body}`, or `{v: 1, t: "gone", id, code}` |

The loader sends on only the methods and paths a board needs, for that frame's project
(`GET /`, `/index.html`, `/p/P`, `/api/projects`, `/api/p/P/state`,
`/api/p/P/chat/<thread>`; `POST /api/p/P/notes`, `/api/p/P/notes/<note>`,
`/api/p/P/chat`; `DELETE /api/p/P/notes/<note>`), answering anything else itself with
403 `{"error": "not-allowed"}`. The owner's machine checks the same list again.

The guest channel itself (the binding, frames, pieces, adding devices) is specified in
the dashboard's `link/PROTOCOL.md`; `loader.js` implements it.

## Keys, pins and codes

- **Pins.** Per owner, the key the loader first heard (from accepting the invite, or from
  the rendezvous) is pinned on this device. A different key later, from the rendezvous or
  from the owner's machine itself, never replaces it on its own.
- **Codes match.** On each device, the first time it connects to an owner, the loader
  shows the safety code, computed by the loader itself from the pinned key and this
  device's key (never taken from the connection), and the owner key's fingerprint. The
  board loads only once you have tapped **Codes match** and the owner's machine has
  confirmed this device. A device added by one of yours (below) is confirmed at once by
  the owner's machine; compare the owner key's fingerprint with the one under **About** on
  your other device before you tap.
- **Replacing a pin.** If an owner tells you, in person or by phone, that they set up
  their machine again, open **About**, find them under "Owners this device pinned", type
  their username and tap **Forget this key**. The next connection pins the new key, and
  you compare the code again. Never do this because the loader said the key changed: that
  is exactly what an attack looks like.

## Adding a device

Once an owner's machine knows one of your devices, it won't trust a new one on first use;
one of yours vouches for it. On the **new** device, open **This device** and copy its
add-device code. On a device the owner already knows, with a board open, paste it under
**Add a device**; the loader shows the new device's id (check that the new device shows
the same), and sends the vouching message over that board's connection. Then tap
**Reconnect** on the new device.

The code is one line:

```
dash-add-v1 <alg> <key> <check> <label>
```

`alg` is `ed25519` or `p256`, `key` the device's public key (standard padded base64 of
the raw key), `label` the device's name (1 to 40 characters, may contain spaces, last on
the line), and `check` the first 4 bytes, in lowercase hex, of
SHA-256(`"dash-add-v1\n" + alg + "\n" + key + "\n" + label`), so a typo fails instead of
adding a wrong key. A QR code may come later.

## Offline

The service worker caches the loader's own files (`index.html`, `loader.js`,
`loader.css`, `frame.html`, the manifest and the icon) when it installs, and serves them
on every visit; it leaves every other request alone, so nothing from the rendezvous or a
board is ever cached. A board itself needs its owner's machine online. A new release
changes `VERSION` in `sw.js`; the browser then installs the new files all at once.

## Auditing it

1. Read `index.html`, `loader.js`, `frame.html` and `sw.js`. Nothing else runs.
2. Check that the hashes above match the files in this repository, and that the ones
   under **About** match them in your browser.
3. Check `index.html`'s SRI attributes: `openssl dgst -sha256 -binary loader.js | base64`.
4. The owners' machines check the live site daily against the hashes their owner accepted.

## Testing it

- **The self-test:** open `/test/` (here, or a local copy served over http on
  `127.0.0.1`). It runs `loader.js`'s own functions against the protocol's worked example
  (safety code, device id, fingerprints, the bind strings and an Ed25519 signature byte
  for byte), plus base64, pieces, paths and add-device codes, and prints PASS or FAIL.
- **End to end:** the dashboard's `tests/loader-test.mjs` (`node tests/loader-test.mjs
  <this folder>`) starts a local rendezvous, an owner's machine and headless Chrome, and
  plays a guest from sign-up to removal.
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
2. Run `python3 -I tools/hashes.py --pin <the dashboard's checkout>/link/loader.json`
   (standard library only). It refuses two different versions, writes the SRI hashes into
   `index.html` and the table above into this file, and writes the dashboard's pin.
3. Run the self-test and the dashboard's `tests/loader-test.mjs`, then commit here.
4. On the dashboard side, the changed `link/loader.json` is a commit there, reviewed like
   any other; each owner's `dashboard-link` takes it on when it restarts (it is rebuilt
   with the new pin). Until then their boards report a mismatch, which is the point.

`tools/` is served by GitHub Pages too, but nothing in the loader loads it, so it isn't
pinned.
