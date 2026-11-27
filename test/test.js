// The worked example of link/PROTOCOL.md, run against loader.js's own functions.
"use strict";
(async () => {
  const results = [], li = (ok, name, got) => {
    results.push({ ok, name, got });
    document.getElementById("results").append(h("li", { className: ok ? "" : "error" }, (ok ? "PASS  " : "FAIL  ") + name + (ok ? "" : ": " + got)));
  };
  const eq = (name, got, want) => li(got === want, name, JSON.stringify(got) + " (wanted " + JSON.stringify(want) + ")");
  const OWNER = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=", GUEST = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=";
  const OFP = "sha-256 " + "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:".repeat(2).slice(0, -1);
  const GFP = "sha-256 " + "01:23:45:67:89:AB:CD:EF:".repeat(4).slice(0, -1);
  const ON = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", GN = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
  try {
    eq("safety code", await safetyCode(OWNER, "ed25519", GUEST), "334662945300");
    eq("safety code, grouped", group(await safetyCode(OWNER, "ed25519", GUEST), 4), "3346 6294 5300");
    eq("device id", await deviceId("ed25519", GUEST), "7acbed0853472724");
    eq("owner key fingerprint", await ownerFingerprint(OWNER), "3475 0f98 bd59 fcfc 946d a45a aabe 933b");
    // the seed-02 device key, imported for this test only (the loader itself only makes keys)
    const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...new Array(32).fill(2)]);
    const priv = await crypto.subtle.importKey("pkcs8", pkcs8, KEYGEN.ed25519, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", priv);
    eq("the seed-02 key's public key", btoa(atob(jwk.x.replace(/-/g, "+").replace(/_/g, "/"))), GUEST);
    const gmsg = bindMessage("guest", "david", "alice", "demo", GFP, OFP, ON);
    eq("the guest's bind string", gmsg, ["dash-bind-v1", "guest", "david", "alice", "demo", GFP, OFP, ON].join("\n"));
    eq("the guest's signature, byte for byte", await sign({ alg: "ed25519", priv }, gmsg),
      "X1BenD5r+erOioYE0TAZPJln3Tk70l1HNo24rWYXdRCfMgfK8AFO8bDBw6SceEo2sSdS9dMqC3tyYorCDy/JCQ==");
    const sleep = ms => new Promise(ok => setTimeout(ok, ms));
    // Channel.frame itself, with a stand-in PeerConnection and DataChannel (nothing stored)
    const sdp = fp => "v=0\r\na=fingerprint:sha-256 " + fp.slice(8).toLowerCase() + "\r\n";
    const fake = () => {
      const t = { ended: [], sent: [] };
      t.ch = new Channel({ owner: "david", project: "demo", update() {}, gone: c => t.ended.push(c) });
      t.ch.pc = { currentLocalDescription: { sdp: sdp(GFP) }, currentRemoteDescription: { sdp: sdp(OFP) }, close() {} };
      t.ch.dc = { readyState: "open", send: x => t.sent.push(JSON.parse(x)) };
      t.ch.nonce = GN;
      return t;
    };
    session = { user: "alice", token: "" }; device = { alg: "ed25519", key: GUEST, priv, label: "Pixel 8" };
    let t = fake();
    await t.ch.frame(JSON.stringify({ t: "hello", v: 1, nonce: ON }));
    eq("the channel: our hello, then our bind", t.sent.map(f => f.t).join(), "hello,bind");
    eq("…the bind signed as in the worked example", t.sent[1].sig, "X1BenD5r+erOioYE0TAZPJln3Tk70l1HNo24rWYXdRCfMgfK8AFO8bDBw6SceEo2sSdS9dMqC3tyYorCDy/JCQ==");
    await t.ch.frame(JSON.stringify({ t: "error", code: "removed" }));
    eq("an error before the owner's bind is verified isn't its word", t.ended.join(), "unproven");
    t = fake();
    await t.ch.frame(JSON.stringify({ t: "hello", v: 1, nonce: ON }));
    await t.ch.frame(JSON.stringify({ t: "error", code: "version" }));
    eq("…except version", t.ended.join(), "version");
    t = fake(); t.ch.bound = true; t.ch.state = "ready";
    const asked = t.ch.request("GET", "/api/p/demo/state");
    eq("a request goes out with id 1", JSON.stringify(t.sent[0]), JSON.stringify({ t: "req", method: "GET", path: "/api/p/demo/state", id: 1 }));
    await t.ch.frame(JSON.stringify({ t: "error", id: 1, code: "busy" }));
    eq("an error answering a request reads as a 502 with its code", JSON.stringify(await asked), JSON.stringify({ status: 502, type: "application/json", body: '{"error":"busy"}' }));
    await t.ch.frame(JSON.stringify({ t: "error", code: "removed" }));
    eq("after a verified bind, the owner's error is its word", t.ended.join(), "removed");
    // a connection that ends without a word: what failed, by how far set-up got
    const lost = phase => { const t = fake(); t.ch.phase = phase; t.ch.lost(); return t.ended.join(); };
    eq("ended without a word: the line, no answer, no route, the handshake, a drop", ["rendezvous", "answer", "route", "handshake", "up"].map(lost).join(),
      "signaling,no-answer,no-route,handshake,dropped");
    // the rendezvous' bye: only a real end ends an open channel; any bye ends one in set-up
    const bye = async (reason, open) => {
      const t = fake(); Object.assign(t.ch, { later: f => f(), call: "c1", dcOpen: open, phase: open ? "up" : "answer" });
      t.ch.signaled({ type: "bye", call: "c1", reason }); await sleep(1100); return t.ended.join() || "open";
    };
    eq("a bye on an open channel: peer-gone, expired and unknown leave it; hangup, removed, too-many-calls end it",
      (await Promise.all(["peer-gone", "expired", "what", "hangup", "removed", "too-many-calls"].map(r => bye(r, true)))).join(), "open,open,open,dropped,removed,too-many-calls");
    eq("a bye during set-up ends it, said by its reason", (await Promise.all(["peer-gone", "hangup", "removed", "too-many-calls", "expired"].map(r => bye(r, false)))).join(),
      "owner-gone,owner-refused,removed,too-many-calls,no-answer");
    const drop = open => { const t = fake(); t.ch.dcOpen = open; t.ch.call = "c2"; t.ch.lineDropped(); return t.ended.join() || "open"; };
    eq("the signaling line drops: an open channel stays, one in set-up ends", [drop(true), drop(false)].join(), "open,signaling");
    // a request on a channel already over is refused at once, never left waiting
    t = fake(); t.ch.state = "ready"; t.ch.end("dropped");
    eq("a request on an ended channel: refused at once, with its code", await Promise.race([t.ch.request("GET", "/").then(() => "answered", e => e.code), sleep(100).then(() => "still waiting")]), "dropped");
    // the board's first page: a failure ends the channel with a code, so the board says it (with Reconnect)
    const first = async answer => {
      const t = fake(); Object.assign(t.ch, { bound: true, state: "ready", ownerNonce: ON });
      const b = Object.assign(t.ch.board, { ch: t.ch, html: null, status: {} });
      const done = Board.prototype.load.call(b, 100);
      if (answer) await t.ch.frame(JSON.stringify(answer));
      await done; return [t.sent.map(f => f.t + " " + f.path).join(), t.ended.join()].join(" | ");
    };
    eq("the first page never comes: the channel ends after the wait, no-page", await first(), "req / | no-page");
    eq("…said in plain words, and not tried again by itself (Reconnect)", [say("no-page", "david"), AGAIN.has("no-page")].join(),
      "david's machine didn't send the board within 30 seconds. Reconnect; if it keeps happening, tell david.,false");
    eq("the first page refused (an error frame): internal", await first({ t: "error", id: 1, code: "busy" }), "req / | internal");
    // the line of boards: one in set-up at a time, a refusal backs off and tries again, a final end doesn't
    const q = new Queue(10), log = [];
    let inSetup = 0, most = 0;
    const fb = (name, codes) => ({ name, codes, retrying() {}, stuck() { log.push(name + " stuck"); },
      attempt() { most = Math.max(most, ++inSetup); return sleep(5).then(() => { inSetup--; const c = this.codes.shift() || null; log.push(name + ":" + (c || "ok")); return c; }); } });
    const idle = async () => { for (let i = 0; i < 300 && (q.busy || q.list.length || q.timer); i++) await sleep(10); };
    for (const x of [fb("a", ["too-many-calls"]), fb("b", []), fb("c", ["owner-key"])]) q.add(x);
    await idle();
    eq("the line: one set-up at a time, a refused board goes again after the others", [most, log.join()].join(" "), "1 a:too-many-calls,b:ok,c:owner-key,a:ok");
    log.length = 0; const t0 = Date.now();
    q.add(fb("d", Array(9).fill("dropped")));
    await idle();
    eq("…backing off, six tries, then it waits for Reconnect", log.join(), Array(6).fill("d:dropped").join() + ",d stuck");
    eq("…the waits doubling (10 + 20 + 40 + 80 + 160 ms at least)", Date.now() - t0 >= 310, true);
    session = device = null;
    const osig = "dqjtiWlDR1nvy8R9jNHwlyWQ/mfYPt+iKGYD0qaVO8+sUIzDroPkqSbhvcWIaXdZfNmtJPL15NFEd5+ocFUlAQ==";
    const omsg = bindMessage("owner", "david", "alice", "demo", OFP, GFP, GN);
    eq("the owner's signature checks", await verifyOwner(OWNER, osig, omsg), true);
    eq("…not over another project", await verifyOwner(OWNER, osig, bindMessage("owner", "david", "alice", "demo2", OFP, GFP, GN)), false);
    eq("…not with the fingerprints swapped", await verifyOwner(OWNER, osig, bindMessage("owner", "david", "alice", "demo", GFP, OFP, GN)), false);
    eq("…not by another key", await verifyOwner(GUEST, osig, omsg), false);
    eq("…not as unpadded base64", await verifyOwner(OWNER, osig.replace(/=+$/, ""), omsg), false);
    eq("the dash-device-v1 string", deviceMessage(ON, "alice", "ed25519", GUEST, "iPad"),
      `dash-device-v1\n${ON}\nalice\ned25519\n${GUEST}\niPad`);
    eq("base64: URL-safe refused", (() => { try { unb64("-_-_"); return "taken"; } catch { return "refused"; } })(), "refused");
    eq("base64: a second spelling refused", (() => { try { unb64("AB=="); return "taken"; } catch { return "refused"; } })(), "refused");
    eq("an SDP fingerprint, read and uppercased", sdpFingerprint("v=0\r\na=fingerprint:SHA-256 " + GFP.slice(8).toLowerCase() + "\r\n"), GFP);
    eq("an SDP with only sha-1: none", sdpFingerprint("a=fingerprint:sha-1 AB:CD\r\n"), null);
    // pieces: every frame within 16384 bytes once encoded, cut between characters, joined back whole
    const body = "é\"\\\x01😀".repeat(5000) + "end";
    const fr = pieces({ t: "req", id: 3, method: "POST", path: "/api/p/demo/chat" }, body).map(s => JSON.parse(s));
    const sizes = pieces({ t: "req", id: 3, method: "POST", path: "/api/p/demo/chat" }, body).map(s => enc.encode(s).length);
    eq("pieces: all within 16384 bytes", sizes.every(n => n <= 16384) && sizes.length >= 5 && sizes[0] > 16300, true);
    eq("pieces: joined back whole", fr.map(f => f.body).join(""), body);
    eq("pieces: more on all but the last, cont after the first", fr.map(f => (f.t === "req" ? "r" : "c") + (f.more ? "+" : "")).join("").replace(/c\+/g, "c+"),
      "r+" + "c+".repeat(fr.length - 2) + "c");
    eq("pieces: no piece ends inside a character", fr.every(f => f.body.isWellFormed()), true);
    eq("a small request: one frame", pieces({ t: "req", id: 1, method: "GET", path: "/" }).length, 1);
    const ok = [["GET", "/"], ["GET", "/index.html"], ["GET", "/p/demo"], ["GET", "/api/projects"], ["GET", "/api/p/demo/state"], ["GET", "/api/p/demo/chat/_project"],
      ["POST", "/api/p/demo/notes"], ["POST", "/api/p/demo/notes/abc"], ["POST", "/api/p/demo/chat"], ["DELETE", "/api/p/demo/notes/abc"]];
    const no = [["GET", "/api/p/other/state"], ["POST", "/api/p/demo/kickoff"], ["GET", "/api/p/demo/guests"], ["DELETE", "/api/p/demo/chat/x"], ["GET", "/api/p/demo/state?x"],
      ["GET", "/api/p/demo/../other/state"], ["GET", "//api/projects"], ["GET", "/api/p/demo/chat/a%2f"], ["PUT", "/api/p/demo/notes"], ["GET", "/api/p/demo/chat/" + "x".repeat(65)]];
    eq("paths allowed for demo", ok.every(([m, p]) => allowed("demo", m, p)), true);
    eq("paths refused", no.filter(([m, p]) => allowed("demo", m, p)).map(x => x.join(" ")).join(", "), "");
    const code = await addCode("ed25519", GUEST, "Alice's iPad");
    eq("an add-device code reads back", JSON.stringify(await parseAddCode("  " + code + "\n")), JSON.stringify({ alg: "ed25519", key: GUEST, label: "Alice's iPad" }));
    eq("…a typo in the label fails", await parseAddCode(code.replace("iPad", "iPod")), null);
    eq("…a typo in the key fails", await parseAddCode(code.replace("gTl3", "gTl4")), null);
    eq("labels: 40 characters fit, 41 don't, no control characters", [validLabel("x".repeat(40)), validLabel("x".repeat(41)), validLabel("a\nb"), validLabel("")].join(), "true,false,false,false");
    // P-256, the fallback: a signature for the Go side (link/proto) to verify
    const p = await crypto.subtle.generateKey(KEYGEN.p256, false, ["sign", "verify"]);
    const pkey = b64(new Uint8Array(await crypto.subtle.exportKey("raw", p.publicKey)));
    const pmsg = bindMessage("guest", "david", "alice", "demo", GFP, OFP, ON), psig = await sign({ alg: "p256", priv: p.privateKey }, pmsg);
    eq("P-256: a 65-byte key and a 64-byte signature", [unb64(pkey).length, unb64(psig).length].join(), "65,64");
    window.P256 = { key: pkey, sig: psig, msg: pmsg };
    document.getElementById("p256").value = JSON.stringify(window.P256);
  } catch (e) { li(false, "the test itself", String(e && e.stack || e)); }
  const bad = results.filter(r => !r.ok).length;
  document.getElementById("summary").textContent = bad ? `${bad} of ${results.length} failed` : `all ${results.length} passed`;
  window.RESULTS = results;
})();
