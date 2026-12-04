// The v3 worked examples of link/PROTOCOL.md, run against loader.js's own functions.
"use strict";
(async () => {
  const results = [], li = (ok, name, got) => {
    results.push({ ok, name, got });
    document.getElementById("results").append(h("li", { className: ok ? "" : "error" }, (ok ? "PASS  " : "FAIL  ") + name + (ok ? "" : ": " + got)));
  };
  const eq = (name, got, want) => li(got === want, name, JSON.stringify(got) + " (wanted " + JSON.stringify(want) + ")");
  const fill = (n, v) => new Uint8Array(n).fill(v);
  const b64url = b => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const OWNER = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=", GUEST = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=";
  const P256 = "BCOxbWECPi/d88PlVxRNiCcIJi4DD264/lF5xp3/etLXJ/tewBx0A9WhDXT19JWM8+wGxtekDfsSd85nautNC6E=";
  const OFP = "sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
  const GFP = "sha-256 01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";
  const ON = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", GN = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
  const PROJECT = "00112233445566778899aabbccddeeff";
  try {
    const ownerSeed = fill(32, 1), guestSeed = fill(32, 2), secret = fill(16, 3), gcmNonce = fill(12, 4), inviteNonce = fill(16, 5);
    const ownerK = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", d: b64url(ownerSeed), x: b64url(unb64(OWNER)) }, { name: "Ed25519" }, false, ["sign"]);
    const guestK = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", d: b64url(guestSeed), x: b64url(unb64(GUEST)) }, { name: "Ed25519" }, false, ["sign"]);
    const ownerID = await accountID("ed25519", OWNER), guestID = await accountID("ed25519", GUEST);
    eq("owner id", ownerID, "367af743bc4a7fda0c41ab328de2d0f8");
    eq("guest id", guestID, "7acbed08534727246aeee51b936afcc3");
    eq("short id", shortID(guestID), "7acbed0853472724");
    const codeAlice = await encodeCode(guestID, secret, "Alice"), codeUTF = await encodeCode(guestID, secret, "Zoë 日本");
    eq("Alice's code", codeAlice, "BB1-FB5Y-T22K-8WKJ-8TQE-WMDS-6TQW-RC1G-60R3-0C1G-60R3-0C1G-60R3-0C1G-AGBC-D5HP-AYZB");
    eq("the UTF-8 code", codeUTF, "BB1-FB5Y-T22K-8WKJ-8TQE-WMDS-6TQW-RC1G-60R3-0C1G-60R3-0C1G-60R3-0C1G-PPKF-RENJ-1SMQ-MQK9-SB0C-7W");
    const hash = await codeHash(secret);
    eq("code hash", hash, "c7d6235f7f8c63ab5b90541082acfb9d434c6caf200dc5e90f9472ca6940ba48");
    const seal = { guestID, ownerID, ownerKey: OWNER, ownerName: "David", projectID: PROJECT, projectName: "Kitchen", nonce: b64(inviteNonce), via: "code" };
    const blob = await sealInvite(secret, seal, gcmNonce);
    eq("the sealed blob", blob, "BAQEBAQEBAQEBAQERuRgy2IePpgSzUaVAvVmhwc5QMBDIFVWLozacCNhAH2TFZF8DCTPWF3G9YaAfdpUPg3fYq9xC1+g4tDMBi3MWfFPA4zGYxf/EUNyCPBTsAf9dXsdZRjSUdg+C5m06h5/iYtHRcMFLzr3FdbOVZsMpB9Bgdt5VHa3mnyfpL1YBfiozqXSzeoLMxkIC03vxsX8Wuyx0Sy+Nc9AfgpwOPc0pN2x4wyguWnQ+C4xDqDpwfQ4JJEA5+8exmO8YWXxanhGMYsTH+QxHsmlw5hNAvoVrhuW76rl2Fg5BD8lOo6ClDd7rWRm33rjuyKkBGZWK9tNhIibkJBh6IzpMx3CKV3MRV1sItS7qYpuP7Pk6j2O");
    eq("the AAD", hex(await inviteAAD(guestID, ownerID, PROJECT)), "62617368626f6172642d696e766974652d7365616c2d76330a017acbed08534727246aeee51b936afcc3367af743bc4a7fda0c41ab328de2d0f800112233445566778899aabbccddeeff");
    const opened = await openInvite(secret, blob, guestID, ownerID, PROJECT);
    eq("the seal opens", [opened.v, opened.owner_id, opened.owner_key, opened.owner_name, opened.project_id, opened.project_name, opened.nonce, opened.via].join("|"),
      [3, ownerID, OWNER, "David", PROJECT, "Kitchen", b64(inviteNonce), "code"].join("|"));
    eq("safety code, Ed25519", await safetyCode(OWNER, "ed25519", GUEST), "774984615109");
    eq("safety code, P-256", await safetyCode(OWNER, "p256", P256), "470403034332");
    eq("safety code, grouped", group(await safetyCode(OWNER, "ed25519", GUEST), 4), "7749 8461 5109");
    eq("the guest's spent signature", await sign({ alg: "ed25519", priv: guestK }, spentMessage(ownerID, guestID, PROJECT, hash)),
      "vWbb2BWbyCQvWR0+m/ofnfa/zNeiLxiTEdI8+MzaXE0XUYBDIUDiwMRvZlENKfzrO6H1ycTmjfRSmG1oSpTaBA==");
    eq("the guest's bind signature", await sign({ alg: "ed25519", priv: guestK }, bindMessage("guest", ownerID, guestID, PROJECT, GFP, OFP, ON)),
      "Fnf2A3NTkmUgKAZ4ZdBzUu9prwgJiMKc8Av9Pb1SWP0vpvOeNDBEYfJRsxKZ7Gd5qKwUg//zekTsGTM1KOS2CA==");
    eq("the owner's bind signature", await sign({ alg: "ed25519", priv: ownerK }, bindMessage("owner", ownerID, guestID, PROJECT, OFP, GFP, GN)),
      "lzSTxf/CcbpXqjxnqRyMIyizv05V6d25lsWsffcUgebgk2pijN6a2Wu94cbmsZ7oW63YcmGT7kxWblyHY/4hAg==");
    eq("the add-device signature", await sign({ alg: "ed25519", priv: guestK }, deviceMessage(ON, ownerID, guestID, "p256", P256, "iPad", hash)),
      "WjhA9fqHACpdln3nSkuKCnw0ti/5bF8qOa1nzGraUUPZjvu3zXUQ7U9Piiq+On15ALKjvHwRCKPwjrJTfyqeDA==");

    // The code reads back, in any accepted spelling; a bad code is refused.
    const dec = await decodeCode("  " + codeAlice.toLowerCase() + "\n");
    eq("the code reads back", [dec.guestID, hex(dec.secret), dec.name].join("|"), [guestID, hex(secret), "Alice"].join("|"));
    const qr = qrSvg(codeAlice);
    eq("the code draws as an inline SVG QR", qr.startsWith("<svg") && qr.endsWith("</svg>") && (qr.match(/<rect/g) || []).length > 20, true);
    eq("a 213-byte QR uses version 10 (a 65-module box with the quiet zone)", qrSvg("x".repeat(213)).includes('viewBox="0 0 65 65"'), true);
    let qrTooLong = false; try { qrSvg("x".repeat(214)); } catch { qrTooLong = true; }
    eq("214 bytes is too long for versions 1–10", qrTooLong, true);
    eq("O and I read as 0 and 1", (await decodeCode("BB1-" + codeAlice.slice(4).replace(/0/g, "O").replace(/1/g, "I"))).guestID, guestID);
    for (const [name, bad] of [
      ["a bad prefix", "BB2-" + codeAlice.slice(4)],
      ["a bad character", codeAlice.slice(0, 8) + "!" + codeAlice.slice(9)],
      ["a bad checksum", codeAlice.slice(0, -1) + (codeAlice.endsWith("G") ? "H" : "G")],
      ["a short code", "BB1-0000"],
    ]) {
      let refused = false; try { await decodeCode(bad); } catch { refused = true; }
      eq(name + " is refused", refused, true);
    }
    let long = false; try { await encodeCode(guestID, secret, "x".repeat(30)); } catch { long = true; }
    eq("a 30-byte name is cut, not refused", long, false);
    eq("…to 24 bytes", (await decodeCode(await encodeCode(guestID, secret, "x".repeat(30)))).name.length, 24);
    let ctrl = false; try { await encodeCode(guestID, secret, "bad\nname"); } catch { ctrl = true; }
    eq("a control character in a name is refused", ctrl, true);

    // A seal opens only with its own secret and its own ids.
    const tampered = unb64(blob); tampered[tampered.length - 1] ^= 1;
    const wrong = fill(16, 6);
    const cases = [
      ["a wrong secret", await openInvite(wrong, blob, guestID, ownerID, PROJECT)],
      ["a tampered blob", await openInvite(secret, b64(tampered), guestID, ownerID, PROJECT)],
      ["another project", await openInvite(secret, blob, guestID, ownerID, "ffeeddccbbaa99887766554433221100")],
      ["another owner", await openInvite(secret, blob, guestID, "ffeeddccbbaa99887766554433221100", PROJECT)],
      ["another guest", await openInvite(secret, blob, "ffeeddccbbaa99887766554433221100", ownerID, PROJECT)],
    ];
    eq("seals with the wrong secret or ids open for nobody", cases.map(([, v]) => v).join(), ",,,,");

    // Anti-downgrade and single use: the decisions the page makes, without a browser.
    eq("a shared qr invite still compares", needsCompare({ via: "qr", shared: true }), true);
    eq("an in-person qr invite does not", needsCompare({ via: "qr", shared: false }), false);
    eq("a shared vouch invite compares", needsCompare({ via: "vouch", shared: true }), true);
    eq("an in-person vouch invite does not", needsCompare({ via: "vouch", shared: false }), false);
    eq("a code invite always compares", needsCompare({ via: "code", shared: false }), true);
    eq("a second board on a code compares", needsCompare({ via: "qr", shared: false, twice: true }), true);
    eq("a same-name different key compares", needsCompare({ via: "qr", shared: false, sameName: true }), true);
    eq("the first board on a code is the first", spentDecision({ vouch: false, shared: false, via: "code", exactReplay: false, first: true, twice: false }), "first");
    eq("a second board on a spent code is spent", spentDecision({ vouch: false, shared: false, via: "code", exactReplay: false, first: false, twice: false }), "spend");
    eq("…and one already flagged is only flagged", spentDecision({ vouch: false, shared: false, via: "code", exactReplay: false, first: false, twice: true }), "flag");
    eq("an exact replay is ignored", spentDecision({ vouch: false, shared: false, via: "code", exactReplay: true, first: false, twice: false }), "ignore");
    eq("several owners may vouch on one code", spentDecision({ vouch: true, shared: false, via: "vouch", exactReplay: false, first: false, twice: false }), "vouch");
    eq("a shared vouch code is compared, and a second one is flagged", [needsCompare({ via: "vouch", shared: true }), spentDecision({ vouch: true, shared: true, via: "vouch", exactReplay: false, first: false, twice: false })].join(), "true,spend");

    // Still true from v1: the wire limits and the paths a board may ask for.
    const body = "é\"\\\x01😀".repeat(5000) + "end";
    const rawFr = pieces({ t: "req", id: 3, method: "POST", path: "/api/p/demo/chat" }, body);
    const fr = rawFr.map(s => JSON.parse(s));
    eq("pieces: joined back whole", fr.map(f => f.body).join(""), body);
    eq("pieces: every frame fits MAX_FRAME", rawFr.every(s => enc.encode(s).length <= MAX_FRAME), true);
    const bigBody = "A".repeat(250000);
    const bigRaw = pieces({ t: "req", id: 4, method: "POST", path: "/api/p/demo/chat" }, bigBody);
    eq("pieces: large base64/ASCII body joins back whole", bigRaw.map(s => JSON.parse(s).body).join(""), bigBody);
    eq("pieces: large body frames fit MAX_FRAME", bigRaw.every(s => enc.encode(s).length <= MAX_FRAME), true);
    eq("safeDownloadName strips paths and control chars", safeDownloadName("../../a\\b\x00\u202ec.png"), "bc.png");
    eq("safeDownloadName falls back on dots", safeDownloadName(".."), "attachment");
    const ok = [["GET", "/"], ["GET", "/api/p/demo/state"], ["GET", "/api/p/demo/changes/card-one"],
      ["GET", "/api/p/demo/chat/card-one/files/0123456789abcdef01234567/b64"],
      ["GET", "/api/p/demo/chat/_project/files/0123456789abcdef01234567/b64"],
      ["POST", "/api/p/demo/notes"], ["DELETE", "/api/p/demo/notes/abc"],
      ["POST", "/api/p/demo/kickoff"], ["POST", "/api/p/demo/owner/challenge"],
      ["POST", "/api/p/demo/owner/stepup"], ["POST", "/api/p/demo/owner/enroll"]];
    const no = [["GET", "/api/p/other/state"], ["GET", "/api/p/demo/changes"], ["GET", "/api/p/demo/guests"],
      ["GET", "/api/p/demo/chat/card-one/files/0123456789abcdef01234567"],
      ["GET", "/api/p/demo/chat/card-one/files/0123456789abcdef01234567/download"],
      ["POST", "/api/p/demo/chat/card-one/files/0123456789abcdef01234567/b64"],
      ["PUT", "/api/p/demo/notes"], ["POST", "/api/p/demo/owner/leases"], ["DELETE", "/api/p/demo/chat/x"]];
    eq("paths allowed for demo", ok.every(([m, p]) => allowed("demo", m, p)), true);
    eq("paths refused", no.filter(([m, p]) => allowed("demo", m, p)).map(x => x.join(" ")).join(", "), "");
    eq("base64: URL-safe refused", (() => { try { unb64("-_-_"); return "taken"; } catch { return "refused"; } })(), "refused");
    eq("base64: a second spelling refused", (() => { try { unb64("AB=="); return "taken"; } catch { return "refused"; } })(), "refused");
    eq("an SDP fingerprint, read and uppercased", sdpFingerprint("v=0\r\na=fingerprint:SHA-256 " + GFP.slice(8).toLowerCase() + "\r\n"), GFP);
    eq("labels: 40 characters fit, 41 don't, no control characters", [validLabel("x".repeat(40)), validLabel("x".repeat(41)), validLabel("a\nb"), validLabel("")].join(), "true,false,false,false");

    // Multi-host directory, redaction, N=3 LRU channel pool, 5m idle TTL & switchServer validation (2.6.0).
    {
      const srvA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", srvB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
      const pidAll = "11111111111111111111111111111111", pidLease = "22222222222222222222222222222222", pidGuest = "33333333333333333333333333333333";
      const secretOwnerKeyA = "SECRET_OWNER_KEY_A_BASE64_NEVER_LEAK";
      const secretOwnerKeyB = "SECRET_OWNER_KEY_B_BASE64_NEVER_LEAK";
      const acc = {
        [srvA + "/" + pidAll]: { ownerID: srvA, projectID: pidAll, owner: "Lab Box", project: "All boards", all: true, accessTier: "all_lease" },
        [srvB + "/" + pidLease]: { ownerID: srvB, projectID: pidLease, owner: "Alice", project: "shared-infra", all: false, accessTier: "board_lease" },
        [srvB + "/" + pidGuest]: { ownerID: srvB, projectID: pidGuest, owner: "Alice", project: "demo", all: false, accessTier: "guest" },
      };
      const pins = [
        { ownerID: srvA, ownerName: "Lab Box", key: secretOwnerKeyA },
        { ownerID: srvB, ownerName: "Alice", key: secretOwnerKeyB },
      ];
      const disc = new Map([[srvA, ["gpu-cluster", "evals"]]]);
      const dir = syncDirectoryFromState(null, { accepted: acc, pins, boardsMap: new Map(), discovered: disc, rendezvousUrl: "https://dash.bashboard.org", now: 1700000000000 });
      eq("directory sync: 2 servers and 4 boards", [dir.servers.length, dir.boards.length].join(), "2,4");
      eq("directory sync: server A has_all_lease", dir.servers.find(s => s.owner_id === srvA).has_all_lease, true);
      eq("directory sync: server B has_all_lease false", dir.servers.find(s => s.owner_id === srvB).has_all_lease, false);

      // Carry forward discovered all_lease boards when cold (empty discovered map).
      const dirCold = syncDirectoryFromState(dir, { accepted: acc, pins, boardsMap: new Map(), discovered: new Map(), rendezvousUrl: "https://dash.bashboard.org", now: 1700000001000 });
      eq("directory sync: carries forward all_lease boards while cold", dirCold.boards.filter(b => b.owner_id === srvA).length, 2);

      // Redaction: owner_key, rendezvous_url, all_project_id must NEVER appear in DASH_LOADER.plane() snapshot.
      const pool = new ChannelPool(3, 300000);
      pool.admit(srvA + "/" + pidAll, srvA + "/" + pidAll, 1000);
      const snap = redactPlaneDirectory(dir, { boardsMap: new Map(), pool, activeBoard: { ownerID: srvA, projectID: pidAll, all: true, pageProject: "gpu-cluster", path: "/p/gpu-cluster" } });
      const snapStr = JSON.stringify(snap);
      eq("plane redaction: no owner_key leaked", snapStr.includes(secretOwnerKeyA) || snapStr.includes(secretOwnerKeyB) || snapStr.includes("owner_key"), false);
      eq("plane redaction: no rendezvous_url or all_project_id leaked", snapStr.includes("rendezvous_url") || snapStr.includes("all_project_id") || snapStr.includes(pidAll), false);
      eq("plane redaction: server B tier is mixed (board_lease + guest)", snap.servers.find(s => s.owner_id === srvB).access_tier, "mixed");

      // N=3 LRU channel pool eviction and 5m idle TTL.
      const p = new ChannelPool(3, 300000);
      eq("pool admit k1..k3 no eviction", [p.admit("k1", "k1", 100).length, p.admit("k2", "k2", 200).length, p.admit("k3", "k3", 300).length].join(), "0,0,0");
      p.touch("k1", 400); // now LRU order is k2, k3, k1
      eq("pool admit k4 evicts LRU k2", p.admit("k4", "k4", 500).join(), "k2");
      eq("pool size capped at 3", p.size, 3);
      eq("pool idle TTL <5m expires none", p.pruneIdle("k4", 300 + 299999).length, 0);
      eq("pool idle TTL >=5m expires non-active k3,k1 but keeps active k4", p.pruneIdle("k4", 400 + 300000).sort().join(), "k1,k3");
      eq("pool keeps active channel k4", p.has("k4") && p.size === 1, true);

      // switchServer target validation.
      eq("switchServer: valid all-boards root", validateSwitchTarget(dir, acc, new Map(), srvA, "/").ok, true);
      eq("switchServer: valid all-boards /p/gpu-cluster", validateSwitchTarget(dir, acc, new Map(), srvA, "/p/gpu-cluster").path, "/p/gpu-cluster");
      eq("switchServer: valid per-board by project name", validateSwitchTarget(dir, acc, new Map(), srvB, "shared-infra").projectID, pidLease);
      eq("switchServer: valid guest by project_id", validateSwitchTarget(dir, acc, new Map(), srvB, pidGuest).projectID, pidGuest);
      const badSwitches = [
        ["unknown owner", validateSwitchTarget(dir, acc, new Map(), "cccccccccccccccccccccccccccccccc", "/")],
        ["non-hex owner", validateSwitchTarget(dir, acc, new Map(), "not-hex", "/")],
        ["root on non-all server", validateSwitchTarget(dir, acc, new Map(), srvB, "/")],
        ["javascript scheme", validateSwitchTarget(dir, acc, new Map(), srvA, "javascript:alert(1)")],
        ["https url", validateSwitchTarget(dir, acc, new Map(), srvA, "https://evil.example/p/x")],
        ["path traversal", validateSwitchTarget(dir, acc, new Map(), srvA, "/p/../secret")],
        ["query string", validateSwitchTarget(dir, acc, new Map(), srvA, "/p/gpu-cluster?x=1")],
        ["unknown board on non-all server", validateSwitchTarget(dir, acc, new Map(), srvB, "nonexistent")],
      ];
      eq("switchServer: all invalid targets rejected", badSwitches.every(([, r]) => !r.ok), true);

      // allowedAll vs allowed for /api/plane/...
      eq("allowedAll allows /api/plane", allowedAll("GET", "/api/plane") && allowedAll("POST", "/api/plane/drafts/abc/approve") && allowedAll("DELETE", "/api/plane/drafts/abc"), true);
      eq("allowed refuses /api/plane", allowed("demo", "GET", "/api/plane") || allowed("demo", "POST", "/api/plane/drafts/abc/approve"), false);
    }

    // A P-256 signature for the Go side to verify (ECDSA is randomized: verification, not bytes).
    const p256D = "15057147042858407fc7b7f107f0446650644e08fec1b80495580cd858d86f40";
    const p256Pub = unb64(P256);
    const p256 = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256",
      d: b64url(Uint8Array.from(p256D.match(/../g), x => parseInt(x, 16))),
      x: b64url(p256Pub.slice(1, 33)), y: b64url(p256Pub.slice(33)) }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const pmsg = "bashboard-p256-check-v3", psig = await sign({ alg: "p256", priv: p256 }, pmsg);
    eq("P-256: a 65-byte key and a 64-byte signature", [unb64(P256).length, unb64(psig).length].join(), "65,64");
    window.P256 = { key: P256, sig: psig, msg: pmsg };
    document.getElementById("p256").value = JSON.stringify(window.P256);
    document.getElementById("p256").textContent = JSON.stringify(window.P256);
  } catch (e) { li(false, "the test itself", String(e && e.stack || e)); }
  const bad = results.filter(r => !r.ok).length;
  document.getElementById("summary").textContent = bad ? `${bad} of ${results.length} failed` : `all ${results.length} passed`;
  window.RESULTS = results;
})();
