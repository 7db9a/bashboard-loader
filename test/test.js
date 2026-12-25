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
    for (const [a, code, fp] of [
      ["", "774984615109", "3475 0f98 bd59 fcfc 946d a45a aabe 933b"],
      ["ed25519", "774984615109", "3475 0f98 bd59 fcfc 946d a45a aabe 933b"],
      ["slh-dsa-sha2-128f", "711487329161", "135f 2a4d 2ce5 39ed bfce ce23 4ab2 2113"],
    ]) {
      eq("algorithm-bound safety code " + a, await safetyCode(OWNER, "ed25519", GUEST, a), code);
      eq("algorithm-bound fingerprint " + a, await ownerFingerprint(OWNER, a), fp);
    }
    for (const a of ["future", "constructor", null]) {
      let rejected = 0;
      try { await safetyCode(OWNER, "ed25519", GUEST, a); } catch { rejected++; }
      try { await ownerFingerprint(OWNER, a); } catch { rejected++; }
      eq("unknown owner algorithm rejected " + a, rejected, 2);
    }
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
      const planeRemoteActions = [
        "/api/plane/servers/lab/all/manager",
        "/api/plane/boards/demo/manager",
        "/api/plane/boards/demo/kickoff",
        "/api/plane/boards/demo/land",
        "/api/plane/boards/demo/pause",
        "/api/plane/boards/demo/continue",
        "/api/plane/boards/demo/skip",
      ];
      eq("allowedAll allows all 7 remote plane owner action POST routes", planeRemoteActions.every(p => allowedAll("POST", p)), true);
      eq("allowedAll refuses GET/DELETE on remote plane owner action routes", planeRemoteActions.every(p => !allowedAll("GET", p) && !allowedAll("DELETE", p)), true);
      eq("allowedAll refuses non-allowlisted plane mutations",
        !allowedAll("POST", "/api/plane/servers/lab/all/kickoff") && !allowedAll("POST", "/api/plane/boards/demo/merge")
        && !allowedAll("POST", "/api/plane/boards/demo/lander") && !allowedAll("POST", "/api/plane/code"), true);
      eq("allowed (per-board) refuses all 7 remote plane owner action POST routes", planeRemoteActions.every(p => !allowed("demo", "POST", p)), true);

      // 3.4.1: Remote Plane attachment b64 GET routes in allowedAll() only.
      const planeB64Routes = [
        "/api/plane/servers/lab/all/chat/files/att123/b64",
        "/api/plane/boards/demo/chat/_project/files/att123/b64",
        "/api/plane/boards/demo/chat/card-1/files/att123/b64",
      ];
      eq("3.4.1 allowedAll allows remote plane attachment b64 GET routes",
        planeB64Routes.every(p => allowedAll("GET", p)), true);
      eq("3.4.1 allowedAll refuses POST/DELETE on remote plane attachment b64 routes",
        planeB64Routes.every(p => !allowedAll("POST", p) && !allowedAll("DELETE", p)), true);
      const planeB64Bad = [
        "/api/plane/servers/lab/all/chat/files/../b64",
        "/api/plane/servers/../all/chat/files/att123/b64",
        "/api/plane/boards/demo/chat/../files/att123/b64",
        "/api/plane/servers/lab.bad/all/chat/files/att123/b64",
        "/api/plane/boards/demo/chat/card.1/files/att123/b64",
        `/api/plane/boards/demo/chat/_project/files/${"a".repeat(65)}/b64`,
        "/api/plane/servers/lab/all/chat/files/att%20123/b64",
        "/api/plane/servers/lab/all/chat/files/att123/b64?x=1",
        "/api/plane/boards/demo/chat/_project/files/att123/b64?x=1",
        "/api/plane/boards/demo/chat/_project/files/att123/b64#frag",
        "/api/plane/servers//lab/all/chat/files/att123/b64",
        "/api/plane/boards/demo/chat//files/att123/b64",
        "/api/plane/servers/lab/all/chat/files/att123",
        "/api/plane/servers/lab/all/chat/files/att123/download",
        "/api/plane/boards/demo/chat/_project/files/att123/raw",
        "/api/plane/boards/demo/chat/_project/files/att123/b64/extra",
      ];
      eq("3.4.1 allowedAll refuses traversal/bad-segment/query/double-slash/wrong-suffix remote plane b64 variants",
        planeB64Bad.every(p => !allowedAll("GET", p)), true);
      eq("3.4.1 single-board allowed() refuses remote plane attachment b64 routes",
        planeB64Routes.every(p => !allowed("demo", "GET", p) && !allowed("demo", "POST", p) && !allowed("demo", "DELETE", p)), true);

      // F2: All-boards Trajectory GET routes allowed in allowedAll(), refused for mutations and single-board allowed().
      const trajectoryGetRoutes = [
        "/api/all/trajectory",
        "/api/all/trajectory/episodes/demo/card-one",
        "/api/p/demo/trajectory",
        "/api/p/demo/trajectory/episodes/card-one",
        "/api/plane/servers/lab/trajectory",
        "/api/plane/servers/lab/trajectory/episodes/demo/card-one",
      ];
      eq("allowedAll allows all 6 Trajectory GET routes", trajectoryGetRoutes.every(p => allowedAll("GET", p)), true);
      eq("allowedAll refuses POST/DELETE on Trajectory GET routes", trajectoryGetRoutes.every(p => !allowedAll("POST", p) && !allowedAll("DELETE", p)), true);
      eq("allowed (per-board) refuses /api/all/trajectory and /api/plane/servers/*/trajectory",
        !allowed("demo", "GET", "/api/all/trajectory")
        && !allowed("demo", "GET", "/api/all/trajectory/episodes/demo/card-one")
        && !allowed("demo", "GET", "/api/plane/servers/lab/trajectory")
        && !allowed("demo", "GET", "/api/plane/servers/lab/trajectory/episodes/demo/card-one"), true);

      // Remote owner terminal allowlists & WebSocket path validation.
      eq("allowed/allowedAll allow vendored xterm assets and refuse arbitrary static paths",
        allowed("demo", "GET", "/static/xterm/xterm.js") && allowed("demo", "GET", "/static/xterm/xterm.css")
        && allowed("demo", "GET", "/static/xterm/addon-fit.js") && allowedAll("GET", "/static/xterm/xterm.js")
        && !allowed("demo", "GET", "/static/xterm/other.js") && !allowedAll("GET", "/static/other.js"), true);
      eq("allowed allows own-project terminal ticket/history and refuses cross-project or General",
        allowed("demo", "POST", "/api/p/demo/terminal/demo-manager/ticket")
        && allowed("demo", "GET", "/api/p/demo/terminal/demo-manager/history")
        && !allowed("demo", "POST", "/api/p/other/terminal/other-manager/ticket")
        && !allowed("demo", "POST", "/api/all/terminal/_bashboard-manager/ticket")
        && !allowed("demo", "POST", "/api/all/owner/terminal"), true);
      eq("allowedAll allows board & General terminal ticket/history and refuses local-only POST /api/all/owner/terminal",
        allowedAll("POST", "/api/all/terminal/_bashboard-manager/ticket")
        && allowedAll("GET", "/api/all/terminal/_bashboard-manager/history")
        && allowedAll("GET", "/api/all/owner/terminal")
        && !allowedAll("POST", "/api/all/owner/terminal")
        && allowedAll("POST", "/api/p/demo/terminal/demo-manager/ticket")
        && allowedAll("GET", "/api/p/demo/terminal/demo-manager/history"), true);
      const tok = "abcdefghijklmnop12345678";
      eq("allowedTermWS validates scoped paths and query params",
        allowedTermWS(false, "demo", `/api/p/demo/terminal/demo-manager/ws?ticket=${tok}&cols=80&rows=24`)
        && !allowedTermWS(false, "demo", `/api/p/other/terminal/other-manager/ws?ticket=${tok}`)
        && !allowedTermWS(false, "demo", `/api/all/terminal/_bashboard-manager/ws?ticket=${tok}`)
        && allowedTermWS(true, "", `/api/all/terminal/_bashboard-manager/ws?ticket=${tok}&cols=120&rows=40`)
        && allowedTermWS(true, "", `/api/p/demo/terminal/demo-manager/ws?ticket=${tok}`)
        && !allowedTermWS(true, "", `/api/p/demo/terminal/demo-manager/ws?ticket=${tok}&extra=1`)
        && !allowedTermWS(true, "", `/api/p/demo/terminal/demo-manager/ws?ticket=short`), true);
    }

    // Unified FSR-v4 Mode 1 KAT parity (matches link/proto/testdata/unified-fsr-v4-kat.json byte-for-byte).
    {
      const utf8Dec = new TextDecoder();
      const unhex = s => Uint8Array.from(s.match(/../g), x => parseInt(x, 16));
      const S4 = unhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
      const S4New = unhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
      const S4Vouch = unhex("505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f");
      const cid = v4ChannelID(ownerID, guestID);
      eq("v4: channel_id", cid, ownerID + "\n" + guestID);
      eq("v4: lp16(channel_id)", hex(lp16(enc.encode(cid))), "004133363761663734336263346137666461306334316162333238646532643066380a3761636265643038353334373237323436616565653531623933366166636333");

      // v4 QR fragments (0x11, 0x12, 0x13) and 32-byte vouch QR (0x14).
      const qr11 = parseFragmentInvite("#EQARIjNEVWZ3iJmqu8zd7v8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uL4qI4910CfGV_VLbLTy6XXLKZwm_HZQSG_N0iAG0D29c");
      const qr12 = parseFragmentInvite("#EgARIjNEVWZ3iJmqu8zd7v8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uL4qI4910CfGV_VLbLTy6XXLKZwm_HZQSG_N0iAG0D29c");
      const qr13 = parseFragmentInvite("#EwARIjNEVWZ3iJmqu8zd7v-goaKjpKWmp6ipqqusra6vsLGys7S1tre4ubq7vL2-v4qI4910CfGV_VLbLTy6XXLKZwm_HZQSG_N0iAG0D29c");
      eq("v4: 0x11 in-person QR parses", [qr11.v, qr11.type, qr11.projectID, hex(unb64(qr11.secret)), qr11.ownerKey].join("|"),
        [4, "qr", PROJECT, hex(S4), OWNER].join("|"));
      eq("v4: 0x12 link QR parses", [qr12.v, qr12.type, qr12.projectID, hex(unb64(qr12.secret)), qr12.ownerKey].join("|"),
        [4, "link", PROJECT, hex(S4), OWNER].join("|"));
      eq("v4: 0x13 reseed QR parses", [qr13.v, qr13.type, qr13.projectID, hex(unb64(qr13.secret)), qr13.ownerKey].join("|"),
        [4, "reseed", PROJECT, hex(S4New), OWNER].join("|"));
      const vouchPayload = packVouchQRV4({ alg: "ed25519", key: GUEST, secret: S4Vouch, label: "Tablet" });
      eq("v4: 0x14 vouch QR packs to KAT", vouchPayload, "FAFQUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub4E5dw6ofRdfVqNUZsNMfszLjYqRtO43ol32D1uPybOUBlRhYmxldA");
      const vouchParsed = await parseVouchQRV4("https://loader.bashboard.org/#" + vouchPayload);
      eq("v4: 0x14 vouch QR parses back", [vouchParsed.alg, vouchParsed.key, vouchParsed.deviceID, hex(vouchParsed.secret), vouchParsed.label].join("|"),
        ["ed25519", GUEST, guestID, hex(S4Vouch), "Tablet"].join("|"));
      const vouchFrag = parseFragmentInvite("#" + vouchPayload);
      eq("v4: 0x14 fragment detected as vouch", vouchFrag.v === 4 && vouchFrag.type === "vouch" && vouchFrag.tag === 0x14, true);

      // Root derivations from S.
      eq("v4: invite_id", await v4InviteID(S4), "f9ca3d770bf449dd422d1f37d0d2b49c");
      eq("v4: K_claim", hex(await v4DeriveClaimKey(S4)), "dbd6a9f6e0db8305504bf4645db90bd2a3ade1c570becf6e7ea451abba3ac3d9");
      eq("v4: K_invite_seal", hex(await v4DeriveInviteSealKey(S4)), "64f3cceffc044cc03436d957602631f7506c44c3d7b3aa799882ce4ede567cca");
      const ck0 = await v4DeriveCK0(S4, cid);
      eq("v4: CK_0", hex(ck0), "08bb83c2ab0522830ee51c90e5c0431fea1dd3992e27780151c4cc2b34ea1aaf");

      // v4 invite seal roundtrip & tamper rejection.
      const v4Blob = await sealInviteV4(S4, { guestID, ownerID, ownerKey: OWNER, ownerName: "David", projectID: PROJECT, projectName: "Kitchen", nonce: b64(inviteNonce), via: "qr" }, gcmNonce);
      const v4Open = await openInviteV4(S4, v4Blob, guestID, ownerID, PROJECT);
      eq("v4: invite seal opens", v4Open && v4Open.v === 4 && v4Open.via === "qr" && v4Open.project_name === "Kitchen", true);
      eq("v4: invite seal rejects wrong secret", await openInviteV4(S4New, v4Blob, guestID, ownerID, PROJECT), null);

      // Transcript hash & Channel roots (epoch 0, gen 0).
      const th = await v4TranscriptHash(cid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0);
      eq("v4: transcript_hash", hex(th), "811adcb91b0230292b94a7c894cd4440cc123623d53e1cfe0df13aaedf7cca5d");
      const roots = await v4DeriveChannelRoots(ck0, th);
      eq("v4: PRK_ch", hex(roots.prk), "2f353d2974c8e1c12c3c751d1a27393d29ae603a821832ee6879b6f07d9c47c1");
      eq("v4: TK_o2g(0)", hex(roots.tkO2G), "ad535169e82bad486591f5444fcb2124fab941d978196da9f3c04bccbae7e227");
      eq("v4: TK_g2o(0)", hex(roots.tkG2O), "5d8ac154c19592e06bf27d4b94679c7fd3091bcbcd821b96c10148aef0f9ec28");
      eq("v4: K_o2g(0)", hex(roots.kO2G), "67436c2de229ca3791fd2366e37965be14198f9afd8918fa5e441b11e2211875");
      eq("v4: K_g2o(0)", hex(roots.kG2O), "fb8f16547738f2a301cc42061506f9ff6073f36f4c6a19b4e0bccdbd5938e3f7");

      // Owner <-> Guest cipher KAT wire frames (epoch 0, gen 0).
      const ownerCh = await V4ChannelCipher.create("owner", cid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, ck0);
      const guestCh = await V4ChannelCipher.create("guest", cid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, ck0);
      const wO2G0 = await ownerCh.send.seal(0, enc.encode('{"t":"bind","key":"' + OWNER + '"}'));
      const wO2G1 = await ownerCh.send.seal(0, enc.encode('{"t":"ready","device":"' + shortID(guestID) + '"}'));
      const wG2O0 = await guestCh.send.seal(0, enc.encode('{"t":"bind","id":"' + guestID + '","label":"Phone"}'));
      eq("v4: wire o2g seq0 matches KAT", hex(wO2G0), "0400000000000000000000000000498ce2e347e5eed078cfdc2c36ff8f028acb8ae75374ad0cd49d2439a688861d6281de8dab4fd4093e7508b53b18075552d747bfd9245d51615a42dfe7d67dfb7bacff422adb2ccd9cc93bc942b2ae3912");
      eq("v4: wire o2g seq1 matches KAT", hex(wO2G1), "0400000000000000000000000001c77e329ce86716ab762e7fe296889a9d154a9111fb285736027a31aaf30d914005b6436f1c21d454f85d20dd3a4b49e65838b9d4cee7021fbb");
      eq("v4: wire g2o seq0 matches KAT", hex(wG2O0), "0400000000000000000000000000b0ae4f17db2b1b752c67c58d99476c50373b1429f9f2d143896025730621753eef15477eae1c61a51588702aedd7bbac6a8ddab53133bd2200d7bb3fec24d12b11cfb70e97a81cc247c8acbffbe0c3bd9a99e19e");
      eq("v4: guest decrypts o2g seq0", utf8Dec.decode((await guestCh.recv.open(wO2G0)).plaintext), '{"t":"bind","key":"' + OWNER + '"}');
      eq("v4: guest decrypts o2g seq1", utf8Dec.decode((await guestCh.recv.open(wO2G1)).plaintext), '{"t":"ready","device":"' + shortID(guestID) + '"}');
      eq("v4: owner decrypts g2o seq0", utf8Dec.decode((await ownerCh.recv.open(wG2O0)).plaintext), '{"t":"bind","id":"' + guestID + '","label":"Phone"}');

      // Layer A RAM-only traffic rekey (gen 0 -> gen 1).
      await ownerCh.send.rekey(); await guestCh.recv.rekey();
      await guestCh.send.rekey(); await ownerCh.recv.rekey();
      eq("v4: Layer A TK_o2g(1)", hex(ownerCh.send.tk), "2c969d2f9fdfa8d612019b32f74d9e60da9304869bc6b029cd77812abf61e7af");
      eq("v4: Layer A K_o2g(1)", hex(ownerCh.send.keyBytes), "3da61bf945fdcd2bddb7d98c19c1589a533b64968e5dd0fc15ca470e35637027");
      eq("v4: Layer A TK_g2o(1)", hex(guestCh.send.tk), "f7441aa2bd3b79be40aab7b30bbb390aee84d404c9e6af558eda57067eb38191");
      eq("v4: Layer A K_g2o(1)", hex(guestCh.send.keyBytes), "c42209e4f11d3c020c80dc2da1428cf009b5d586f912970499241d8150d8e58a");
      const wO2GGen1 = await ownerCh.send.seal(0, enc.encode('{"t":"res","id":1,"status":200}'));
      eq("v4: Layer A wire gen1 seq0 matches KAT", hex(wO2GGen1), "0400000000010000000000000000a7ec6f43a0fae9449233b57145700153fddb11de19164b3126c2d064c830edb853c480e1362a1601430686186cf535");
      eq("v4: Layer A guest decrypts gen1 seq0", utf8Dec.decode((await guestCh.recv.open(wO2GGen1)).plaintext), '{"t":"res","id":1,"status":200}');

      // Layer B persistent checkpoint (epoch 0 -> epoch 1) + Seam 3 implicit commit promotion (Finding F5 safe).
      const ck1 = await v4DeriveNextEpochCK(ck0, cid, 1);
      const kConf1 = await v4DeriveConfirmKey(ck1, cid, 1);
      const proofP1 = await v4ComputeRatchetProofP(kConf1, th, 1);
      const proofO1 = await v4ComputeRatchetProofO(kConf1, th, 1, proofP1);
      eq("v4: Layer B CK_1", hex(ck1), "fe272ef33cabee9c74982766f2c832c60b7a18d69bd306633ee9b141a0feaf09");
      eq("v4: Layer B K_confirm_1", hex(kConf1), "9d61b13cd63b1912de2eb97fa8c5108a092c5ad1a97bcb8b313f21e37fb00b97");
      eq("v4: Layer B proof_P_1", hex(proofP1), "2cb63546d60cd9f073dfc6cd98c6ab5db6e9c532fe75efd64f68150a73deac0f");
      eq("v4: Layer B proof_O_1", hex(proofO1), "45c5ea3f60da6299046ecc3585f7292f4c49187b0ce1c26c2279895befd4272b");
      await ownerCh.send.mixEpoch(1, ck1);
      await guestCh.send.mixEpoch(1, ck1);
      eq("v4: Layer B TK_o2g(2)", hex(ownerCh.send.tk), "832f0b16a81471e4ab0807775c268d2d0a52673df93cbb5697994981b68dad1e");
      eq("v4: Layer B K_o2g(2)", hex(ownerCh.send.keyBytes), "3096d037c880ce18b22798a126853c937e81c6360bc61fd4d6e17b7ac44d7acd");
      eq("v4: Layer B TK_g2o(2)", hex(guestCh.send.tk), "57c7a745ab26f03492165b3d1aa29bcc0782b44627f407e4919981b262275052");
      eq("v4: Layer B K_g2o(2)", hex(guestCh.send.keyBytes), "e9866754dc5290d4c9084c209633bd54fdf8ea41ddbf23e94d4674e425ddbac0");
      const wO2GEp1 = await ownerCh.send.seal(0, enc.encode('{"t":"res","id":2,"status":200}'));
      eq("v4: Layer B wire epoch1 gen2 seq0 matches KAT", hex(wO2GEp1), "0400000000020000000000000000869a0369004b4ead4a6933015ae2caae5835dcd4cbb28241a5ba289f73e01900cd8a66fbe61f9276f0328a5a5b08e0");

      // Seam 3 implicit commit: tampered candidate MUST fail without mutating guestCh.recv; valid candidate promotes cleanly!
      const badEp1 = new Uint8Array(wO2GEp1); badEp1[badEp1.length - 1] ^= 0xff;
      const candBad = await guestCh.recv.cloneAndMixEpoch(1, ck1);
      let badCandFailed = false;
      try { await candBad.open(badEp1); } catch { badCandFailed = true; candBad.poison(); }
      eq("v4: Seam 3 tampered implicit commit fails without mutating recv", badCandFailed && guestCh.recv.epoch === 0 && !guestCh.recv.poisoned, true);
      const candGood = await guestCh.recv.cloneAndMixEpoch(1, ck1);
      const openedEp1 = await candGood.open(wO2GEp1);
      eq("v4: Seam 3 valid implicit commit decrypts and promotes", utf8Dec.decode(openedEp1.plaintext) === '{"t":"res","id":2,"status":200}' && candGood.epoch === 1 && candGood.keyGen === 2 && candGood.seqNo === 1, true);

      // Layer B QR re-seed (epoch 1 -> epoch 2 with S_new).
      const ck2 = await v4DeriveReseedCK(ck1, S4New, cid, 2);
      const kConf2 = await v4DeriveConfirmKey(ck2, cid, 2);
      const proofP2 = await v4ComputeRatchetProofP(kConf2, th, 2);
      const proofO2 = await v4ComputeRatchetProofO(kConf2, th, 2, proofP2);
      eq("v4: QR re-seed CK_2", hex(ck2), "5764deb1c3bdd194cf8f51f58d2a682f053f1bdb57e3e6f7452d7c8fa7ff582b");
      eq("v4: QR re-seed K_confirm_2", hex(kConf2), "2befbfeb51323ff6c574945181a4cadd5077c5de81bf591e56d5691ee388dcb4");
      eq("v4: QR re-seed proof_P_2", hex(proofP2), "f5f67fdea6f00470bda3c8d58032179c57902d6e9969125f63f01f001a634d3b");
      eq("v4: QR re-seed proof_O_2", hex(proofO2), "3816a7df90443b7f1e1ec8c7b826bcdd938760df47e1508dd47c53b32986fcb8");

      // Finding F2: counter overflow & poison-on-error zeroizes keys permanently.
      const f2Ch = await V4ChannelCipher.create("guest", cid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, ck0);
      f2Ch.send.seqNo = V4_SEQ_LIMIT;
      let f2Overflow = false;
      try { await f2Ch.send.seal(0, enc.encode("x")); } catch { f2Overflow = true; }
      eq("v4: Finding F2 seq_no overflow poisons and zeroizes", f2Overflow && f2Ch.send.poisoned && f2Ch.send.tk.every(x => x === 0) && f2Ch.send.keyBytes.every(x => x === 0), true);
      let f2ReplayFailed = false;
      try { await f2Ch.recv.open(wO2G1); } catch { f2ReplayFailed = true; } // expected seq 0, got seq 1
      eq("v4: out-of-order frame poisons recv immediately", f2ReplayFailed && f2Ch.recv.poisoned && f2Ch.recv.tk.every(x => x === 0), true);

      // Fail-closed Seam 1 hello validation & alarm classification.
      eq("v4: Seam 1 valid hello accepted", v4ValidateHello(4, "psk", "psk-v1", ""), true);
      eq("v4: Seam 1 refuses v3, unknown mode/suite, unexpected auth_mode",
        [v4ValidateHello(3, "psk", "psk-v1", ""), v4ValidateHello(4, "kem", "fhqc5-aes-v1", ""),
         v4ValidateHello(4, "psk", "psk-v2", ""), v4ValidateHello(4, "psk", "psk-v1", "sas")].every(v => !v), true);
      eq("v4: loud alarm codes include pq-downgrade, unsupported-pq, no-psk",
        ALARM_CODES.has("pq-downgrade") && ALARM_CODES.has("unsupported-pq") && ALARM_CODES.has("no-psk"), true);

      // Multi-tab IndexedDB v2 CAS store: install, advance, stale CAS abort, reseed, idempotent vouch, cleanup.
      const testOwner = "deadbeefdeadbeefdeadbeefdeadbeef";
      await pskDelete(testOwner);
      const r0 = await pskInstallOrReseed(testOwner, guestID, S4, "qr");
      eq("v4 IDB CAS: fresh install epoch 0", r0.epoch === 0 && !r0.reseeded, true);
      const adv1 = await pskAdvanceEpoch(testOwner, guestID, 0);
      eq("v4 IDB CAS: advance 0 -> 1", adv1.epoch === 1, true);
      let staleFailed = false;
      try { await pskPutCAS(testOwner, 0, { ownerID: testOwner, deviceID: guestID, epoch: 0, ck: b64(ck0) }); }
      catch { staleFailed = true; }
      const afterStale = await pskGet(testOwner);
      eq("v4 IDB CAS: stale epoch 0 write aborted without clobbering epoch 1", staleFailed && afterStale && afterStale.epoch === 1, true);
      const r2 = await pskInstallOrReseed(testOwner, guestID, S4New, "reseed");
      eq("v4 IDB CAS: reseed advances 1 -> 2 (never overwrites with epoch 0)", r2.epoch === 2 && r2.reseeded && r2.authTier === "reseed", true);
      const vRes = await pskInstallVouchCK0(testOwner, guestID, S4Vouch);
      eq("v4 IDB CAS: idempotent vouch does not clobber existing PSK", vRes.existed && vRes.epoch === 2, true);
      await pskDelete(testOwner);

      // Mode 2 writes both stores atomically and never overwrites an occupied slot.
      const id = hex(crypto.getRandomValues(new Uint8Array(16)));
      const pin = { ownerID: id, ownerAlg: "ed25519", key: OWNER, pqMode: "kem", minV: 4 };
      const rec = { ownerID: id, deviceID: guestID, pqMode: "kem", pqSuite: "fhqc5-aes-v1",
        authMode: "sauth", epoch: 0, ck: b64(ck0) };
      try {
        await commitMode2Bind(pin, rec, null);
        let refused = false;
        try { await commitMode2Bind(pin, { ...rec, ck: b64(S4New) }, null); } catch { refused = true; }
        eq("Mode 2 IDB first contact protects existing slot", refused && (await pskGet(id)).ck === rec.ck &&
          (await dbGet("pins", id)).key === OWNER, true);
      } finally { await pskDelete(id); await dbDel("pins", id); }

      // Channel-level Layer B checkpoint, interrupted-checkpoint (F5 + Seam 3 implicit commit),
      // sibling-tab epoch-mismatch -> epoch-stale-retry, and concurrent-sending end() poison tests.
      const savedDev = device;
      device = { id: guestID, alg: "ed25519", key: GUEST, label: "Test" };
      try {
        const chOwner = "cafebabecafebabecafebabecafebabe";
        const chCid = v4ChannelID(chOwner, guestID);
        await pskDelete(chOwner);
        await pskInstallOrReseed(chOwner, guestID, S4, "qr");
        const chCk0 = await v4DeriveCK0(S4, chCid);
        const chTh = await v4TranscriptHash(chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0);
        const makeFakeDC = () => ({ readyState: "open", bufferedAmount: 0, sent: [], send(w) { this.sent.push(new Uint8Array(w)); }, close() { this.readyState = "closed"; } });
        const waitSent = async (dc, n) => { for (let i = 0; i < 100 && dc.sent.length < n; i++) await new Promise(r => setTimeout(r, 10)); };

        // 1) Full Layer B ratchet_prepare -> ratchet_ack -> sendPaused queue -> ratchet_commit -> flush.
        const ownerB = await V4ChannelCipher.create("owner", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, chCk0);
        const guestB = await V4ChannelCipher.create("guest", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, chCk0);
        const fakeBoard = { ownerID: chOwner, projectID: PROJECT, _epochStaleRetried: false, gone() {}, update() {} };
        const ch = new Channel(fakeBoard);
        ch.dc = makeFakeDC(); ch.isV4 = true; ch.bound = true; ch.state = "ready"; ch.pskEpoch = 0; ch.v4 = guestB;
        const prep1 = await ownerB.send.seal(0, enc.encode(JSON.stringify({ t: "ratchet_prepare", epoch: 1 })));
        await ch.frame(prep1);
        await waitSent(ch.dc, 1);
        const staged = await pskGet(chOwner);
        eq("Layer B retains current and pending until commit", staged.epoch === 0 && staged.pending.epoch === 1, true);
        const ack1Obj = JSON.parse(utf8Dec.decode((await ownerB.recv.open(ch.dc.sent[0])).plaintext));
        const chCk1 = await v4DeriveNextEpochCK(chCk0, chCid, 1);
        const chKConf1 = await v4DeriveConfirmKey(chCk1, chCid, 1);
        const chProofP1 = await v4ComputeRatchetProofP(chKConf1, chTh, 1);
        const chProofO1 = await v4ComputeRatchetProofO(chKConf1, chCid === cid ? th : chTh, 1, chProofP1);
        eq("v4 Channel Layer B: ratchet_ack carries valid proof_P and pauses outbound",
          ack1Obj.t === "ratchet_ack" && ack1Obj.epoch === 1 && ack1Obj.proof === b64(chProofP1) && ch.sendPaused === true, true);
        // Queue outbound request while sendPaused === true; must NOT emit before ratchet_commit.
        const req1P = ch.request("GET", "/api/p/demo/state");
        await new Promise(r => setTimeout(r, 20));
        eq("v4 Channel Layer B: outbound req held while sendPaused", ch.dc.sent.length === 1, true);
        const commit1 = await ownerB.send.seal(0, enc.encode(JSON.stringify({ t: "ratchet_commit", epoch: 1, proof: b64(chProofO1) })));
        await ownerB.send.mixEpoch(1, chCk1);
        await ownerB.recv.mixEpoch(1, chCk1);
        await ch.frame(commit1);
        await waitSent(ch.dc, 2);
        const confirmed = await pskGet(chOwner);
        eq("Layer B retires old key after commit", confirmed.epoch === 1 && !confirmed.pending, true);
        const req1Obj = JSON.parse(utf8Dec.decode((await ownerB.recv.open(ch.dc.sent[1])).plaintext));
        eq("v4 Channel Layer B: ratchet_commit unpauses and flushes req under (epoch 1, gen 1, seq 0)",
          req1Obj.t === "req" && req1Obj.path === "/api/p/demo/state" && ch.sendPaused === false && ch.pskEpoch === 1, true);

        // 2a) Finding F5 negative check (fresh channel): tampered (e+1, g+1, seq=0) frame fails closed
        // (poisons cipher) WITHOUT clearing pendingRatchet or mutating recv.epoch!
        const ownerF5 = await V4ChannelCipher.create("owner", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 1, chCk1);
        const guestF5 = await V4ChannelCipher.create("guest", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 1, chCk1);
        const chF5 = new Channel({ ownerID: chOwner, projectID: PROJECT, _epochStaleRetried: false, gone() {}, update() {} });
        chF5.dc = makeFakeDC(); chF5.isV4 = true; chF5.bound = true; chF5.state = "ready"; chF5.pskEpoch = 1; chF5.v4 = guestF5;
        const chCk2 = await v4DeriveNextEpochCK(chCk1, chCid, 2);
        chF5.pendingRatchet = { epoch: 2, nextCK: new Uint8Array(chCk2), expectedProofO: new Uint8Array(32) };
        await ownerF5.send.mixEpoch(2, chCk2);
        const f5Wire = await ownerF5.send.seal(0, enc.encode(JSON.stringify({ t: "res", id: 99, status: 200, body: "{}" })));
        const badF5Wire = new Uint8Array(f5Wire); badF5Wire[badF5Wire.length - 1] ^= 0xff;
        let badImplThrew = false;
        try { await chF5.decryptV4Inbound(badF5Wire); } catch { badImplThrew = true; }
        eq("v4 Channel F5: tampered implicit-commit frame fails closed without clearing pendingRatchet or mutating epoch",
          badImplThrew && chF5.pendingRatchet !== null && chF5.v4.recv.epoch === 1 && chF5.v4.recv.poisoned === true, true);
        chF5.end("closed");
        ownerF5.poison();

        // 2b) Interrupted checkpoint (dropped ratchet_commit): valid authenticated (e+1, g+1, seq=0) frame
        // promotes implicitly via Channel.decryptV4Inbound(), unpauses, resolves req1P, and flushes queued req2!
        const prep2 = await ownerB.send.seal(0, enc.encode(JSON.stringify({ t: "ratchet_prepare", epoch: 2 })));
        await ch.frame(prep2);
        await waitSent(ch.dc, 3);
        const ack2Obj = JSON.parse(utf8Dec.decode((await ownerB.recv.open(ch.dc.sent[2])).plaintext));
        const chKConf2 = await v4DeriveConfirmKey(chCk2, chCid, 2);
        const chProofP2 = await v4ComputeRatchetProofP(chKConf2, chTh, 2);
        eq("v4 Channel Seam 3: epoch 2 ratchet_ack valid and paused",
          ack2Obj.t === "ratchet_ack" && ack2Obj.epoch === 2 && ack2Obj.proof === b64(chProofP2) && ch.sendPaused === true, true);
        // Queue another outbound req while paused.
        const req2P = ch.request("GET", "/api/p/demo/notes");
        await new Promise(r => setTimeout(r, 20));
        eq("v4 Channel Seam 3: second req held while paused", ch.dc.sent.length === 3, true);
        // Drop ratchet_commit! Owner mixes epoch 2 and sends res for req1 directly under (epoch 2, gen 2, seq 0).
        await ownerB.send.mixEpoch(2, chCk2);
        await ownerB.recv.mixEpoch(2, chCk2);
        const res1Wire = await ownerB.send.seal(0, enc.encode(JSON.stringify({ t: "res", id: req1Obj.id, status: 200, type: "application/json", body: '{"ok":true}' })));
        await ch.frame(res1Wire);
        const res1 = await req1P;
        await waitSent(ch.dc, 4);
        const req2Obj = JSON.parse(utf8Dec.decode((await ownerB.recv.open(ch.dc.sent[3])).plaintext));
        eq("v4 Channel Seam 3: valid implicit commit promotes, resolves req1, and flushes queued req2 at epoch 2",
          res1.status === 200 && ch.pendingRatchet === null && ch.sendPaused === false && ch.pskEpoch === 2 &&
          req2Obj.t === "req" && req2Obj.path === "/api/p/demo/notes", true);
        req2P.catch(() => {});
        ch.end("closed");
        ownerB.poison();

        // 3) Sibling-tab epoch-mismatch in handleRatchetPrepare -> clean epoch-stale-retry!
        await pskAdvanceEpoch(chOwner, guestID, 2); // sibling tab advances IDB 2 -> 3
        const staleBoard = { ownerID: chOwner, projectID: PROJECT, _epochStaleRetried: false, gone() {}, update() {} };
        const chStale = new Channel(staleBoard);
        chStale.dc = makeFakeDC(); chStale.isV4 = true; chStale.bound = true; chStale.state = "ready"; chStale.pskEpoch = 2;
        chStale.v4 = await V4ChannelCipher.create("guest", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 2, chCk2);
        await chStale.handleRatchetPrepare({ t: "ratchet_prepare", epoch: 3 });
        eq("v4 Channel multi-tab: sibling epoch-mismatch recovers via epoch-stale-retry",
          chStale.code === "epoch-stale-retry" && staleBoard._epochStaleRetried === true && chStale.v4.send.poisoned === true, true);

        // 4) Channel.end(code, true) while drainOut() is in-flight (this.sending === true) poisons without concurrent seal!
        const busyBoard = { ownerID: chOwner, projectID: PROJECT, gone() {}, update() {} };
        const chBusy = new Channel(busyBoard);
        chBusy.dc = makeFakeDC(); chBusy.isV4 = true; chBusy.bound = true; chBusy.state = "ready"; chBusy.sending = true;
        chBusy.v4 = await V4ChannelCipher.create("guest", chCid, PROJECT, OFP, GFP, ON, GN, "psk", "psk-v1", 0, chCk0);
        chBusy.end("bad-frame", true);
        await new Promise(r => setTimeout(r, 20));
        eq("v4 Channel end(): concurrent sending skips seal and poisons immediately",
          chBusy.dc.sent.length === 0 && chBusy.v4.send.poisoned === true, true);

        await pskDelete(chOwner);
      } finally { device = savedDev; }
      ownerCh.poison(); guestCh.poison();
    }

    // Loader 3.1.1: multi-tab superseded guard, foreground-only reconnect, Safari sleep/wake recovery,
    // ICE classifier & relay fallback, guarded reload budget, calm 429/503 UX, refreshSession lock,
    // atomic pskMeta swap, and sticky unified shell.
    {
      // 1) Superseded pause: NOT in ALARM_CODES, NOT in AGAIN, in ENDS; handles both in-band error & signaling bye.
      eq("3.1.1 superseded: in ENDS, excluded from AGAIN and ALARM_CODES",
        ENDS.has("superseded") && !AGAIN.has("superseded") && !ALARM_CODES.has("superseded"), true);
      {
        const goneLog = [];
        const bSup = { ownerID: ownerID, projectID: PROJECT, gone(code) { goneLog.push(code); }, update() {} };
        const chInBand = new Channel(bSup);
        chInBand.bound = true; chInBand.state = "ready"; chInBand.dcOpen = true;
        await chInBand.frame(JSON.stringify({ t: "error", code: "superseded", message: "Another tab opened this board." }));
        const chBye = new Channel(bSup);
        chBye.bound = true; chBye.state = "ready"; chBye.dcOpen = true;
        await chBye.signaled({ type: "bye", call: "c1", reason: "superseded" });
        eq("3.1.1 superseded: both in-band error and signaling bye end immediately with 'superseded'",
          goneLog.join(",") === "superseded,superseded" && chInBand.code === "superseded" && chBye.code === "superseded", true);

        // BroadcastChannel tab-lease claim pauses sibling board cleanly without fighting.
        let supCalled = false;
        const fakeKey = "11111111111111111111111111111111/22222222222222222222222222222222";
        const fakeBoard = { key: fakeKey, closed: false, hibernated: false, code: null, markSuperseded() { supCalled = true; this.code = "superseded"; } };
        boards.set(fakeKey, fakeBoard);
        try {
          handleTabLeaseMessage({ t: "claim", tab: TAB_ID, key: fakeKey }); // own tab ignored
          const selfIgnored = !supCalled;
          handleTabLeaseMessage({ t: "claim", tab: "other-tab-id", key: fakeKey });
          eq("3.1.1 tab-lease BroadcastChannel: ignores own tab and pauses on peer claim", selfIgnored && supCalled && fakeBoard.code === "superseded", true);
        } finally {
          boards.delete(fakeKey);
        }
      }

      // 2) Foreground-only Queue.pump() + ±25% jitter + >=5s floor on rate-limited.
      {
        eq("3.1.1 jitterMs stays within ±25% bounds",
          jitterMs(10000, 0.25, () => 0) === 7500 && jitterMs(10000, 0.25, () => 0.5) === 10000 && jitterMs(10000, 0.25, () => 1) === 12500, true);
        const origVisDesc = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState") || Object.getOwnPropertyDescriptor(document, "visibilityState");
        const setVis = v => Object.defineProperty(document, "visibilityState", { configurable: true, get: () => v });
        try {
          setVis("hidden");
          const q = new Queue(2000);
          let attempts = 0;
          const bAuto = { _manual: false, closed: false, hibernated: false, bgPaused: false, async attempt() { attempts++; return "dropped"; }, retrying() {}, stuck() {} };
          q.add(bAuto);
          await new Promise(r => setTimeout(r, 20));
          const deferredWhileHidden = attempts === 0 && q.list.length === 1;
          setVis("visible");
          let ratePause = 0;
          const bRate = { _manual: false, closed: false, hibernated: false, bgPaused: false, _lastRetryAfter: 0, async attempt() { return "rate-limited"; }, retrying(ms) { ratePause = ms; }, stuck() {} };
          const q2 = new Queue(2000);
          q2.add(bRate);
          await new Promise(r => setTimeout(r, 20));
          q2.clear();
          q.clear();
          eq("3.1.1 Queue: defers auto-dial while hidden and enforces >=5s floor on rate-limited",
            deferredWhileHidden && ratePause >= 5000, true);
        } finally {
          if (origVisDesc) Object.defineProperty(document, "visibilityState", origVisDesc);
          else delete document.visibilityState;
        }
      }

      // 3) 45s background grace teardown, synchronous pagehide pc.close(), ownerPending exemption & terminal 1006 close.
      {
        const origVisDesc = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState") || Object.getOwnPropertyDescriptor(document, "visibilityState");
        const setVis = v => Object.defineProperty(document, "visibilityState", { configurable: true, get: () => v });
        const savedWs = ws, savedWsReady = wsReady, savedOwnerPending = ownerPending, savedBgPaused = bgPaused, savedSession = session;
        try {
          setVis("hidden");
          hiddenAt = Date.now();
          let pcClosedSync = false, wsClosedCode = 0, termEvent = null, droppedFrame = false, htmlKept = true;
          const fakeKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
          const fakeCh = new Channel({
            ownerID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", projectID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            gone(code) { if (code === "background") { fakeBoard.ch = null; fakeBoard.bgPaused = true; } else droppedFrame = true; },
          });
          fakeCh.pc = { close() { pcClosedSync = true; } };
          fakeCh.terms.set("term1", ev => { termEvent = ev; });
          const fakeBoard = { key: fakeKey, closed: false, ch: fakeCh, html: "<html>ok</html>", bgPaused: false, frameDrop() { droppedFrame = true; htmlKept = false; } };
          boards.set(fakeKey, fakeBoard);
          ws = { readyState: 1, close(c) { wsClosedCode = c; }, send() {} };
          wsReady = Promise.resolve(ws);
          session = null; // keep lineUp side-effect free in self-test DOM

          // With ownerPending active, short grace (15ms) must NOT tear down yet!
          ownerPending = { board: fakeBoard, id: 1 };
          armBgGraceTimer(15, 120);
          await new Promise(r => setTimeout(r, 40));
          const exemptedWebAuthn = !pcClosedSync && wsClosedCode === 0;
          clearBgGraceTimer();
          ownerPending = null;

          // Synchronous teardown (as invoked by pagehide or 45s grace expiry) closes pc & ws synchronously,
          // sends terminal 1006 "background", and preserves rendered html/DOM!
          teardownForBackground("pagehide");
          eq("3.1.1 background teardown: ownerPending exempted, sync pc.close() + ws.close(1000), terminal 1006, DOM preserved",
            exemptedWebAuthn && pcClosedSync && wsClosedCode === 1000 && !droppedFrame && htmlKept
            && termEvent && termEvent.t === "term-close" && termEvent.close_code === 1006 && termEvent.message === "background", true);
          boards.delete(fakeKey);
        } finally {
          clearBgGraceTimer();
          if (origVisDesc) Object.defineProperty(document, "visibilityState", origVisDesc);
          else delete document.visibilityState;
          ws = savedWs; wsReady = savedWsReady; ownerPending = savedOwnerPending; bgPaused = savedBgPaused; session = savedSession; hiddenAt = 0;
        }
      }

      // 4) Post-wake WS ping/pong watchdog: sends ping, force-reopens silent zombie WS after timeout.
      {
        const savedWs = ws, savedWsReady = wsReady, savedSession = session;
        try {
          session = null;
          const sentFrames = [];
          let closedZombie = false;
          ws = { readyState: 1, send(s) { sentFrames.push(JSON.parse(s)); }, close() { closedZombie = true; } };
          wsReady = Promise.resolve(ws);
          probeWsLiveness(25);
          const sentPing = sentFrames.length === 1 && sentFrames[0].type === "ping" && /^wake-\d+$/.test(sentFrames[0].id);
          await new Promise(r => setTimeout(r, 60));
          eq("3.1.1 post-wake WS watchdog: sends ping and force-closes silent WS on timeout",
            sentPing && closedZombie && ws === null, true);
        } finally {
          clearWakePing();
          ws = savedWs; wsReady = savedWsReady; session = savedSession;
        }
      }

      // 5) ICE candidate classifier: usable vs .local mDNS vs relay vs empty.
      {
        const cEmpty = classifyIceCandidate("");
        const cMdns = classifyIceCandidate({ candidate: "candidate:1 1 udp 2122260223 abcdef12-3456.local 54321 typ host" });
        const cHost = classifyIceCandidate({ candidate: "candidate:2 1 udp 2122260223 192.0.2.10 54321 typ host" });
        const cSrflx = classifyIceCandidate({ candidate: "candidate:3 1 udp 1686052607 198.51.100.2 54321 typ srflx raddr 0.0.0.0 rport 0" });
        const cRelay = classifyIceCandidate({ candidate: "candidate:4 1 udp 41885439 203.0.113.9 54321 typ relay raddr 198.51.100.2 rport 54321" });
        eq("3.1.1 ICE classifier: empty, .local mDNS unusable, host/srflx/relay usable & relay tagged",
          cEmpty.empty && !cEmpty.usable
          && cMdns.mdns && !cMdns.usable && !cMdns.relay
          && cHost.usable && !cHost.mdns && !cHost.relay
          && cSrflx.usable && !cSrflx.relay
          && cRelay.usable && cRelay.relay, true);
      }

      // 6) sessionStorage auto-reload loop-guard budget (1/5m, 2/30m) & strict exclusions.
      {
        const mem = new Map();
        const store = { getItem: k => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, String(v)) };
        const t0 = 1700000000000;
        const base = { code: "ice-empty", relayOnly: true, gotAnswer: false, visible: true, online: true, wsHealthy: true, ownerPendingActive: false, iceStreak: 2, storage: store, now: t0 };
        const d1 = shouldTriggerAutoReload(base);
        recordAutoReload(store, t0);
        const d2TooSoon = shouldTriggerAutoReload({ ...base, now: t0 + 4 * 60 * 1000 });
        const d3After5m = shouldTriggerAutoReload({ ...base, now: t0 + 6 * 60 * 1000 });
        recordAutoReload(store, t0 + 6 * 60 * 1000);
        const d4Cap2In30m = shouldTriggerAutoReload({ ...base, now: t0 + 15 * 60 * 1000 });
        const d5After30m = shouldTriggerAutoReload({ ...base, now: t0 + 31 * 60 * 1000 });
        const exclusions = [
          shouldTriggerAutoReload({ ...base, code: "rate-limited", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "network", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "owner-offline", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "superseded", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "key-changed", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "epoch-stale", now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, code: "no-route", gotAnswer: false, now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, online: false, now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, wsHealthy: false, now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, ownerPendingActive: true, now: t0 + 40 * 60 * 1000 }),
          shouldTriggerAutoReload({ ...base, relayOnly: false, iceStreak: 1, now: t0 + 40 * 60 * 1000 }),
        ];
        eq("3.1.1 auto-reload loop guard: allows 1/5m, caps 2/30m, resets after 30m, excludes 429/offline/alarms/ownerPending",
          d1.ok && !d2TooSoon.ok && d2TooSoon.reason === "budget" && d3After5m.ok
          && !d4Cap2In30m.ok && d4Cap2In30m.reason === "budget" && d5After30m.ok
          && exclusions.every(r => !r.ok), true);
      }

      // 7) Calm 429/503 helpers (Retry-After parsing, transient classification, rv() preserves session on 429/503).
      {
        eq("3.1.1 parseRetryAfter handles JSON retry_after, integer header, HTTP-date",
          parseRetryAfter("17", 0) === 17 && parseRetryAfter("99", 12) === 12
          && parseRetryAfter(new Date(1700000025000).toUTCString(), 0, 1700000000000) === 25
          && parseRetryAfter("", 0) === 0, true);
        const f429 = httpFailure({ status: 429, headers: { get: k => k === "Retry-After" ? "14" : null } }, { error: "rate-limited", retry_after: 14 });
        const f503 = httpFailure({ status: 503, headers: { get: () => null } }, {});
        const f401 = httpFailure({ status: 401, headers: { get: () => null } }, { error: "unauthorized" });
        eq("3.1.1 transient auth classification separates 429/503 from definitive 401",
          isTransientAuthError(f429) && f429.retryAfter === 14 && isTransientAuthError(f503) && !isTransientAuthError(f401), true);
      }

      // 8) Cross-tab refreshSession() lock dedup: second caller adopts fresh token from IDB with zero extra network calls.
      {
        const savedSession = session, savedDevice = device, savedFetch = window.fetch;
        const origSavedSession = await dbGet("kv", "session").catch(() => null);
        try {
          const stale = { id: guestID, token: "stale-tok-1", expires: new Date(Date.now() - 1000).toISOString() };
          const fresh = { id: guestID, token: "fresh-tok-2", expires: new Date(Date.now() + 3600000).toISOString() };
          await dbPut("kv", "session", stale);
          session = { ...stale };
          device = { id: guestID, alg: "ed25519", key: GUEST, priv: guestK, label: "Test" };
          let fetchCount = 0;
          window.fetch = async url => {
            fetchCount++;
            if (String(url).endsWith("/v2/auth/challenge")) {
              await new Promise(r => setTimeout(r, 25));
              return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ challenge: "ch-lock-1" }) };
            }
            return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ id: fresh.id, token: fresh.token, expires: fresh.expires }) };
          };
          await Promise.all([refreshSession(stale.token), refreshSession(stale.token)]);
          eq("3.1.1 refreshSession lock: 2 concurrent callers hit /v2/auth only once (2 fetches total) and adopt fresh token",
            fetchCount === 2 && session.token === fresh.token, true);
        } finally {
          window.fetch = savedFetch;
          session = savedSession;
          device = savedDevice;
          if (origSavedSession) await dbPut("kv", "session", origSavedSession);
          else await dbDel("kv", "session");
        }
      }

      // 9) Atomic pskMeta swap: loadPskMeta() never exposes an empty window before await resolves.
      {
        const atomicOwner = "feedfacefeedfacefeedfacefeedface";
        await pskDelete(atomicOwner);
        await pskInstallOrReseed(atomicOwner, guestID, fill(32, 0x11), "qr");
        const p = loadPskMeta();
        const midAwaitHadOwner = pskMeta.has(atomicOwner);
        await p;
        const postAwaitHadOwner = pskMeta.has(atomicOwner);
        await pskDelete(atomicOwner);
        eq("3.1.1 atomic pskMeta swap: stays populated during await dbAll('psks') with zero Legacy v3 flash",
          midAwaitHadOwner && postAwaitHadOwner, true);
      }

      // 10) Sticky unified shell: stays unified during temporary disconnect / superseded, exits on loud alarm or non-unified.
      {
        const savedSession = session, savedCurrent = current;
        try {
          session = { id: guestID, token: "t", expires: new Date(Date.now() + 60000).toISOString() };
          const mkEl = alarm => ({ classList: { contains: c => c === "alarm" && alarm } });
          current = { band: false, unified: false, _wasUnified: true, code: "dropped", el: mkEl(false), ch: null };
          const stickyDisconnect = isUnifiedNow();
          current = { band: false, unified: false, _wasUnified: true, code: "superseded", el: mkEl(false), ch: null };
          const stickySuperseded = isUnifiedNow();
          current = { band: false, unified: false, _wasUnified: true, code: "key-changed", el: mkEl(true), ch: null };
          const exitsOnAlarm = !isUnifiedNow();
          current = { band: false, unified: false, _wasUnified: false, code: "dropped", el: mkEl(false), ch: null };
          const nonUnifiedStaysClassic = !isUnifiedNow();
          eq("3.1.1 sticky unified shell: stays unified on disconnect/superseded, exits on loud alarm or non-unified board",
            stickyDisconnect && stickySuperseded && exitsOnAlarm && nonUnifiedStaysClassic, true);
        } finally {
          session = savedSession;
          current = savedCurrent;
        }
      }

      // 11) Idle >30s WS still triggers Attempt 1 relay fallback + probeWsLiveness(), non-pong server frames refresh wsHealthyRecently(),
      //     and superseded clears bgPaused/bgDeferred.
      {
        const savedWs = ws, savedWsReady = wsReady, savedLine = lineConnected, savedPongAt = lastWsPongAt, savedSession = session, savedOrigWS = window.WebSocket;
        try {
          session = null;
          const sentPings = [];
          lineConnected = true;
          ws = { readyState: 1, send(s) { sentPings.push(JSON.parse(s)); }, close() {} };
          wsReady = Promise.resolve(ws);
          lastWsPongAt = Date.now() - 60000; // stale (>30s idle)
          const wasStale = !wsHealthyRecently();
          const fakeB = {
            key: "11111111111111111111111111111111/33333333333333333333333333333333",
            ownerID: "11111111111111111111111111111111", projectID: "33333333333333333333333333333333",
            owner: "Host", html: "<html>ok</html>", closed: false, hibernated: false, bgPaused: true, bgDeferred: true,
            _nextRelayOnly: false, _iceFailStreak: 0,
            status: { className: "", textContent: "" }, box: { replaceChildren() {} },
            el: { classList: { remove() {}, toggle() {} } },
            renderSuperseded() {},
          };
          const origQAdd = queue.add.bind(queue);
          queue.add = () => {};
          try {
            Board.prototype.gone.call(fakeB, "ice-empty", false, { relayOnly: false, gotAnswer: false });
          } finally {
            queue.add = origQAdd;
          }
          const relayArmedAndProbed = wasStale && fakeB._nextRelayOnly === true && fakeB._iceFailStreak === 1
            && sentPings.length === 1 && sentPings[0].type === "ping";
          clearWakePing();

          // Superseded clears bgPaused and bgDeferred consistently.
          fakeB.bgPaused = true; fakeB.bgDeferred = true; fakeB.ch = null;
          Board.prototype.markSuperseded.call(fakeB);
          const supClearedMark = fakeB.code === "superseded" && fakeB.bgPaused === false && fakeB.bgDeferred === false;
          fakeB.bgPaused = true; fakeB.bgDeferred = true;
          Board.prototype.gone.call(fakeB, "superseded", false, null);
          const supClearedGone = fakeB.code === "superseded" && fakeB.bgPaused === false && fakeB.bgDeferred === false;

          // Non-pong server WS frame refreshes wsHealthyRecently().
          let capturedSock = null;
          window.WebSocket = class FakeWS {
            constructor() { this.readyState = 1; capturedSock = this; }
            send() {}
            close() { this.readyState = 3; }
          };
          session = { id: guestID, token: "t", expires: new Date(Date.now() + 60000).toISOString() };
          const sockP = socket();
          sockP.catch(() => {});
          lineConnected = true;
          lastWsPongAt = Date.now() - 60000;
          const staleBeforeFrame = !wsHealthyRecently();
          capturedSock.onmessage({ data: JSON.stringify({ type: "offer-sent", id: "nonexistent", call: "c99" }) });
          const freshAfterNonPong = wsHealthyRecently();
          if (capturedSock) { capturedSock.onclose = null; capturedSock.close(); }

          eq("3.1.1 idle WS relay fallback + probe, non-pong server frame freshness, and superseded bg flags cleared",
            relayArmedAndProbed && supClearedMark && supClearedGone && staleBeforeFrame && freshAfterNonPong, true);
        } finally {
          clearWakePing();
          window.WebSocket = savedOrigWS;
          ws = savedWs; wsReady = savedWsReady; lineConnected = savedLine; lastWsPongAt = savedPongAt; session = savedSession;
        }
      }

      // 12) Loader 3.1.3: upgradeToAll forgets ALL sibling per-board entries for the same ownerID,
      //     preserves other owners + PSK, switches active view cleanly without flicker, and is idempotent.
      {
        const ownerA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ownerB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const pid1 = "10000000000000000000000000000001", pid2 = "10000000000000000000000000000002";
        const pid3 = "10000000000000000000000000000003", pidAll = "100000000000000000000000000000aa";
        const pidB = "20000000000000000000000000000001";
        const k1 = ownerA + "/" + pid1, k2 = ownerA + "/" + pid2, k3 = ownerA + "/" + pid3;
        const kAll = ownerA + "/" + pidAll, kB = ownerB + "/" + pidB;

        // Pure helper checks.
        const acc = {
          [k1]: { ownerID: ownerA, projectID: pid1, owner: "AliceHost", project: "alpha", all: false },
          [k2]: { ownerID: ownerA, projectID: pid2, owner: "AliceHost", project: "beta", all: false },
          [k3]: { ownerID: ownerA, projectID: pid3, owner: "AliceHost", project: "gamma", all: false },
          [kAll]: { ownerID: ownerA, projectID: pidAll, owner: "AliceHost", project: "All boards", all: true },
          [kB]: { ownerID: ownerB, projectID: pidB, owner: "BobHost", project: "delta", all: false },
        };
        const bm = new Map([
          [k1, { key: k1, ownerID: ownerA, all: false }],
          [k2, { key: k2, ownerID: ownerA, all: false }],
          [kAll, { key: kAll, ownerID: ownerA, all: true }],
          [kB, { key: kB, ownerID: ownerB, all: false }],
        ]);
        const r1 = pruneOwnerSiblingBoards(acc, bm, ownerA, kAll);
        const r2 = pruneOwnerSiblingBoards(acc, new Map([[kAll, bm.get(kAll)], [kB, bm.get(kB)]]), ownerA, kAll);
        eq("3.1.3 pruneOwnerSiblingBoards removes all same-owner siblings, keeps All + other owner, and is idempotent",
          r1.removedAcceptedKeys.length === 3 && !acc[k1] && !acc[k2] && !acc[k3]
          && !!acc[kAll] && !!acc[kB]
          && r1.siblingBoards.length === 2 && r1.siblingBoards.every(b => b.ownerID === ownerA && !b.all)
          && r2.removedAcceptedKeys.length === 0 && r2.siblingBoards.length === 0, true);

        // Full Board.prototype.upgradeToAll() check with real IDB + DOM + PSK preservation.
        const savedAccepted = accepted, savedCurrent = current, savedDir = directory, savedSession = session, savedFetch = window.fetch;
        const savedBoards = [...boards.entries()];
        const origAccIDB = await dbGet("kv", "acceptedBoards").catch(() => null);
        const origOpenIDB = await dbGet("kv", "open").catch(() => null);
        const origDirIDB = await dbGet("kv", "directory").catch(() => null);
        const origQAdd = queue.add.bind(queue);
        const sandboxEl = h("div", { hidden: true }, h("div", { id: "boards" }), h("span", { id: "title" }), h("div", { id: "empty" }));
        document.body.append(sandboxEl);
        try {
          boards.clear();
          session = null;
          queue.add = () => {};
          window.fetch = async () => ({ ok: true, status: 200, headers: { get: () => null }, json: async () => ({ ok: true }) });
          await pskDelete(ownerA);
          await pskInstallOrReseed(ownerA, guestID, fill(32, 0x22), "qr");
          accepted = {
            [k1]: { ownerID: ownerA, projectID: pid1, owner: "AliceHost", project: "alpha", via: "code", all: false },
            [k2]: { ownerID: ownerA, projectID: pid2, owner: "AliceHost", project: "beta", via: "code", all: false },
            [k3]: { ownerID: ownerA, projectID: pid3, owner: "AliceHost", project: "gamma", via: "code", all: false },
            [kB]: { ownerID: ownerB, projectID: pidB, owner: "BobHost", project: "delta", via: "code", all: false },
          };
          const b1 = new Board({ owner_id: ownerA, project_id: pid1, shared: true, twice: false, seal: { owner_id: ownerA, project_id: pid1, owner_name: "AliceHost", project_name: "alpha", via: "code" } });
          const b2 = new Board({ owner_id: ownerA, project_id: pid2, shared: true, twice: false, seal: { owner_id: ownerA, project_id: pid2, owner_name: "AliceHost", project_name: "beta", via: "code" } });
          const bB = new Board({ owner_id: ownerB, project_id: pidB, shared: true, twice: false, seal: { owner_id: ownerB, project_id: pidB, owner_name: "BobHost", project_name: "delta", via: "code" } });
          current = b2; // active view is a sibling (not b1!)
          const upPromise = b1.upgradeToAll(pidAll, "AliceHost");
          // Simulate host's immediate error/upgraded frame arriving while rv() is in flight: must not prematurely clear current.
          b1.gone("upgraded", false, null);
          const noPrematureClose = !b1.closed && current === b2;
          await upPromise;
          const savedAcc = await dbGet("kv", "acceptedBoards");
          const pskStillPresent = !!(await pskGet(ownerA));
          const allBoard = boards.get(kAll);
          const dirHasNoStaleA = !directory.boards.some(x => x.owner_id === ownerA && x.access_tier !== "all_lease");
          const dirKeepsB = directory.boards.some(x => x.owner_id === ownerB && x.project_id === pidB);
          // Re-running upgradeToAll (idempotency) preserves the same All-boards instance.
          await b2.upgradeToAll(pidAll, "AliceHost");
          const idempotentSame = boards.get(kAll) === allBoard && boards.size === 2;
          eq("3.1.3 upgradeToAll forgets all ownerA siblings in memory/IDB/directory, switches active cleanly, keeps ownerB + PSK",
            noPrematureClose && !!allBoard && allBoard.all === true && current === allBoard
            && b1.closed && b2.closed && !bB.closed
            && boards.size === 2 && boards.has(kAll) && boards.has(kB)
            && !savedAcc[k1] && !savedAcc[k2] && !savedAcc[k3] && !!savedAcc[kAll] && !!savedAcc[kB]
            && pskStillPresent && dirHasNoStaleA && dirKeepsB && idempotentSame, true);
        } finally {
          queue.add = origQAdd;
          window.fetch = savedFetch;
          for (const b of [...boards.values()]) { try { b.close(); } catch {} }
          boards.clear();
          for (const [k, v] of savedBoards) boards.set(k, v);
          accepted = savedAccepted;
          current = savedCurrent;
          directory = savedDir;
          session = savedSession;
          sandboxEl.remove();
          await pskDelete(ownerA).catch(() => {});
          if (origAccIDB !== undefined && origAccIDB !== null) await dbPut("kv", "acceptedBoards", origAccIDB); else await dbDel("kv", "acceptedBoards");
          if (origOpenIDB !== undefined && origOpenIDB !== null) await dbPut("kv", "open", origOpenIDB); else await dbDel("kv", "open");
          if (origDirIDB !== undefined && origDirIDB !== null) await dbPut("kv", "directory", origDirIDB); else await dbDel("kv", "directory");
        }
      }

      // 13) Loader 3.1.3: LOADER_ONE rename auto-sync from GET /api/projects (strict matching + rejection cases + frame reboot).
      {
        const pid = "30000000000000000000000000000001";
        const otherPid = "30000000000000000000000000000002";
        const ownerR = "cccccccccccccccccccccccccccccccc";
        const keyR = ownerR + "/" + pid;
        eq("3.1.3 detectRenamedProject matches valid single-project rename under same project_id",
          detectRenamedProject(JSON.stringify({ projects: [{ name: "new-slug_2", project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          "new-slug_2");
        const rejected = [
          detectRenamedProject(JSON.stringify({ projects: [{ name: "new-slug", project_id: pid }] }), { all: true, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "new-slug", project_id: pid }, { name: "two", project_id: otherPid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "new-slug" }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "new-slug", project_id: otherPid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "old-slug", project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "../evil", project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "bad/slug", project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "bad slug", project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject(JSON.stringify({ projects: [{ name: "a".repeat(65), project_id: pid }] }), { all: false, project: "old-slug", projectID: pid }),
          detectRenamedProject("{not-json", { all: false, project: "old-slug", projectID: pid }),
        ];
        eq("3.1.3 detectRenamedProject rejects all=true, len!=1, missing/wrong project_id, same slug, bad slug, non-JSON",
          rejected.every(v => v === null), true);

        // Directory label & remote_project sync on rename (and preserves board_lease tier).
        const prevDir = syncDirectoryFromState(null, {
          accepted: { [keyR]: { ownerID: ownerR, projectID: pid, owner: "Carol", project: "old-slug", accessTier: "board_lease" } },
          pins: [], boardsMap: new Map(), discovered: new Map(), rendezvousUrl: DASH,
        });
        const nextDir = syncDirectoryFromState(prevDir, {
          accepted: { [keyR]: { ownerID: ownerR, projectID: pid, owner: "Carol", project: "new-slug", accessTier: "guest" } },
          pins: [], boardsMap: new Map(), discovered: new Map(), rendezvousUrl: DASH,
        });
        eq("3.1.3 syncDirectoryFromState updates remote_project + label on rename, drops stale slug, preserves board_lease tier",
          nextDir.boards.length === 1 && nextDir.boards[0].remote_project === "new-slug"
          && nextDir.boards[0].label === "new-slug" && nextDir.boards[0].access_tier === "board_lease", true);

        // Full Board.prototype.fromPage() interception test: syncs project + IDB + allowed + reboots frame without posting stale reply.
        const savedAccepted = accepted, savedCurrent = current, savedDir = directory, savedSession = session;
        const origAccIDB = await dbGet("kv", "acceptedBoards").catch(() => null);
        const origDirIDB = await dbGet("kv", "directory").catch(() => null);
        const titleEl = h("span", { id: "title" }, "old-slug · Carol");
        document.body.append(titleEl);
        try {
          session = null;
          accepted = { [keyR]: { ownerID: ownerR, projectID: pid, owner: "Carol", project: "old-slug", via: "code", all: false } };
          let frameBoots = 0;
          const posted1 = [], posted2 = [];
          const port1 = { postMessage(m) { posted1.push(m); } };
          const port2 = { postMessage(m) { posted2.push(m); } };
          const fakeBoard = {
            key: keyR, ownerID: ownerR, projectID: pid, owner: "Carol", project: "old-slug", pageProject: "old-slug",
            all: false, closed: false, html: "<html>ok</html>", port: port1,
            ch: {
              over: false, state: "ready",
              request: async () => ({ status: 200, type: "application/json", body: JSON.stringify({ projects: [{ name: "new-slug", project_id: pid }] }) }),
            },
            frame() { frameBoots++; this.port = port2; },
            notifyPlane() {},
            applyRenamedProjectFromProjectsBody: Board.prototype.applyRenamedProjectFromProjectsBody,
          };
          current = fakeBoard;
          Board.prototype.fromPage.call(fakeBoard, { v: 1, t: "req", id: 1, method: "GET", path: "/api/projects" }, port1);
          await new Promise(r => setTimeout(r, 30));
          const syncedAcc = await dbGet("kv", "acceptedBoards");
          const allowNew = allowed(fakeBoard.project, "GET", "/api/p/new-slug/state");
          const blockOld = !allowed(fakeBoard.project, "GET", "/api/p/old-slug/state");
          const allowTermNew = allowedTermWS(false, fakeBoard.project, "/api/p/new-slug/terminal/s1/ws?ticket=0123456789abcdef");
          const blockTermOld = !allowedTermWS(false, fakeBoard.project, "/api/p/old-slug/terminal/s1/ws?ticket=0123456789abcdef");
          // Second request from rebooted iframe (port2): matches new-slug, posts reply normally, does NOT reboot again!
          Board.prototype.fromPage.call(fakeBoard, { v: 1, t: "req", id: 2, method: "GET", path: "/api/projects" }, port2);
          await new Promise(r => setTimeout(r, 30));
          eq("3.1.3 LOADER_ONE fromPage rename auto-syncs project/IDB/title/allowed, reboots frame once, and delivers reply on match",
            fakeBoard.project === "new-slug" && fakeBoard.pageProject === "new-slug"
            && syncedAcc[keyR].project === "new-slug" && titleEl.textContent === "new-slug · Carol"
            && allowNew && blockOld && allowTermNew && blockTermOld
            && frameBoots === 1 && posted1.length === 0 && posted2.length === 1 && posted2[0].t === "res" && posted2[0].status === 200, true);
        } finally {
          titleEl.remove();
          accepted = savedAccepted;
          current = savedCurrent;
          directory = savedDir;
          session = savedSession;
          if (origAccIDB !== undefined && origAccIDB !== null) await dbPut("kv", "acceptedBoards", origAccIDB); else await dbDel("kv", "acceptedBoards");
          if (origDirIDB !== undefined && origDirIDB !== null) await dbPut("kv", "directory", origDirIDB); else await dbDel("kv", "directory");
        }
      }
    }

    // ---- Loader 3.2.0: Bounded on-device artifact cache (IndexedDB v3 + LRU + TTL + auto-purge) ----
    {
      const savedEnabled = artifactCacheEnabled;
      const savedCfg = { ...artifactCacheConfig };
      const attA = "0123456789abcdef01234567", attB = "fedcba9876543210fedcba98", attC = "aaaaaaaaaaaaaaaaaaaaaaaa";
      const own1 = "11111111111111111111111111111111", own2 = "22222222222222222222222222222222";
      const pid1 = "33333333333333333333333333333333", pid2 = "44444444444444444444444444444444";
      const mkRes = (id, text, extra = {}) => {
        const bytes = enc.encode(text);
        const body = JSON.stringify({ id, name: "file.txt", mime: "text/plain; charset=utf-8", size: bytes.length, kind: "file", data: b64(bytes), ...extra });
        return { status: 200, type: "application/json", body };
      };
      try {
        // 1) Path parser: only immutable 24-hex /files/<id>/b64 routes match; progress-report & non-b64 excluded.
        const pProj = parseArtifactCachePath(`/api/p/demo/chat/card-one/files/${attA}/b64`);
        const pAll = parseArtifactCachePath(`/api/all/chat/files/${attA}/b64`);
        const badPaths = [
          "/api/p/demo/chat/_project/files/progress-report/b64",
          `/api/p/demo/chat/card-one/files/${attA}`,
          `/api/p/demo/chat/card-one/files/${attA}/download`,
          `/api/p/demo/chat/card-one/files/${attA.toUpperCase()}/b64`,
          "/api/p/demo/chat/card-one/files/short/b64",
          "/api/p/demo/state",
          "/api/p/demo/chat/card-one",
          `/api/all/chat/files/${attA}/b64?x=1`,
          `/api/plane/servers/lab/all/chat/files/${attA}/b64`,
          `/api/plane/boards/demo/chat/_project/files/${attA}/b64`,
          `/api/plane/boards/demo/chat/card-1/files/${attA}/b64`,
        ];
        eq("3.2.0 parseArtifactCachePath accepts project & _all 24-hex /b64 only",
          Boolean(pProj && pProj.projectID === "demo" && pProj.thread === "card-one" && pProj.attID === attA
            && pAll && pAll.projectID === "_all" && pAll.thread === "_all" && pAll.attID === attA
            && badPaths.every(p => parseArtifactCachePath(p) === null)), true);
        eq("3.4.1 parseArtifactCachePath returns null for remote plane b64 routes",
          parseArtifactCachePath(`/api/plane/servers/lab/all/chat/files/${attA}/b64`) === null
            && parseArtifactCachePath(`/api/plane/boards/demo/chat/_project/files/${attA}/b64`) === null
            && parseArtifactCachePath(`/api/plane/boards/demo/chat/card-1/files/${attA}/b64`) === null, true);

        const c1 = parseChatClearPath("POST", "/api/p/demo/chat/card-one/clear");
        const c2 = parseChatClearPath("DELETE", "/api/p/demo/chat/card-one");
        const c3 = parseChatClearPath("POST", "/api/all/chat/clear");
        const c4 = parseChatClearPath("DELETE", "/api/all/chat");
        eq("3.2.0 parseChatClearPath matches clear routes only",
          Boolean(c1 && c1.projectID === "demo" && c1.thread === "card-one"
            && c2 && c2.projectID === "demo" && c2.thread === "card-one"
            && c3 && c3.projectID === "_all" && c3.thread === "_all"
            && c4 && c4.projectID === "_all" && c4.thread === "_all"
            && parseChatClearPath("GET", "/api/p/demo/chat/card-one") === null), true);

        // 2) IndexedDB v3 has artifactCache alongside kv/pins/psks.
        const db = await openDB();
        eq("3.2.0 IndexedDB v3 creates artifactCache without dropping kv/pins/psks",
          db.version >= 3 && db.objectStoreNames.contains("artifactCache")
            && db.objectStoreNames.contains("kv") && db.objectStoreNames.contains("pins")
            && db.objectStoreNames.contains("psks"), true);

        // 3) Put/Get hit, TTL expiry, >5 MiB single-item skip, and non-200 refusal.
        await artifactCachePurgeAll();
        await setArtifactCacheEnabled(true);
        const t0 = 1_700_000_000_000;
        const metaA = { ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "card-one", attID: attA };
        const keyA = artifactCacheKey(own1, "demo", "card-one", attA);
        const wroteA = await artifactCachePut(metaA, mkRes(attA, "hello-world"), { now: t0 });
        const hitA = await artifactCacheGet(keyA, { now: t0 + 1000 });
        const expA = await artifactCacheGet(keyA, { now: t0 + ARTIFACT_CACHE_TTL_MS + 1 });
        const afterExp = await dbAll("artifactCache");
        const skip404 = await artifactCachePut(metaA, { status: 404, type: "application/json", body: '{"error":"not found"}' }, { now: t0 });
        const skipBig = await artifactCachePut(metaA, mkRes(attA, "tiny", { size: MAX_DOWNLOAD + 1 }), { now: t0 });
        const skipBadId = await artifactCachePut(metaA, mkRes(attB, "wrong-id"), { now: t0 });
        eq("3.2.0 put/hit, TTL expiry eviction, non-200 / >5MiB / mismatched-id rejection",
          wroteA && hitA && JSON.parse(hitA.body).id === attA && expA === null && afterExp.length === 0
            && !skip404 && !skipBig && !skipBadId, true);

        // 4) LRU eviction order: reading A makes A fresher than B, so inserting C evicts B (oldest lastUsedAt).
        await artifactCachePurgeAll();
        const rA = mkRes(attA, "A".repeat(200));
        const rB = mkRes(attB, "B".repeat(200));
        const rC = mkRes(attC, "C".repeat(200));
        const bLen = enc.encode(rA.body).byteLength;
        const cap = Math.floor(bLen * 2.5); // fits 2 entries, not 3
        await artifactCachePut({ ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "t1", attID: attA }, rA, { now: t0, maxBytes: cap });
        await artifactCachePut({ ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "t1", attID: attB }, rB, { now: t0 + 10, maxBytes: cap });
        // Touch A so B is least recently used.
        await artifactCacheGet(artifactCacheKey(own1, "demo", "t1", attA), { now: t0 + 20 });
        await artifactCachePut({ ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "t1", attID: attC }, rC, { now: t0 + 30, maxBytes: cap });
        const lruRows = await dbAll("artifactCache");
        const lruIds = lruRows.map(r => r.attID).sort().join(",");
        eq("3.2.0 LRU cap evicts least-recently-used entry (keeps touched A and new C)",
          lruRows.length === 2 && lruIds === [attA, attC].sort().join(","), true);

        // 5) Cross-owner & cross-board isolation: same attID & project slug under different owners never collide.
        await artifactCachePurgeAll();
        await artifactCachePut({ ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "t1", attID: attA }, mkRes(attA, "owner-1-secret"), { now: t0 });
        await artifactCachePut({ ownerID: own2, projectID: "demo", boardProjectID: pid2, thread: "t1", attID: attA }, mkRes(attA, "owner-2-secret"), { now: t0 });
        await artifactCachePut({ ownerID: own1, projectID: "_all", boardProjectID: pid1, thread: "_all", attID: attA }, mkRes(attA, "owner-1-all"), { now: t0 });
        const g1 = await artifactCacheGet(artifactCacheKey(own1, "demo", "t1", attA), { now: t0 + 1 });
        const g2 = await artifactCacheGet(artifactCacheKey(own2, "demo", "t1", attA), { now: t0 + 1 });
        const gAll = await artifactCacheGet(artifactCacheKey(own1, "_all", "_all", attA), { now: t0 + 1 });
        eq("3.2.0 cross-owner and _all/project isolation (zero collision on same attID/slug)",
          atob(JSON.parse(g1.body).data) === "owner-1-secret"
            && atob(JSON.parse(g2.body).data) === "owner-2-secret"
            && atob(JSON.parse(gAll.body).data) === "owner-1-all", true);

        // 6) Scoped purges: board purge removes own1/demo only; all-boards purge removes own1 entirely while keeping own2.
        await artifactCachePut({ ownerID: own1, projectID: "demo", boardProjectID: pid1, thread: "t2", attID: attB }, mkRes(attB, "thread-2"), { now: t0 });
        await artifactCachePurgeThread(own1, "demo", "t1");
        const afterThread = (await dbAll("artifactCache")).map(r => r.key);
        const threadKeptT2 = !afterThread.includes(artifactCacheKey(own1, "demo", "t1", attA))
          && afterThread.includes(artifactCacheKey(own1, "demo", "t2", attB));
        await artifactCachePurgeBoard(own1, pid1, "demo", true); // isAll wipes all of own1, preserves own2
        const afterOwnerPurge = await dbAll("artifactCache");
        eq("3.2.0 thread purge and all-boards owner purge preserve other scopes/owners",
          threadKeptT2 && afterOwnerPurge.length === 1 && afterOwnerPurge[0].ownerID === own2, true);

        // 7) Toggle-off disables caching, persists preference, and wipes existing entries immediately.
        await setArtifactCacheEnabled(false);
        const prefOff = await dbGet("kv", ARTIFACT_CACHE_PREF_KEY);
        const rowsAfterOff = await dbAll("artifactCache");
        const wroteWhileOff = await artifactCachePut(metaA, mkRes(attA, "blocked"), { now: t0 });
        await setArtifactCacheEnabled(true);
        const prefOn = await dbGet("kv", ARTIFACT_CACHE_PREF_KEY);
        eq("3.2.0 toggle OFF wipes cache, blocks writes, and persists pref",
          prefOff === false && rowsAfterOff.length === 0 && !wroteWhileOff && prefOn === true, true);

        // 8) Board.prototype.fromPage integration: cache hit skips ch.request, progress-report skips cache,
        //    /state missing artifacts & 403 lease_ended auto-purge.
        await artifactCachePurgeAll();
        let reqCalls = 0;
        const sent = [];
        const fakePort = { postMessage(m) { sent.push(m); } };
        const fakeBoard = {
          ownerID: own1, projectID: pid1, project: "demo", key: own1 + "/" + pid1, all: false,
          closed: false, port: fakePort, accessTier: "guest", _lastLeaseEnded: null,
          ch: {
            over: false, state: "ready",
            async request(method, path) {
              reqCalls++;
              if (path.endsWith(`/files/${attA}/b64`)) return mkRes(attA, "cached-via-fromPage");
              if (path.endsWith("/files/progress-report/b64")) return { status: 200, type: "application/json", body: JSON.stringify({ id: "progress-report", name: "report.html", mime: "text/plain", size: 2, kind: "file", data: btoa("ok") }) };
              if (path === "/api/p/demo/state") return { status: 200, type: "application/json", body: JSON.stringify({ viewer: { owner: false, guest: true }, artifacts: [] }) };
              return { status: 404, type: "application/json", body: '{"error":"not found"}' };
            },
          },
        };
        const askFromPage = (id, method, path) => new Promise(ok => {
          const prevLen = sent.length;
          Board.prototype.fromPage.call(fakeBoard, { v: 1, t: "req", id, method, path }, fakePort);
          const poll = () => { if (sent.length > prevLen) ok(sent[sent.length - 1]); else setTimeout(poll, 5); };
          poll();
        });
        const r1 = await askFromPage(1, "GET", `/api/p/demo/chat/card-one/files/${attA}/b64`);
        // Wait briefly for async artifactCachePut to commit.
        for (let i = 0; i < 40 && (await dbAll("artifactCache")).length === 0; i++) await new Promise(r => setTimeout(r, 10));
        const r2 = await askFromPage(2, "GET", `/api/p/demo/chat/card-one/files/${attA}/b64`);
        const callsAfterHit = reqCalls;
        await askFromPage(3, "GET", "/api/p/demo/chat/_project/files/progress-report/b64");
        await askFromPage(4, "GET", "/api/p/demo/chat/_project/files/progress-report/b64");
        const callsAfterReport = reqCalls;
        // /state with empty artifacts prunes stale attA from cache.
        await askFromPage(5, "GET", "/api/p/demo/state");
        for (let i = 0; i < 40 && (await dbAll("artifactCache")).length > 0; i++) await new Promise(r => setTimeout(r, 10));
        const prunedEmpty = (await dbAll("artifactCache")).length === 0;
        // 403 on _all (lease_ended) purges all entries for owner.
        await artifactCachePut({ ownerID: own1, projectID: "_all", boardProjectID: pid1, thread: "_all", attID: attB }, mkRes(attB, "all-secret"), { now: Date.now() });
        const allBoard = {
          ownerID: own1, projectID: pid1, project: "All boards", key: own1 + "/" + pid1, all: true,
          closed: false, port: fakePort, _lastLeaseEnded: null,
          ch: { over: false, state: "ready", async request() { return { status: 403, type: "application/json", body: '{"error":"owner lease ended","lease_ended":{"reason":"revoked"}}' }; } },
        };
        const rLease = await new Promise(ok => {
          const prevLen = sent.length;
          Board.prototype.fromPage.call(allBoard, { v: 1, t: "req", id: 6, method: "GET", path: "/api/all/state" }, fakePort);
          const poll = () => { if (sent.length > prevLen) ok(sent[sent.length - 1]); else setTimeout(poll, 5); };
          poll();
        });
        for (let i = 0; i < 40 && (await dbAll("artifactCache")).length > 0; i++) await new Promise(r => setTimeout(r, 10));
        const leasePurged = rLease.status === 403 && (await dbAll("artifactCache")).length === 0;
        eq("3.2.0 fromPage caches /b64 (0 WebRTC on hit), skips progress-report, prunes on /state & purges on _all 403",
          r1.status === 200 && r2.status === 200 && r1.body === r2.body
            && callsAfterHit === 1 && callsAfterReport === 3 && prunedEmpty && leasePurged, true);
      } finally {
        Object.assign(artifactCacheConfig, savedCfg);
        await setArtifactCacheEnabled(savedEnabled);
        await artifactCachePurgeAll();
      }
    }

    // Phase 1 supply chain: strict semver comparison & WebCrypto signed release.json manifest verification.
    {
      eq("compareSemver ordering", [compareSemver("3.3.0", "3.4.0"), compareSemver("3.3.0", "3.3.0"), compareSemver("3.10.0", "3.3.9")].join(), "-1,0,1");
      let badSem = false;
      try { compareSemver("3.3", "3.4.0"); } catch { badSem = true; }
      eq("compareSemver rejects non-strict semver", badSem, true);

      const relSeed = fill(32, 0x42);
      const relPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      const relPkRaw = new Uint8Array(await crypto.subtle.exportKey("raw", relPair.publicKey));
      const relPkB64 = b64(relPkRaw);
      const relKeyId = hex(await sha256(relPkRaw)).slice(0, 16);
      const otherPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      const otherPkB64 = b64(new Uint8Array(await crypto.subtle.exportKey("raw", otherPair.publicKey)));

      const sampleFiles = Object.fromEntries(FILES.map((f, i) => [f, (i + 1).toString(16).repeat(64).slice(0, 64)]));
      const makeSigned = async (ver, overrides = {}, signer = relPair.privateKey, pkB64 = relPkB64, kid = relKeyId) => {
        const doc = Object.assign({
          built: "2026-12-18T12:00:00Z",
          commit: "a".repeat(40),
          files: sampleFiles,
          schema: 1,
          url: "https://loader.bashboard.org",
          version: ver,
          versioned_path: "/v/" + ver,
        }, overrides);
        const raw = enc.encode(JSON.stringify(doc) + "\n");
        const sigRaw = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signer, concat(RELEASE_SIG_PREFIX, raw)));
        const sigObj = {
          alg: "ed25519",
          domain: RELEASE_SIG_DOMAIN,
          key_id: kid,
          manifest_sha256: hex(await sha256(raw)),
          pubkey: pkB64,
          schema: 1,
          sig: b64(sigRaw),
        };
        return { raw, sigObj };
      };

      const good = await makeSigned("3.4.0");
      const okRes = await verifyReleaseManifest(good.raw, good.sigObj, [relPkB64], "3.3.0");
      eq("release manifest: valid signed upgrade verifies", okRes.ok && okRes.version === "3.4.0" && okRes.keyId === relKeyId, true);

      const emptyKeys = await verifyReleaseManifest(good.raw, good.sigObj, [], "3.3.0");
      eq("release manifest: empty trusted pubkey list rejected", emptyKeys.ok, false);

      const tamperedBytes = new Uint8Array(good.raw); tamperedBytes[0] ^= 0x20;
      const badTamper = await verifyReleaseManifest(tamperedBytes, good.sigObj, [relPkB64], "3.3.0");
      eq("release manifest: tampered bytes rejected", badTamper.ok, false);

      const badSigBytes = unb64(good.sigObj.sig); badSigBytes[0] ^= 1;
      const badSig = await verifyReleaseManifest(good.raw, Object.assign({}, good.sigObj, { sig: b64(badSigBytes) }), [relPkB64], "3.3.0");
      eq("release manifest: corrupted signature rejected", badSig.ok, false);

      const wrongKeyId = hex(await sha256(unb64(otherPkB64))).slice(0, 16);
      const rogue = await makeSigned("3.4.0", {}, otherPair.privateKey, otherPkB64, wrongKeyId);
      const badKey = await verifyReleaseManifest(rogue.raw, rogue.sigObj, [relPkB64], "3.3.0");
      eq("release manifest: untrusted key substitution rejected", badKey.ok, false);

      const downgrade = await makeSigned("3.2.0");
      const badDown = await verifyReleaseManifest(downgrade.raw, downgrade.sigObj, [relPkB64], "3.3.0");
      eq("release manifest: downgrade rejected", badDown.ok === false && badDown.error === "not-an-upgrade", true);

      const replay = await makeSigned("3.3.0");
      const badReplay = await verifyReleaseManifest(replay.raw, replay.sigObj, [relPkB64], "3.3.0");
      eq("release manifest: same-version replay rejected", badReplay.ok === false && badReplay.error === "not-an-upgrade", true);

      const badPath = await makeSigned("3.4.0", { versioned_path: "/v/9.9.9" });
      eq("release manifest: versioned_path mismatch rejected", (await verifyReleaseManifest(badPath.raw, badPath.sigObj, [relPkB64], "3.3.0")).ok, false);

      const badFile = await makeSigned("3.4.0", { files: Object.assign({}, sampleFiles, { "../evil.js": "b".repeat(64) }) });
      eq("release manifest: path traversal in files rejected", (await verifyReleaseManifest(badFile.raw, badFile.sigObj, [relPkB64], "3.3.0")).ok, false);
      void relSeed;
    }

    // 3.2.0: Pure-JS NIST FIPS 205 SLH-DSA-SHA2 (128f/192s/256s), v4 PQ QR, 0x14 PQ vouch, InviteSeal.owner_alg
    {
      const fromHex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
      const katSeed = concat(
        fromHex("c42bcb3b5a6f331f5cce899253c6d9e2"),
        fromHex("9ff2b7ead7a04bab1794db8cc659c3b4"),
        fromHex("a868f1bd5debc12d4c9fad66aabd0a94"),
      );
      const { pk: katPk, sk: katSk } = slhKeygen("slh-dsa-sha2-128f", katSeed);
      eq("3.2.0 SLH-DSA-128f ACVP tcId 21 pk", hex(katPk), "a868f1bd5debc12d4c9fad66aabd0a94b546df247be4c457f3d467cdfcfabd39");
      const katMsg = "bashboard-signin-v3\n0123456789abcdef0123456789abcdef\nchallenge";
      const katSig = slhSign("slh-dsa-sha2-128f", katSk, katMsg, "bashboard-id-v1", katPk.slice(0, 16));
      eq("3.2.0 SLH-DSA-128f ACVP tcId 21 sig sha256", hex(await sha256(katSig)), "22c35de3cb30c0ae26b7f0192b51d761d6b83042ce4308ba679f67b4ba72ce01");
      eq("3.2.0 SLH-DSA-128f verifyOwner accepts valid sig", await verifyOwner(b64(katPk), b64(katSig), katMsg, "slh-dsa-sha2-128f"), true);
      const badSig = katSig.slice(); badSig[badSig.length - 1] ^= 1;
      eq("3.2.0 SLH-DSA-128f verifyOwner rejects tampered sig", await verifyOwner(b64(katPk), b64(badSig), katMsg, "slh-dsa-sha2-128f"), false);
      eq("3.2.0 SLH-DSA-128f rejects wrong context", slhVerify("slh-dsa-sha2-128f", katPk, katSig, katMsg, "bashboard-release-v1"), false);

      const wiped = () => slhScratch.every(a => a.every(n => n === 0));
      const alg = "slh-dsa-sha2-128f";
      const corrupt = katSk.slice();
      corrupt[corrupt.length - 1] ^= 1;
      let rejected = false;
      try { validateStoredDevice({ alg, sk: corrupt, key: b64(corrupt.subarray(32)) }); } catch { rejected = true; }
      eq("reject forged root even when duplicated in public key", rejected && wiped(), true);
      slhSign(alg, katSk, "scratch");
      eq("sign wipes scratch", wiped(), true);
      for (const fn of [() => slhSign(alg, katSk, "error", "x".repeat(256)), () => slhKeygen(alg, fill(1, 1))]) {
        slhScratch.forEach(a => a.fill(1));
        let failed = false;
        try { fn(); } catch { failed = true; }
        eq("failed operation wipes scratch", failed && wiped(), true);
      }

      // Default newDeviceKey uses stateless SLH-DSA-SHA2-128f; two signs produce distinct valid sigs.
      const devPQ = await newDeviceKey();
      const s1 = await sign(devPQ, "multi-tab-msg-1"), s2 = await sign(devPQ, "multi-tab-msg-1");
      eq("3.2.0 newDeviceKey defaults to slh-dsa-sha2-128f & stateless hedged sign",
        devPQ.alg === "slh-dsa-sha2-128f" && s1 !== s2 &&
        await verifyOwner(devPQ.key, s1, "multi-tab-msg-1", devPQ.alg) &&
        await verifyOwner(devPQ.key, s2, "multi-tab-msg-1", devPQ.alg), true);
      let badSkCaught = false, badPkCaught = false;
      try { validateStoredDevice({ ...devPQ, sk: devPQ.sk.slice(0, 10) }); } catch { badSkCaught = true; }
      try { const badSk = devPQ.sk.slice(); badSk[badSk.length - 1] ^= 1; validateStoredDevice({ ...devPQ, sk: badSk }); } catch { badPkCaught = true; }
      eq("3.2.0 validateStoredDevice accepts valid & rejects corrupted SLH-DSA device record",
        validateStoredDevice(devPQ) === devPQ && badSkCaught && badPkCaught, true);

      // v4 PQ QR fragments (82 / 98 / 114 bytes) & QR v10 rendering.
      const sec32 = new Uint8Array(32).fill(0x42);
      const pid16 = fromHex("00112233445566778899aabbccddeeff");
      for (const [alg, ab, klen] of [["slh-dsa-sha2-128f", 0x11, 32], ["slh-dsa-sha2-192s", 0x12, 48], ["slh-dsa-sha2-256s", 0x13, 64]]) {
        const rawPK = new Uint8Array(klen).fill(ab);
        const frag = b64u(concat(Uint8Array.of(0x11), pid16, sec32, Uint8Array.of(ab), rawPK));
        const parsed = parseFragmentInvite("#" + frag);
        const svg = qrSvg("https://loader.bashboard.org/#" + frag);
        eq(`3.2.0 v4 PQ QR (${alg})`, parsed.v === 4 && parsed.ownerAlg === alg && parsed.ownerKey === b64(rawPK) && svg.startsWith("<svg"), true);

        const vp = packVouchQRV4({ alg, key: b64(rawPK), secret: sec32, label: "PQ Dev" });
        const vparsed = await parseVouchQRV4("#" + vp);
        eq(`3.2.0 0x14 PQ vouch QR (${alg})`, vparsed.alg === alg && vparsed.key === b64(rawPK) && vparsed.label === "PQ Dev", true);
      }

      // v4 InviteSeal with owner_alg="slh-dsa-sha2-256s".
      const pqOwnerPK = b64(new Uint8Array(64).fill(0x7a));
      const pqOwnerID = await accountID("slh-dsa-sha2-256s", pqOwnerPK);
      const pqBlob = await sealInviteV4(sec32, {
        guestID, ownerID: pqOwnerID, ownerAlg: "slh-dsa-sha2-256s", ownerKey: pqOwnerPK,
        ownerName: "PQ Owner", projectID: PROJECT, projectName: "PQ Board", nonce: b64(new Uint8Array(16).fill(9)), via: "qr",
      });
      const pqOpened = await openInviteV4(sec32, pqBlob, guestID, pqOwnerID, PROJECT);
      eq("3.2.0 v4 InviteSeal preserves owner_alg=slh-dsa-sha2-256s",
        pqOpened !== null && pqOpened.owner_alg === "slh-dsa-sha2-256s" && pqOpened.owner_key === pqOwnerPK, true);
    }

    // 3.4.1: Board.say() real DOM rendering — never stringify conditional nulls as "nullnull".
    {
      const pinKeyB64 = b64(fill(32, 0x11));
      const seenKeyB64 = b64(fill(32, 0x22));
      const wantPinFp = await ownerFingerprint(pinKeyB64, "ed25519");
      const wantSeenFp = await ownerFingerprint(seenKeyB64, "ed25519");
      const runSay = opts => {
        const el = document.createElement("div");
        const status = document.createElement("div");
        const box = document.createElement("div");
        const fakeBoard = Object.assign({
          owner: "Alice",
          code: "owner-offline",
          rv: false,
          seen: null,
          seenAlg: "ed25519",
          pin: { key: pinKeyB64, ownerAlg: "ed25519" },
          html: "<p>stale</p>",
          _reloadBudgetSpent: false,
          el, status, box,
          frameDrop() {},
          reconnect() {},
        }, opts);
        Board.prototype.say.call(fakeBoard);
        const childNodes = Array.from(box.childNodes);
        const tags = Array.from(box.children).map(n => n.tagName).join(",");
        const hasTextNodes = childNodes.some(n => n.nodeType !== Node.ELEMENT_NODE);
        const hasNullText = box.textContent.includes("null");
        return { el, box, tags, hasTextNodes, hasNullText };
      };

      const c1 = runSay({ code: "owner-offline", rv: false, seen: null });
      eq("3.4.1 Board.say() non-alarm without rv/seen renders [P,BUTTON] with zero null text nodes",
        c1.tags === "P,BUTTON" && !c1.hasTextNodes && !c1.hasNullText && !c1.el.classList.contains("alarm"), true);

      const c2 = runSay({ code: "rate-limited", rv: true, seen: null });
      eq("3.4.1 Board.say() with rv=true renders rendezvous hint [P,P,BUTTON] with zero null text",
        c2.tags === "P,P,BUTTON" && !c2.hasTextNodes && !c2.hasNullText
          && c2.box.children[1].textContent.includes("rendezvous refused")
          && c2.box.querySelector("code")?.textContent === "rate-limited", true);

      const c3 = runSay({ code: "owner-key", rv: false, seen: seenKeyB64 });
      await new Promise(r => setTimeout(r, 20));
      eq("3.4.1 Board.say() alarm+seen without rv renders fingerprint hint [P,P,BUTTON] with zero null text",
        c3.tags === "P,P,BUTTON" && !c3.hasTextNodes && !c3.hasNullText && c3.el.classList.contains("alarm")
          && c3.box.querySelector("#pinned-fp")?.textContent === wantPinFp
          && c3.box.querySelector("#seen-fp")?.textContent === wantSeenFp, true);

      const c4 = runSay({ code: "key-changed", rv: true, seen: seenKeyB64 });
      await new Promise(r => setTimeout(r, 20));
      eq("3.4.1 Board.say() alarm+seen+rv renders both hints [P,P,P,BUTTON] with zero null text",
        c4.tags === "P,P,P,BUTTON" && !c4.hasTextNodes && !c4.hasNullText && c4.el.classList.contains("alarm")
          && c4.box.querySelector("code")?.textContent === "key-changed"
          && c4.box.querySelector("#pinned-fp")?.textContent === wantPinFp
          && c4.box.querySelector("#seen-fp")?.textContent === wantSeenFp, true);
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
