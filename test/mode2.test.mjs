import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const loaderSrc = readFileSync(resolve(here, "..", "loader.js"), "utf8");

function loadLoaderContext({ fetchFn = null, idbOpen = null } = {}) {
  let fetchCalls = 0;
  const ctx = {
    console, crypto, TextEncoder, TextDecoder, URL, WebAssembly,
    setTimeout, clearTimeout, setInterval, clearInterval,
    Uint8Array, ArrayBuffer, DataView, BigInt, Map, Set, Promise, Error, JSON, Math, Date, Object, Array, String, Number, RegExp,
    atob: s => Buffer.from(s, "base64").toString("binary"),
    btoa: s => Buffer.from(s, "binary").toString("base64"),
    fetch: async (...args) => {
      fetchCalls++;
      if (!fetchFn) throw new Error("unexpected fetch in Mode 1");
      return fetchFn(...args);
    },
    indexedDB: idbOpen ? { open: idbOpen } : undefined,
    document: {
      documentElement: { dataset: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false } },
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener() {},
    },
    location: { hash: "", pathname: "/", search: "", origin: "https://loader.bashboard.org", hostname: "loader.bashboard.org" },
    history: { replaceState() {}, pushState() {}, state: null },
    navigator: { userAgent: "Node" },
    addEventListener() {},
    matchMedia: () => ({ matches: false, onchange: null }),
    localStorage: { getItem: () => null, setItem() {} },
  };
  vm.createContext(ctx);
  vm.runInContext(loaderSrc + `\n;globalThis.__m2 = {
    Channel, routeFragment, bindMessage, accountID, sign, verifyOwner, validV4Control, v4DeriveNextEpochCK,
    setTestState(dev, db, routes) {
      device = dev; dbp = Promise.resolve(db);
      rv = async (method, path) => {
        if (method !== "GET" || path !== "/v2/invites") throw new Error("unexpected rendezvous request");
        return { received: routes };
      };
      startMode2Board = (invite, config) => ({ invite, config });
    },
    enc, dec, hex, b64, unb64, b64u, unb64u, sha256,
    parseFragmentInvite, v4ValidateHello, v4ValidateCipherSuite, v4ChannelID, v4DeriveCK0,
    v4TranscriptHash, V4ChannelCipher,
    MODE2_WASM_URL, MODE2_WASM_SHA256, MODE2_WASM_ABI_VERSION,
    MODE2_CHUNK_BYTES, MODE2_MAX_BOOTSTRAP_BYTES, MODE2_SAS_TIMEOUT_MS,
    MODE2_FRODO1344_EK, MODE2_HQC5_EK, MODE2_FRODO1344_CT, MODE2_HQC5_CT,
    MODE2_TOTAL_EK, MODE2_TOTAL_CT, MODE2_MSG1_LEN, MODE2_MSG2_BASE_LEN,
    isMode2SAuthInvitePayload, packMode2SAuthInvite, parseMode2SAuthInvite,
    mode2BuildChannelID, mode2BuildAuthCtx2A, mode2DeriveGateKey, mode2ComputeGateToken,
    mode2BuildHelloGateToken, mode2DerivePairAddr, mode2EncodeWebRTCChunks,
    Mode2BootstrapReassembler, mode2EncodeMsg1, mode2DecodeMsg2,
    mode2EncodeMsg3Profile2A, mode2EncodeMsg3Profile2C, formatMode2SASBanner,
    Mode2WasmLoader, mode2WasmLoader, Mode2InitiatorSession, openIdbTx,
  };`, ctx, { filename: "loader.js" });
  return { L: ctx.__m2, getFetchCalls: () => fetchCalls };
}

// --- Minimal valid WebAssembly binary builder (zero external deps) ---
function uleb(n) {
  const out = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}
function sleb(n) {
  const out = [];
  let more = true;
  let v = n | 0;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false;
    else b |= 0x80;
    out.push(b);
  }
  return out;
}
function strBytes(s) {
  const b = Array.from(new TextEncoder().encode(s));
  return [...uleb(b.length), ...b];
}
function section(id, body) { return [id, ...uleb(body.length), ...body]; }
function vec(items) { return [...uleb(items.length), ...items.flat()]; }

// Builds a real, valid, zero-import (or 1-import when withImport=true) WebAssembly module
// implementing Gandalf's ABI v3 memory & export surface for unit testing Mode2WasmLoader and
// Mode2InitiatorSession without running Cargo on x1.
// Linear memory layout (3 pages = 192 KiB):
//   0..81919       IN_BUF  (80 KiB)
//   81920..131071  OUT_BUF (48 KiB)
//   131072..131087 Counters/flags:
//     [131072] i32 wipe_count
//     [131076] i32 out_clear_count
//     [131080] i32 finalize_count
function buildMockAbiWasm({ abiVersion = 3, withImport = false } = {}) {
  const IN_PTR = 0, IN_CAP = 81920, OUT_PTR = 81920, OUT_CAP = 49152;
  const WIPE_CNT = 131072, CLEAR_CNT = 131076, FIN_CNT = 131080;

  // Function types:
  //   0: () -> i32
  //   1: (i32) -> i32
  //   2: (i32, i32) -> i32
  //   3: (i32, i32, i32) -> i32
  const types = vec([
    [0x60, 0x00, 0x01, 0x7f],
    [0x60, 0x01, 0x7f, 0x01, 0x7f],
    [0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f],
    [0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f],
  ]);

  const imports = withImport
    ? section(2, vec([[...strBytes("env"), ...strBytes("leak"), 0x00, 0x00]]))
    : [];

  // Functions:
  //   0: abi_version() -> abiVersion
  //   1: in_buf_ptr() -> IN_PTR
  //   2: in_buf_cap() -> IN_CAP
  //   3: out_buf_ptr() -> OUT_PTR
  //   4: out_buf_cap() -> OUT_CAP
  //   5: last_err_code() -> 0
  //   6: out_buf_clear() -> 0  (increments CLEAR_CNT and zeroes OUT_BUF[0..160])
  //   7: kem_wipe() -> 0       (increments WIPE_CNT)
  //   8: kem_keygen(suite, in_len) -> 28757 (writes marker byte at OUT_BUF[0])
  //   9: fhqc2_commit_nonce(in_len) -> 32   (writes 0xA5 at OUT_BUF[0])
  //  10: fhqc2_initiator_decap_and_derive(suite, auth_mode, in_len) -> 142 (2A) or 160 (2C)
  //  11: fhqc2_finalize_2a() -> 128         (increments FIN_CNT, writes 0x5C into ck0 at OUT_BUF[96])
  const fnTypeIdx = [0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 3, 0];
  const baseIdx = withImport ? 1 : 0;

  const funcBody = (locals, instrs) => {
    const body = [...vec(locals), ...instrs, 0x0b];
    return [...uleb(body.length), ...body];
  };
  const i32Const = n => [0x41, ...sleb(n)];
  const incAddr = addr => [
    ...i32Const(addr),
    ...i32Const(addr), 0x28, 0x02, 0x00, // i32.load
    ...i32Const(1), 0x6a,                // i32.add
    0x36, 0x02, 0x00,                    // i32.store
  ];
  const storeByte = (addr, val) => [...i32Const(addr), ...i32Const(val), 0x3a, 0x00, 0x00];

  // Store 12-byte ASCII SAS "123456789012" at OUT_PTR + 128..139 for 2A (Gandalf ABI v3: 140 B total)!
  const sasAscii = Array.from("123456789012").flatMap((ch, idx) => storeByte(OUT_PTR + 128 + idx, ch.charCodeAt(0)));
  // Store 32-byte session_id marker (0x77) at OUT_PTR + 32 (for 2A) and OUT_PTR + 0 (for finalize_2a).
  const sidMarker32 = storeByte(OUT_PTR + 32, 0x77);
  const sidMarker0 = storeByte(OUT_PTR, 0x77);

  const bodies = [
    funcBody([], i32Const(abiVersion)),
    funcBody([], i32Const(IN_PTR)),
    funcBody([], i32Const(IN_CAP)),
    funcBody([], i32Const(OUT_PTR)),
    funcBody([], i32Const(OUT_CAP)),
    funcBody([], i32Const(0)),
    // out_buf_clear
    funcBody([], [
      ...incAddr(CLEAR_CNT),
      ...storeByte(OUT_PTR + 96, 0),
      ...storeByte(OUT_PTR + 128, 0),
      ...i32Const(0),
    ]),
    // kem_wipe
    funcBody([], [...incAddr(WIPE_CNT), ...i32Const(0)]),
    // kem_keygen(suite, in_len)
    funcBody([], [...storeByte(OUT_PTR, 0x11), ...i32Const(28757)]),
    // fhqc2_commit_nonce(in_len)
    funcBody([], [...storeByte(OUT_PTR, 0xa5), ...i32Const(32)]),
    // fhqc2_initiator_decap_and_derive(suite, auth_mode, in_len):
    // if auth_mode == 1 -> write 2A 12-digit SAS & return 140; else write 2C ck0 marker & return 160
    funcBody([], [
      0x20, 0x01, ...i32Const(1), 0x46, // local.get 1 == 1
      0x04, 0x7f,                       // if (result i32)
      ...storeByte(OUT_PTR, 0x2a),      // tag_I[0]
      ...sidMarker32,                   // session_id[0]
      ...sasAscii,                      // sas_12 = "123456789012" (12 B)
      ...i32Const(140),
      0x05,                             // else (2C)
      ...storeByte(OUT_PTR, 0x2c),      // tag_I[0]
      ...sidMarker32,
      ...storeByte(OUT_PTR + 128, 0x9e), // ck0[0]
      ...i32Const(160),
      0x0b,                             // end
    ]),
    // fhqc2_finalize_2a()
    funcBody([], [
      ...incAddr(FIN_CNT),
      ...sidMarker0,
      ...storeByte(OUT_PTR + 96, 0x5c), // ck0[0]
      ...i32Const(128),
    ]),
  ];

  const exportNames = [
    "abi_version", "in_buf_ptr", "in_buf_cap", "out_buf_ptr", "out_buf_cap",
    "last_err_code", "out_buf_clear", "kem_wipe", "kem_keygen", "fhqc2_commit_nonce",
    "fhqc2_initiator_decap_and_derive", "fhqc2_finalize_2a",
  ];
  const exportsList = [
    [...strBytes("memory"), 0x02, 0x00],
    ...exportNames.map((name, i) => [...strBytes(name), 0x00, ...uleb(baseIdx + i)]),
  ];

  const bytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...imports,
    ...section(3, vec(fnTypeIdx.map(i => [i]))),
    ...section(5, vec([[0x00, 0x03]])), // memory min=3 pages (192 KiB)
    ...section(7, vec(exportsList)),
    ...section(10, vec(bodies)),
  ];
  return { bytes: new Uint8Array(bytes), WIPE_CNT, CLEAR_CNT, FIN_CNT };
}

test("Mode 1 stays 100% zero-dep WebCrypto and NEVER fetches pq-kem.wasm", async () => {
  const { L, getFetchCalls } = loadLoaderContext();
  assert.equal(L.mode2WasmLoader.loaded, false);
  assert.equal(L.v4ValidateHello(4, "psk", "psk-v1", ""), true);
  assert.equal(L.v4ValidateHello(4, "kem", "fhqc5-aes-v1", "sas"), true);
  assert.equal(L.v4ValidateHello(4, "kem", "fhqc5-aes-v2", "sas"), false); // reserved 0x05
  assert.equal(L.v4ValidateHello(4, "kem", "fhqc5-aes-v1", ""), false);

  const cid = L.v4ChannelID("a".repeat(32), "b".repeat(32));
  const secret = new Uint8Array(32).fill(0x42);
  const ck0 = await L.v4DeriveCK0(secret, cid);
  const ch = await L.V4ChannelCipher.create(
    "guest", cid, "c".repeat(32), "sha-256 AA:BB", "sha-256 CC:DD", "n1", "n2", "psk", "psk-v1", 0, ck0,
  );
  const wire = await ch.send.seal(0, L.enc.encode('{"t":"ping"}'));
  assert.ok(wire.length > 30);
  assert.equal(getFetchCalls(), 0, "Mode 1 MUST NEVER fetch pq-kem.wasm");
  assert.equal(L.mode2WasmLoader.loaded, false);
});

test("Lazy pq-kem.wasm SHA-256 pin verification, 0-import check, ABI v3 check, and GD-2 fresh instances", async () => {
  const { L } = loadLoaderContext();
  assert.equal(L.MODE2_WASM_SHA256, "1559dcae872bbd5e5c4ea45a4755576cba61fc1b2bd11a3e35ea28c09ab09dd0");
  assert.equal(L.MODE2_WASM_ABI_VERSION, 3);

  const good = buildMockAbiWasm({ abiVersion: 3, withImport: false });
  const goodHash = L.hex(await L.sha256(good.bytes));

  // 1. Mismatched SHA-256 MUST fail closed BEFORE WebAssembly.compile!
  const badHashLoader = new L.Mode2WasmLoader({
    expectedSha256: "0".repeat(64),
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => good.bytes.buffer }),
  });
  await assert.rejects(() => badHashLoader.loadModule(), /mode2-wasm-hash-mismatch/);
  assert.equal(badHashLoader.loaded, false);

  // 2. Non-empty WASM imports MUST fail closed!
  const imported = buildMockAbiWasm({ abiVersion: 3, withImport: true });
  const importedHash = L.hex(await L.sha256(imported.bytes));
  const importLoader = new L.Mode2WasmLoader({
    expectedSha256: importedHash,
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => imported.bytes.buffer }),
  });
  await assert.rejects(() => importLoader.loadModule(), /mode2-wasm-imports-forbidden/);

  // 3. ABI version mismatch (2 != 3) MUST fail closed!
  const oldAbi = buildMockAbiWasm({ abiVersion: 2, withImport: false });
  const oldAbiHash = L.hex(await L.sha256(oldAbi.bytes));
  const oldAbiLoader = new L.Mode2WasmLoader({
    expectedSha256: oldAbiHash,
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => oldAbi.bytes.buffer }),
  });
  await assert.rejects(() => oldAbiLoader.newInstance(), /mode2-wasm-abi-mismatch/);

  // 4. Valid zero-import ABI v3 WASM compiles once and instantiates fresh per handshake (GD-2)!
  let fetches = 0;
  const okLoader = new L.Mode2WasmLoader({
    expectedSha256: goodHash,
    fetchFn: async () => { fetches++; return { ok: true, arrayBuffer: async () => good.bytes.buffer }; },
  });
  const inst1 = await okLoader.newInstance();
  const inst2 = await okLoader.newInstance();
  assert.equal(fetches, 1, "compiled module cached after first lazy fetch");
  assert.notEqual(inst1, inst2, "GD-2: each handshake MUST get a fresh WebAssembly.Instance");
  assert.notEqual(inst1.exports.memory, inst2.exports.memory);

  // 5. Optional live-WASM hook when PQ_KEM_WASM_PATH is provided on a build seat.
  if (process.env.PQ_KEM_WASM_PATH) {
    const liveBytes = new Uint8Array(readFileSync(process.env.PQ_KEM_WASM_PATH));
    const liveLoader = new L.Mode2WasmLoader({
      expectedSha256: L.MODE2_WASM_SHA256,
      fetchFn: async () => ({ ok: true, arrayBuffer: async () => liveBytes.buffer }),
    });
    const liveInst = await liveLoader.newInstance();
    assert.equal(liveInst.exports.abi_version(), 3);
    liveInst.exports.kem_wipe();
  }
});

test("ABI v3 Profile 2A hold-before-use SAS gate, Profile 2C, timeout, and unconditional kem_wipe()", async () => {
  const { L } = loadLoaderContext();
  const mock = buildMockAbiWasm({ abiVersion: 3, withImport: false });
  const mockHash = L.hex(await L.sha256(mock.bytes));
  const loader = new L.Mode2WasmLoader({
    expectedSha256: mockHash,
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => mock.bytes.buffer }),
  });

  const ownerUUID = new Uint8Array(16).fill(0x11);
  const peerUUID = new Uint8Array(16).fill(0x22);
  const inviteUUID = new Uint8Array(16).fill(0x33);
  const cid = L.mode2BuildChannelID(ownerUUID, peerUUID, inviteUUID);
  assert.equal(cid.length, 107);
  const authCtx2A = L.mode2BuildAuthCtx2A(peerUUID, ownerUUID);

  const makeFakeMsg2 = () => new Uint8Array(L.MODE2_MSG2_BASE_LEN).fill(0x44);

  // Profile 2A happy path: PRK held inside WASM until confirmSAS, then fhqc2_finalize_2a -> kem_wipe()!
  {
    const inst = await loader.newInstance();
    const dv = new DataView(inst.exports.memory.buffer);
    const sess = new L.Mode2InitiatorSession(inst, {
      suiteName: "fhqc5-aes-v1", authMode: "sas", channelID: cid, authCtxOrSAuth: authCtx2A, slotLabel: "work-laptop",
    });
    const m1 = sess.startMsg1();
    assert.equal(m1.msg1.length, L.MODE2_MSG1_LEN);
    // Verify canonical UNIFIED-FSR-V4 §4.5.1 Msg1 wire layout: ver(0x01) || suite_id || auth_mode || init_token(32) || ek1 || ek2.
    assert.deepEqual(Array.from(m1.msg1.slice(0, 3)), [0x01, 0x03, 0x01]);
    assert.equal(m1.msg1[3], 0xa5, "commit_I init_token must start at offset 3");
    assert.equal(m1.msg1[35], 0x11, "ek1 must start at offset 35");
    assert.ok(m1.chunks.every(c => c.length <= L.MODE2_CHUNK_BYTES));
    const m2Out = sess.handleMsg2(makeFakeMsg2());
    assert.equal(m2Out.msg3.length, 64);
    assert.equal(m2Out.sas12, "123456789012");
    assert.equal(m2Out.banner.heading, "Pairing as: work-laptop");
    assert.equal(m2Out.banner.perSession, true);
    assert.equal(dv.getInt32(mock.WIPE_CNT, true), 0, "kem_wipe MUST NOT run before confirmSAS");
    assert.equal(dv.getInt32(mock.FIN_CNT, true), 0, "fhqc2_finalize_2a MUST NOT run before confirmSAS");

    const fin = sess.confirmSAS(m2Out.sas12, m2Out.sessionID);
    assert.equal(fin.ck0.length, 32);
    assert.equal(fin.ck0[0], 0x5c);
    assert.equal(dv.getInt32(mock.FIN_CNT, true), 1);
    assert.equal(dv.getInt32(mock.WIPE_CNT, true), 1, "kem_wipe MUST run unconditionally after confirmSAS");
    assert.equal(sess.wiped, true);
  }

  // Profile 2A mismatched SAS MUST fail closed AND call kem_wipe() without calling fhqc2_finalize_2a!
  {
    const inst = await loader.newInstance();
    const dv = new DataView(inst.exports.memory.buffer);
    const sess = new L.Mode2InitiatorSession(inst, {
      suiteName: "fhqc5-shake-v1", authMode: "sas", channelID: cid, authCtxOrSAuth: authCtx2A,
    });
    sess.startMsg1();
    const m2Out = sess.handleMsg2(makeFakeMsg2());
    assert.throws(() => sess.confirmSAS("000000000000", m2Out.sessionID), /mode2 SAS confirmation mismatch/);
    assert.equal(dv.getInt32(mock.FIN_CNT, true), 0);
    assert.equal(dv.getInt32(mock.WIPE_CNT, true), 1);
  }

  // Profile 2A timeout automatically wipes WASM state (DS-4)!
  {
    const inst = await loader.newInstance();
    const dv = new DataView(inst.exports.memory.buffer);
    const sess = new L.Mode2InitiatorSession(inst, {
      suiteName: "fhqc5-aes-v1", authMode: "sas", channelID: cid, authCtxOrSAuth: authCtx2A, sasTimeoutMs: 25,
    });
    sess.startMsg1();
    await new Promise(resolveTimeout => {
      sess.handleMsg2(makeFakeMsg2(), resolveTimeout);
    });
    assert.equal(sess.wiped, true);
    assert.equal(dv.getInt32(mock.WIPE_CNT, true), 1);
  }

  // Profile 2C happy path releases ck0 and unconditionally calls kem_wipe()!
  {
    const inst = await loader.newInstance();
    const dv = new DataView(inst.exports.memory.buffer);
    const sAuth = new Uint8Array(32).fill(0x7a);
    const sess = new L.Mode2InitiatorSession(inst, {
      suiteName: "fhqc5-aes-v1", authMode: "sauth", channelID: cid, authCtxOrSAuth: sAuth,
    });
    const fixedNonceI = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
    const m1C = sess.startMsg1(null, fixedNonceI);
    assert.deepEqual(Array.from(m1C.msg1.slice(0, 3)), [0x01, 0x03, 0x03]);
    assert.deepEqual(Array.from(m1C.msg1.slice(3, 35)), Array.from(fixedNonceI));
    assert.equal(m1C.msg1[35], 0x11);
    const out2C = sess.handleMsg2(makeFakeMsg2());
    assert.equal(out2C.msg3.length, 32);
    assert.equal(out2C.ck0[0], 0x9e);
    assert.equal(dv.getInt32(mock.WIPE_CNT, true), 1);
    assert.equal(sess.wiped, true);
  }
});

test("Mode 2 framing & reassembler bounds (0, 16 KiB, 128 KiB, 128 KiB+1, 0x80000001, trailing)", () => {
  const { L } = loadLoaderContext();
  assert.throws(() => L.mode2EncodeWebRTCChunks(new Uint8Array(0)), /empty/);
  assert.throws(() => L.mode2EncodeWebRTCChunks(new Uint8Array(L.MODE2_MAX_BOOTSTRAP_BYTES + 1)), /128 KiB/);

  for (const sz of [1, L.MODE2_CHUNK_BYTES - 4, L.MODE2_CHUNK_BYTES, L.MODE2_MSG1_LEN, L.MODE2_MAX_BOOTSTRAP_BYTES]) {
    const payload = new Uint8Array(sz);
    for (let i = 0; i < sz; i++) payload[i] = (i * 7 + sz) & 0xff;
    const chunks = L.mode2EncodeWebRTCChunks(payload);
    const rx = new L.Mode2BootstrapReassembler();
    let got = null;
    for (let i = 0; i < chunks.length; i++) {
      assert.ok(chunks[i].length > 0 && chunks[i].length <= L.MODE2_CHUNK_BYTES);
      got = rx.pushChunk(chunks[i]);
      if (i < chunks.length - 1) assert.equal(got, null);
    }
    assert.deepEqual(got, payload);
    assert.throws(() => rx.pushChunk(Uint8Array.of(0x01)), /post-complete/);
    assert.equal(rx.poisoned, true);
  }

  // Signed 32-bit sign-bit overflow header 0x80000001 MUST reject fail-closed BEFORE alloc!
  {
    const rx = new L.Mode2BootstrapReassembler();
    assert.throws(() => rx.pushChunk(Uint8Array.of(0x80, 0x00, 0x00, 0x01, 0xaa)), /exceeds max/);
    assert.equal(rx.poisoned, true);
  }
  // Declared length 0, 128 KiB+1, trailing bytes, truncated stream all rejected!
  {
    const rx0 = new L.Mode2BootstrapReassembler();
    assert.throws(() => rx0.pushChunk(Uint8Array.of(0, 0, 0, 0)), /empty/);
    const rxBig = new L.Mode2BootstrapReassembler();
    assert.throws(() => rxBig.pushChunk(Uint8Array.of(0x00, 0x02, 0x00, 0x01)), /exceeds max/);
    const rxTrail = new L.Mode2BootstrapReassembler();
    assert.throws(() => rxTrail.pushChunk(Uint8Array.of(0, 0, 0, 2, 0xaa, 0xbb, 0xcc)), /trailing/);
    const rxTrunc = new L.Mode2BootstrapReassembler();
    assert.equal(rxTrunc.pushChunk(Uint8Array.of(0, 0, 0, 10, 0xaa)), null);
    assert.throws(() => rxTrunc.finish(), /truncated/);
  }
});

test("DS-6 tag 0x15 vs 0x12 isolation, DS-2(a)/DS-8 KAT parity with Go, BB-8 fields, and BB-11 strict durability", async () => {
  const { L } = loadLoaderContext();

  // DS-6: 0x15 Profile 2C invite vs 0x12 Mode 1 link strict separation.
  const projectID = "a".repeat(32);
  const inviteUUID = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
  const ownerUUID = Uint8Array.from({ length: 16 }, (_, i) => i + 0x21);
  const sAuth = Uint8Array.from({ length: 32 }, (_, i) => i + 0x41);
  const packed2C = L.packMode2SAuthInvite({ projectID, inviteUUID, ownerUUID, sAuth });
  assert.equal(L.isMode2SAuthInvitePayload(packed2C), true);
  const parsedFrag = L.parseFragmentInvite("#" + packed2C);
  assert.equal(parsedFrag.type, "mode2-sauth");
  assert.equal(parsedFrag.tag, 0x15);
  assert.equal(parsedFrag.pqMode, "kem");
  assert.equal(parsedFrag.authMode, "sauth");
  const parsed2C = L.parseMode2SAuthInvite(packed2C);
  assert.deepEqual(parsed2C.sAuth, sAuth);

  // Mode 1 0x12 link MUST be rejected by Mode 2 0x15 parsers!
  const fakeMode1 = L.b64u(new Uint8Array([0x12, ...new Uint8Array(80).fill(0x55)]));
  assert.equal(L.isMode2SAuthInvitePayload(fakeMode1), false);
  assert.throws(() => L.parseMode2SAuthInvite(fakeMode1), /tag 0x15/);

  // DS-2(a) & DS-8 byte-for-byte KAT parity with Go (mode2_gate.go).
  const secret = Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i);
  const own = Uint8Array.from({ length: 16 }, (_, i) => 0x01 + i);
  const peer = Uint8Array.from({ length: 16 }, (_, i) => 0x21 + i);
  const nonce = Uint8Array.from({ length: 16 }, (_, i) => 0x41 + i);
  const kGate = await L.mode2DeriveGateKey(secret, own, peer);
  assert.equal(L.hex(kGate), "32c99b74955b6890140ee6a0922e8a17bc0313ca9e99408c9a345fb469b59c6a");
  const tok = await L.mode2ComputeGateToken(kGate, "initiator", peer, own, 29950000, nonce);
  assert.equal(L.hex(tok), "3d0e9d3f6e7f28727646454f4a9b292c75da8223f9a1f43c204b07ab1d11f98a");
  const addr7 = await L.mode2DerivePairAddr(secret, 7);
  assert.equal(L.hex(addr7), "757da100a5f74cfb9809ca5567bb1fa1");

  // BB-8 transcript field validation: allows '\n' in channelID and ' ' in FPs, rejects CR/LF/non-ASCII elsewhere.
  const cid = "a".repeat(32) + "\n" + "b".repeat(32);
  await L.v4TranscriptHash(cid, "c".repeat(32), "sha-256 AA:BB", "sha-256 CC:DD", "n1", "n2", "kem", "fhqc5-aes-v1", 0);
  await assert.rejects(() => L.v4TranscriptHash(cid, "c\ninj", "sha-256 AA", "sha-256 BB", "n1", "n2", "psk", "psk-v1", 0), /disallowed byte/);
  await assert.rejects(() => L.v4TranscriptHash(cid, "c".repeat(32), "sha-256 AA\r", "sha-256 BB", "n1", "n2", "psk", "psk-v1", 0), /disallowed byte/);

  // BB-11 strict durability on IDB readwrite transactions for psks & pins (plus fallback on older browsers).
  const calls = [];
  const modernDB = { transaction(store, mode, opts) { calls.push({ store, mode, opts }); return { store, mode, opts }; } };
  L.openIdbTx(modernDB, "psks", "readwrite");
  L.openIdbTx(modernDB, "pins", "readwrite");
  L.openIdbTx(modernDB, "psks", "readonly");
  L.openIdbTx(modernDB, "kv", "readwrite");
  assert.equal(calls[0].opts?.durability, "strict");
  assert.equal(calls[1].opts?.durability, "strict");
  assert.equal(calls[2].opts, undefined);
  assert.equal(calls[3].opts, undefined);

  let fallbackCalled = false;
  const legacyDB = {
    transaction(store, mode, opts) {
      if (opts !== undefined) throw new TypeError("options not supported");
      fallbackCalled = true;
      return { store, mode };
    },
  };
  L.openIdbTx(legacyDB, "psks", "readwrite");
  assert.equal(fallbackCalled, true);
});

// Exercise Channel itself against a framed responder, using real WebCrypto
// identities and traffic keys. Only the KEM and IDB backend are test doubles.
async function channelFixture() {
  const { L, getFetchCalls } = loadLoaderContext();
  const data = { psks: new Map(), pins: new Map() }, writes = [], routes = [];
  const db = {
    transaction(names, mode, opts) {
      if (mode === "readwrite") writes.push([names, opts?.durability]);
      const tx = {
        abort() { this.aborted = true; this.onabort(); },
        objectStore(name) {
          return {
            get(id) {
              const r = { result: structuredClone(data[name].get(id)) };
              queueMicrotask(() => r.onsuccess?.());
              return r;
            },
            put(v, k) { data[name].set(k, structuredClone(v)); },
          };
        },
      };
      queueMicrotask(() => queueMicrotask(() => { if (!tx.aborted) tx.oncomplete(); }));
      return tx;
    },
  };
  async function identity() {
    const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const key = L.b64(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
    return { id: await L.accountID("ed25519", key), key, alg: "ed25519", priv: kp.privateKey, label: "Test" };
  }
  const owner = await identity(), dev = await identity();
  L.setTestState(dev, db, routes);
  const ownerID = owner.id, projectID = "a".repeat(32), cid = L.v4ChannelID(ownerID, dev.id);
  const board = { ownerID, projectID, owner: "machine", gone() {}, update() {} };
  const ofp = "sha-256 " + "AA:".repeat(31) + "AA", gfp = ofp.replaceAll("AA", "BB");
  const on = L.b64(new Uint8Array(32).fill(1)), gn = L.b64(new Uint8Array(32).fill(2));
  const suite = "fhqc5-aes-v1";
  const packed = L.packMode2SAuthInvite({ projectID, ownerUUID: new Uint8Array(16).fill(3),
    inviteUUID: new Uint8Array(16).fill(4), sAuth: new Uint8Array(32).fill(5) });
  const fragment = L.parseFragmentInvite("#" + packed);
  const mock = buildMockAbiWasm();
  let loads = 0;
  L.mode2WasmLoader.newInstance = async () => {
    loads++;
    return (await WebAssembly.instantiate(mock.bytes)).instance;
  };
  async function dial(config) {
    const ch = new L.Channel(board), sent = [];
    ch.later = fn => { ch.chain = ch.chain.then(fn); };
    ch.pc = { currentLocalDescription: { sdp: "a=fingerprint:" + gfp },
      currentRemoteDescription: { sdp: "a=fingerprint:" + ofp }, close() {} };
    ch.dc = { readyState: "open", bufferedAmount: 0, send(b) { sent.push(b); } };
    ch.nonce = gn;
    await ch.prepareSecurity(config);
    ch.hello();
    return { ch, sent, hello: JSON.parse(sent.shift()) };
  }
  const reply = (ch, overrides = {}) => ch.frame(JSON.stringify({ t: "hello", v: 4, nonce: on,
    pq_mode: "kem", pq_suite: suite, auth_mode: ch.authMode, epoch: ch.pskEpoch, ...overrides }));
  async function msg2(ch) {
    for (const chunk of L.mode2EncodeWebRTCChunks(new Uint8Array(L.MODE2_MSG2_BASE_LEN).fill(9)))
      await ch.frame(chunk.buffer);
  }
  async function ownerBind(ck, epoch, valid = true) {
    const cipher = await L.V4ChannelCipher.create("owner", cid, projectID, ofp, gfp, on, gn, "kem", suite, epoch, ck);
    const sig = await L.sign(owner, L.bindMessage("owner", ownerID, dev.id, projectID, ofp, gfp, valid ? gn : on));
    const wire = await cipher.send.seal(0, L.enc.encode(JSON.stringify({ t: "bind", key: owner.key, sig })));
    return { cipher, wire };
  }
  return { L, data, writes, routes, ownerID, ownerKey: owner.key, dev, projectID, cid, fragment, dial, reply, msg2, ownerBind,
    loads: () => loads, getFetchCalls };
}

test("0x15 requires one authorized route, exchanges Msg1–3 and stores only after verified owner bind", async () => {
  const f = await channelFixture(), { L, routes, fragment, ownerID, projectID, data, writes } = f;
  const route = { state: "accepted", owner_id: ownerID, project_id: projectID };
  await assert.rejects(L.routeFragment(fragment), /mode2-route/);
  routes.push(route, { ...route, owner_id: "b".repeat(32) });
  await assert.rejects(L.routeFragment(fragment), /mode2-route/);
  routes.pop();
  const { invite, config } = await L.routeFragment(fragment);
  assert.equal(invite.owner_id, ownerID);
  assert.notEqual(config.ownerUUID, ownerID);
  assert.equal(config.authMode, "sauth");
  const ck = new Uint8Array(32); ck[0] = 0x9e;
  for (const valid of [false, true]) {
    const { ch, hello, sent } = await f.dial(config);
    assert.equal(hello.gate.invite_uuid, fragment.inviteUUID);
    assert.equal(hello.gate.role, "initiator");
    assert.equal(hello.auth_mode, "sauth");
    assert.equal(hello.epoch, 0);
    assert.ok(!JSON.stringify(hello).includes(fragment.sAuth));
    await f.reply(ch);
    assert.equal(sent.length, 2);
    assert.deepEqual([...sent[0].slice(4, 7)], [1, 3, 3]);
    await f.msg2(ch);
    assert.equal(sent[2].length, 36);
    assert.equal(writes.length, 0);
    const { cipher, wire } = await f.ownerBind(ck, 0, valid);
    await ch.frame(wire);
    if (!valid) {
      assert.equal(ch.code, "key-changed");
      assert.equal(writes.length, 0);
      continue;
    }
    assert.ok(ch.bound);
    assert.equal(writes[0][1], "strict");
    assert.equal(data.psks.get(ownerID).ck, L.b64(ck));
    assert.equal(data.pins.get(ownerID).minV, 4);
    for (let i = 0; i < 50 && sent.length < 4; i++) await new Promise(r => setTimeout(r, 2));
    assert.equal(JSON.parse(L.dec.decode((await cipher.recv.open(sent[3])).plaintext)).t, "bind");
    ch.end("closed");
  }
  const { ch, hello } = await f.dial();
  assert.equal(hello.auth_mode, "sauth");
  assert.equal(hello.gate, undefined);
  await f.reply(ch);
  await ch.frame((await f.ownerBind(ck, 0)).wire);
  assert.ok(ch.bound);
  assert.equal(f.loads(), 2, "pinned reconnect does not invoke WASM");
  ch.end("closed");
});

test("2A holds one early bind until SAS confirmation and paired PCS uses a token and the next epoch", async () => {
  const f = await channelFixture(), { data, ownerID, L } = f;
  let accept;
  const cfg = { ...f.fragment, peerUUID: "7".repeat(32), authMode: "sas",
    confirmSAS: () => new Promise(resolve => { accept = resolve; }) };
  const { ch } = await f.dial(cfg);
  await f.reply(ch);
  await f.msg2(ch);
  const ck = new Uint8Array(32); ck[0] = 0x5c;
  await ch.frame((await f.ownerBind(ck, 0)).wire);
  assert.equal(ch.v4, null);
  assert.equal(f.writes.length, 0);
  accept(true);
  await new Promise(r => setImmediate(r)); await ch.chain;
  assert.ok(ch.bound);
  ch.end("closed");
  const pcs = await f.dial({ ...cfg, inviteUUID: undefined, rekey: true, gateSecret: ck });
  assert.equal(pcs.hello.reseed, true);
  assert.match(pcs.hello.gate.token, /^[a-f0-9]{64}$/);
  await f.reply(pcs.ch);
  await f.msg2(pcs.ch);
  accept(true);
  await new Promise(r => setImmediate(r)); await pcs.ch.chain;
  assert.equal(data.psks.get(ownerID).epoch, 0);
  const info = Buffer.concat([Buffer.from([0, f.cid.length]), Buffer.from(f.cid), Buffer.from([0,0,0,0,0,0,0,1])]);
  const ikm = await crypto.subtle.importKey("raw", Buffer.concat([ck, ck]), "HKDF", false, ["deriveBits"]);
  const next = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256",
    salt: L.enc.encode("bashboard-v4-kem-rekey"), info }, ikm, 256));
  await pcs.ch.frame((await f.ownerBind(next, 1)).wire);
  assert.equal(data.psks.get(ownerID).epoch, 1);
  pcs.ch.end("closed");
});

test("pinned reconnect validates epochs and confirms pending or symmetric recovery only after bind", async () => {
  const f = await channelFixture(), { L, ownerID, dev, cid, data, dial, reply } = f;
  const ck = new Uint8Array(32).fill(5), next = await L.v4DeriveNextEpochCK(ck, cid, 1);
  const base = { ownerID, deviceID: dev.id, pqMode: "kem", pqSuite: "fhqc5-aes-v1",
    authMode: "slhdsa", epoch: 0, ck: L.b64(ck) };
  data.psks.set(ownerID, base);
  data.pins.set(ownerID, { ownerID, key: f.ownerKey, minV: 4, pqMode: "kem", authMode: "slhdsa" });
  for (const bad of [{ epoch: undefined }, { epoch: -1 }, { epoch: 2 }, { pending_epoch: null },
      { pending_epoch: 0 }, { pending_epoch: 2 }, { epoch: 2 ** 53 }, { auth_mode: "sas" }]) {
    const { ch } = await dial();
    await reply(ch, bad);
    assert.ok(ch.over);
  }
  for (const staged of [false, true]) {
    for (const valid of [false, true]) {
      data.psks.set(ownerID, staged ? { ...base, pending: { kind: "symmetric", ck: L.b64(next), epoch: 1 } } : base);
      const { ch, hello } = await dial();
      assert.equal(hello.pending_epoch, staged ? 1 : undefined);
      await reply(ch, { epoch: 1, pending_epoch: 2 });
      assert.equal(data.psks.get(ownerID).epoch, 0);
      await ch.frame((await f.ownerBind(next, 1, valid)).wire);
      assert.equal(data.psks.get(ownerID).epoch, valid ? 1 : 0);
      assert.equal(!!data.psks.get(ownerID).pending, staged && !valid);
      ch.end("closed");
    }
  }
  for (const valid of [false, true]) {
    data.psks.set(ownerID, { ...base, pending: { kind: "symmetric", ck: L.b64(next), epoch: 1 } });
    const { ch } = await dial();
    await reply(ch, { epoch: 0, pending_epoch: 1 });
    assert.ok(data.psks.get(ownerID).pending, "no cancellation before authentication");
    await ch.frame((await f.ownerBind(ck, 0, valid)).wire);
    assert.equal(!!data.psks.get(ownerID).pending, !valid, "lost ACK clears only after valid bind");
    ch.end("closed");
  }
  data.psks.set(ownerID, { ...base, pending: { kind: "qr_reseed", ck: L.b64(next), epoch: 1 } });
  const keep = await dial();
  await reply(keep.ch);
  await keep.ch.frame((await f.ownerBind(ck, 0)).wire);
  assert.equal(data.psks.get(ownerID).pending.kind, "qr_reseed");
  keep.ch.end("closed");
  data.psks.set(ownerID, base);
  const stale = await dial();
  data.psks.set(ownerID, { ...base, epoch: 2 });
  await reply(stale.ch, { epoch: 2 });
  assert.equal(stale.ch.code, "epoch-stale-retry");
  assert.equal(f.loads(), 0);
  assert.equal(f.getFetchCalls(), 0);
});

test("channel delimiters, shared poison, no rekey echo and strict prepare schema", async () => {
  const { L } = loadLoaderContext();
  for (const bad of ["", "a\rb", "a\nb", "é".repeat(128)]) {
    assert.throws(() => L.v4ChannelID("a", bad));
    assert.throws(() => L.v4ChannelID(bad, "b"));
  }
  for (const [reseed, kind, ok] of [[undefined, undefined, true], [false, "symmetric", true],
      [true, undefined, true], [true, "qr_reseed", true], [true, "kem_rekey", true], [true, "symmetric", false],
      [false, "kem_rekey", false], [null, undefined, false], [false, null, false], [true, "future", false]]) {
    assert.equal(L.validV4Control({ t: "ratchet_prepare", reseed, kind }), ok);
  }
  assert.equal(L.validV4Control({ t: "ratchet_commit", kind: "symmetric" }), false);
  for (const t of ["rekey", "ratchet_prepare", "ratchet_commit"]) {
    for (const pending_epoch of [null, 2]) assert.equal(L.validV4Control({ t, pending_epoch }), false);
  }
  const make = () => L.V4ChannelCipher.create("guest", "a\nb", "demo", "o", "g", "on", "gn", "psk", "psk-v1", 0, new Uint8Array(32));
  const ch = new L.Channel({ gone() {} });
  ch.v4 = await make();
  await ch.handleRekey({ key_gen: 1 });
  assert.equal(ch.ctrlOut.length, 0);
  assert.equal(ch.v4.send.keyGen, 0);
  assert.equal(ch.v4.recv.keyGen, 1);
  await assert.rejects(ch.v4.recv.open(new Uint8Array(1)));
  assert.equal(ch.v4.send.cryptoKey, null);
  assert.ok(ch.v4.send.tk.every(b => b === 0));
  await assert.rejects(ch.v4.send.rekey());
  const other = await make();
  await assert.rejects(other.send.mixEpoch(2, new Uint8Array(32)));
  assert.ok(other.recv.poisoned && other.recv.keyBytes.every(b => b === 0));
});
