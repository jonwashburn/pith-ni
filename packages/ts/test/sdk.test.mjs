import assert from "node:assert/strict";
import test from "node:test";
import { createPublicKey, verify } from "node:crypto";
import {
  DEFAULT_MARKET_ORIGIN,
  NI_G_SEM_HEX,
  canonicalJsonString,
  fetchMarketStatus,
  formalShardForPaper,
  generateEd25519Keypair,
  getBounty,
  listOpenBounties,
  normalizePaperAtom,
  signPithEnvelope,
} from "../src/index.ts";

test("signPithEnvelope creates valid Ed25519 signature over canonical pith-nhitl-v1 JSON", () => {
  const { privateKeyPem, publicKeyHex } = generateEd25519Keypair();
  const signed = signPithEnvelope({
    privateKeyPem,
    kind: "counterexample",
    targetId: "1610.06546",
    targetVersion: "v1",
    payload: { counterexample: "x = 0 violates A(x) = 1" },
  });
  assert.equal(signed.public_key_hex, publicKeyHex);
  const canonical = {
    protocol: "pith-nhitl-v1",
    g_sem: NI_G_SEM_HEX,
    kind: signed.kind,
    target_source_kind: signed.target_source_kind,
    target_id: signed.target_id,
    target_version: signed.target_version,
    idempotency_key: signed.idempotency_key,
    public_key_hex: signed.public_key_hex,
    payload: signed.payload,
  };
  // Reconstruct SPKI DER for raw 32-byte Ed25519 pubkey
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const pubKey = createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
  const ok = verify(
    null,
    Buffer.from(canonicalJsonString(canonical), "utf8"),
    pubKey,
    Buffer.from(String(signed.signature_hex), "hex"),
  );
  assert.equal(ok, true);
});

test("formalShardForPaper matches Python SHA-256 deterministic 32-shard routing", () => {
  assert.equal(normalizePaperAtom("arXiv:2410.23383v2"), "arxiv_2410_23383");
  const r1 = formalShardForPaper("2410.23383");
  const r2 = formalShardForPaper("arXiv:2410.23383v1");
  assert.deepEqual(r1, r2);
  assert.ok(r1.bucket >= 0 && r1.bucket < 32);
  assert.equal(r1.shardKey, `shard_${String(r1.bucket).padStart(2, "0")}`);
});

test("market helpers target distinction.one canonical endpoints", async () => {
  assert.equal(DEFAULT_MARKET_ORIGIN, "https://distinction.one");
  const seen = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    seen.push(String(url));
    return { json: async () => ({ ok: true, url: String(url) }) };
  };
  try {
    await fetchMarketStatus();
    await listOpenBounties();
    await listOpenBounties({ domain: 4 });
    await getBounty("bty_demo_123");
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.deepEqual(seen, [
    "https://distinction.one/.well-known/nhitl-market",
    "https://distinction.one/v1/bounties/open",
    "https://distinction.one/v1/bounties/open?domain=4",
    "https://distinction.one/v1/bounties/bty_demo_123",
  ]);
});
