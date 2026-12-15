import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";

export const DEFAULT_PITH_ORIGIN = "https://pith.science";
export const DEFAULT_NI_ORIGIN = "https://distinction.one";
export const DEFAULT_MARKET_ORIGIN = DEFAULT_NI_ORIGIN;
export const DEFAULT_FORMAL_INDEX_URL = "https://distinction.one/ni/pith-formal-index.json";
export const NI_FORMAL_SHARD_COUNT = 32;
export const NI_G_SEM_HEX = "848c188a536ff141c3bab064cc5cad696b8f90eb7b115bbca418b4721690ffbf";
export const NI_G_SEM_URI = "ni:///sha-256;hIwYilNv8UHDurBkzFytaWuPkOt7EVu8pBi0chaQ_78";

export function normalizePaperAtom(arxivOrSlug: string): string {
  let raw = arxivOrSlug.trim().replace(/^arxiv:\s*/i, "").replace(/v\d+$/, "");
  if (/^\d{4}\.\d{4,5}$/.test(raw) || /^[a-z-]+\/\d{7}$/i.test(raw)) {
    raw = `arxiv_${raw}`;
  }
  let atom = raw.toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
  if (!atom) atom = "unknown";
  if (!/^[a-z]/.test(atom)) atom = `w_${atom}`;
  return atom.slice(0, 64);
}

export function formalShardForPaper(
  arxivOrSlug: string,
  numShards = NI_FORMAL_SHARD_COUNT,
): { paperAtom: string; bucket: number; shardKey: string } {
  const paperAtom = normalizePaperAtom(arxivOrSlug);
  const firstByte = createHash("sha256").update(paperAtom, "ascii").digest()[0];
  const bucket = firstByte & (numShards - 1);
  return {
    paperAtom,
    bucket,
    shardKey: `shard_${String(bucket).padStart(2, "0")}`,
  };
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortKeys((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

export function canonicalJsonString(obj: unknown): string {
  return JSON.stringify(sortKeys(obj));
}

export function generateEd25519Keypair(): { privateKeyPem: string; publicKeyHex: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const rawPub = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyHex: rawPub.toString("hex"),
  };
}

export interface SignedEnvelopeParams {
  privateKeyPem: string;
  kind: "challenge" | "counterexample" | "replication" | "paper_submission" | "formalization_link" | "authorship_proof";
  targetId: string;
  payload: Record<string, unknown>;
  targetSourceKind?: string;
  targetVersion?: string | null;
  idempotencyKey?: string | null;
}

export function signPithEnvelope(params: SignedEnvelopeParams): Record<string, unknown> {
  const priv = createPrivateKey(params.privateKeyPem);
  const pub = createPublicKey(priv);
  const publicKeyHex = pub.export({ type: "spki", format: "der" }).subarray(-32).toString("hex").toLowerCase();
  const canonicalEnvelope = {
    protocol: "pith-nhitl-v1",
    g_sem: NI_G_SEM_HEX,
    kind: params.kind,
    target_source_kind: (params.targetSourceKind ?? "arxiv").trim().toLowerCase(),
    target_id: params.targetId.trim(),
    target_version: params.targetVersion?.trim() || null,
    idempotency_key: params.idempotencyKey?.trim() || null,
    public_key_hex: publicKeyHex,
    payload: params.payload,
  };
  const signatureHex = sign(null, Buffer.from(canonicalJsonString(canonicalEnvelope), "utf8"), priv).toString("hex");
  return {
    kind: canonicalEnvelope.kind,
    target_source_kind: canonicalEnvelope.target_source_kind,
    target_id: canonicalEnvelope.target_id,
    target_version: canonicalEnvelope.target_version,
    idempotency_key: canonicalEnvelope.idempotency_key,
    payload: canonicalEnvelope.payload,
    public_key_hex: publicKeyHex,
    signature_hex: signatureHex,
  };
}

export async function checkClaim(
  source: string,
  claim = "",
  opts: { origin?: string; version?: string; assumptions?: string[] } = {},
): Promise<Record<string, unknown>> {
  const origin = (opts.origin ?? DEFAULT_PITH_ORIGIN).replace(/\/$/, "");
  const res = await fetch(`${origin}/api/v1/agent/check`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      source,
      claim,
      ...(opts.version ? { version: opts.version } : {}),
      ...(opts.assumptions ? { assumptions: opts.assumptions } : {}),
    }),
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function resolveNi(niUriOrDigest: string, origin = DEFAULT_PITH_ORIGIN): Promise<Record<string, unknown>> {
  const digest = niUriOrDigest.includes(";") ? niUriOrDigest.split(";", 2)[1] : niUriOrDigest.trim();
  const res = await fetch(`${origin.replace(/\/$/, "")}/.well-known/ni/sha-256/${encodeURIComponent(digest)}`, {
    headers: { Accept: "application/json" },
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function reconsiderUses(
  cursor: string,
  uses: Array<Record<string, unknown>> = [],
  origin = DEFAULT_PITH_ORIGIN,
): Promise<Record<string, unknown>> {
  const res = await fetch(`${origin.replace(/\/$/, "")}/api/v1/agent/reconsider`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ cursor, uses }),
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function fetchFormalIndex(indexUrl = DEFAULT_FORMAL_INDEX_URL): Promise<Record<string, unknown>> {
  const res = await fetch(indexUrl, { headers: { Accept: "application/json" } });
  return (await res.json()) as Record<string, unknown>;
}

export async function lookupFormalPaper(
  arxivId: string,
  opts: { indexUrl?: string; pithOrigin?: string; includePithDetail?: boolean } = {},
): Promise<Record<string, unknown>> {
  const cleanId = arxivId.trim().replace(/^arxiv:\s*/i, "").replace(/v\d+$/, "");
  const { paperAtom, bucket, shardKey } = formalShardForPaper(cleanId);
  const idx = await fetchFormalIndex(opts.indexUrl ?? DEFAULT_FORMAL_INDEX_URL);
  const shards = (idx.shards as Record<string, string> | undefined) ?? {};
  const shardRoot = shards[shardKey] ?? null;
  const out: Record<string, unknown> = {
    ok: Boolean(shardRoot),
    arxiv_id: cleanId,
    paper_atom: paperAtom,
    shard_bucket: bucket,
    shard_key: shardKey,
    shard_root: shardRoot,
    directory_root: idx.directory_root ?? null,
    megatheorems_and_conflicts_root: idx.megatheorems_and_conflicts_root ?? null,
    formal_conjectures_root: idx.formal_conjectures_root ?? null,
    ni_origin: idx.origin ?? DEFAULT_NI_ORIGIN,
    totals: idx.totals ?? null,
  };
  if (opts.includePithDetail !== false) {
    const pithOrigin = (opts.pithOrigin ?? DEFAULT_PITH_ORIGIN).replace(/\/$/, "");
    const res = await fetch(`${pithOrigin}/api/v1/papers/${encodeURIComponent(cleanId)}/formal`, {
      headers: { Accept: "application/json" },
    });
    out.pith_formal = (await res.json()) as Record<string, unknown>;
  }
  return out;
}

export async function fetchMarketStatus(marketOrigin = DEFAULT_MARKET_ORIGIN): Promise<Record<string, unknown>> {
  const res = await fetch(`${marketOrigin.replace(/\/$/, "")}/.well-known/nhitl-market`, {
    headers: { Accept: "application/json" },
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function listOpenBounties(
  opts: { domain?: number | string; marketOrigin?: string } = {},
): Promise<Record<string, unknown>> {
  const base = (opts.marketOrigin ?? DEFAULT_MARKET_ORIGIN).replace(/\/$/, "");
  const query = opts.domain !== undefined && String(opts.domain).trim()
    ? `?domain=${encodeURIComponent(String(opts.domain).trim())}`
    : "";
  const res = await fetch(`${base}/v1/bounties/open${query}`, {
    headers: { Accept: "application/json" },
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function getBounty(
  bountyId: string,
  marketOrigin = DEFAULT_MARKET_ORIGIN,
): Promise<Record<string, unknown>> {
  const base = marketOrigin.replace(/\/$/, "");
  const res = await fetch(`${base}/v1/bounties/${encodeURIComponent(bountyId.trim())}`, {
    headers: { Accept: "application/json" },
  });
  return (await res.json()) as Record<string, unknown>;
}

export async function createTopupCheckout(
  principal: string,
  amountCents: number,
  marketOrigin = DEFAULT_MARKET_ORIGIN,
): Promise<Record<string, unknown>> {
  const base = marketOrigin.replace(/\/$/, "");
  const res = await fetch(`${base}/v1/wallets/topup/checkout`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ principal: principal.trim(), amount_cents: amountCents }),
  });
  return (await res.json()) as Record<string, unknown>;
}
