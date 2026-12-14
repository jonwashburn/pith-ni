import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";

export const DEFAULT_PITH_ORIGIN = "https://pith.science";
export const NI_G_SEM_HEX = "848c188a536ff141c3bab064cc5cad696b8f90eb7b115bbca418b4721690ffbf";
export const NI_G_SEM_URI = "ni:///sha-256;hIwYilNv8UHDurBkzFytaWuPkOt7EVu8pBi0chaQ_78";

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
