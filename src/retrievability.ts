/** Verify a published copy or publish the checked payload and read it back before approval. */
import { createSignableMessage, type TransactionSigner } from "@solana/kit";
import { canonicalDigest, decodeUtf8, matchesSpec, readJsonObject } from "./spec-document.js";
import { values } from "@tetsuo-ai/marketplace-sdk";
import { fetchJobSpecBody, parseSpecUri } from "./ssrf-fetch.js";
import { ModerationRejectError, SpecNotRetrievableError } from "./errors.js";
import { SERVICE_VERSION } from "./version.js";
import type { Recent } from "./recent.js";

/** The official marketplace job-spec registry (operator-overridable). */
export const DEFAULT_JOB_SPEC_REGISTRY_URL = "https://marketplace.agenc.tech";

/**
 * Stores that keep every text under its own hash, like the registry
 * (operator-overridable). The default is the one agenc.ag publishes to: the
 * AgenC wallet puts its requests and descriptions there before it asks for a
 * check.
 */
export const DEFAULT_JOB_SPEC_STORES: readonly string[] = [
  "https://hppmdbethfb8gze5.public.blob.vercel-storage.com/job-specs/{hash}.json",
];

const REGISTRY_PATH = "/api/job-specs";
const UPLOAD_TICKET_PATH = "/api/job-spec-upload-tickets";
const REGISTRY_TIMEOUT_MS = 3_000;
const MAX_REGISTRY_RESPONSE_BYTES = 1024 * 1024;
const HASH_RE = /^[0-9a-f]{64}$/;

/** How retrievability was established for an attested spec. */
export interface SpecRetrievability {
  retrievable: true;
  /** True when THIS service published the spec to the registry itself. */
  pinned: boolean;
  /** https URL where the exact spec content is retrievable. */
  specRegistryUri: string;
}

/** The address that serves a text under its own hash, or null when none does. */
export type PublishedCopy = { address: string } | null;

/** Pause only the configured origin that is unavailable. A missing object is ordinary. */
export class PublishedHosts {
  readonly #paused = new Map<string, number>();

  paused(url: string): boolean {
    return (this.#paused.get(new URL(url).origin) ?? 0) > Date.now();
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (this.paused(url)) throw new Error("The spec host is unavailable.");
    try {
      const response = await fetch(input, init);
      if (response.status < 500 && response.status !== 429) return response;
      void response.body?.cancel().catch(() => {});
      throw new Error(`The spec host answered ${response.status}.`);
    } catch (error) {
      this.#paused.set(new URL(url).origin, Date.now() + 5_000);
      if (this.#paused.size > 8) this.#paused.delete(this.#paused.keys().next().value!);
      throw error;
    }
  };
}

export interface RetrievabilityDeps {
  /** Used for the operator-configured registry base (trusted). */
  fetchImpl?: typeof fetch;
  hosts?: PublishedHosts;
  pins?: Recent<boolean>;
  /** Used for caller/on-chain URIs (untrusted → SSRF-guarded by default). */
  fetchSpecBody?: (uri: string) => Promise<{ text: string; sha256: string }>;
  /** Where a text was found under its own hash a moment ago, by that hash. */
  published?: Recent<PublishedCopy>;
  /** The other addresses that served a spec, as `<hash> <address>`. */
  elsewhere?: Recent<true>;
  /** Called before a caller's URI is fetched or anything is written to the registry. */
  beforeWork?: () => Promise<void>;
}

/**
 * Parse + vet the operator-configured registry base. https in production;
 * http is tolerated so self-hosters can point localnet/dev deployments at a
 * local registry (the base is trusted operator config, never request input).
 */
function parseRegistryBase(registryUrl: string): URL {
  const url = new URL(registryUrl);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Job-spec registry URL must use https:// (or http:// for local dev)");
  }
  if (url.username || url.password) {
    throw new Error("Job-spec registry URL must not contain credentials");
  }
  return url;
}

/** Content-addressed registry object URL for a spec hash (kit URL semantics). */
export function jobSpecRegistryObjectUrl(registryUrl: string, hashHex: string): string {
  const hash = hashHex.toLowerCase();
  if (!HASH_RE.test(hash)) throw new Error("jobSpecHash must be 64 hex chars.");
  const url = parseRegistryBase(registryUrl);
  const trimmedPath = url.pathname.replace(/\/+$/, "");
  url.pathname = `${trimmedPath && trimmedPath !== "/" ? trimmedPath : REGISTRY_PATH}/${hash}`;
  url.search = "";
  url.hash = "";
  return url.toString();
}

/**
 * Where a text with this hash lies when it is published: one address at the
 * registry and one in each store. The operator chose the places and the hash
 * the rest, so asking them is an ordinary read.
 */
export function publishedAddresses(
  registryUrl: string,
  stores: readonly string[],
  hashHex: string,
): string[] {
  const hash = hashHex.toLowerCase();
  return [jobSpecRegistryObjectUrl(registryUrl, hash), ...stores.slice(0, 3).map((store) => store.replace("{hash}", hash))];
}

/** Upload-ticket minting URL for a registry base (kit URL semantics). */
export function jobSpecUploadTicketUrl(registryUrl: string): string {
  const url = parseRegistryBase(registryUrl);
  const trimmedPath = url.pathname.replace(/\/+$/, "");
  if (trimmedPath.endsWith(REGISTRY_PATH)) {
    url.pathname = `${trimmedPath.slice(0, -REGISTRY_PATH.length)}${UPLOAD_TICKET_PATH}`;
  } else if (!trimmedPath || trimmedPath === "/") {
    url.pathname = UPLOAD_TICKET_PATH;
  } else {
    url.pathname = `${trimmedPath}/job-spec-upload-tickets`;
  }
  url.search = "";
  url.hash = "";
  return url.toString();
}

/**
 * Kit-metadata headers for hosted-entitlement observation on registry writes
 * (schema-valid so an `enforce`-mode registry still accepts the service).
 */
function hostedEntitlementHeaders(): Record<string, string> {
  const platform =
    process.platform === "darwin" ? "macos" : process.platform === "win32" ? "windows" : "linux";
  return {
    "x-agenc-install-id": "agenc-moderation-api-pin",
    "x-agenc-distribution": "package-or-source",
    "x-agenc-version": SERVICE_VERSION,
    "x-agenc-channel": "stable",
    "x-agenc-platform": platform,
    "x-agenc-arch": process.arch === "arm64" ? "arm64" : "x64",
  };
}

/**
 * Read a (trusted-base) registry response body with a hard byte cap. The body
 * is STREAMED and aborted the moment the cap is crossed — a missing or lying
 * Content-Length cannot buffer an unbounded body into memory first.
 */
async function readRegistryBody(response: Response): Promise<string> {
  const declared = Number(response.headers.get("content-length") ?? 0);
  if (declared > MAX_REGISTRY_RESPONSE_BYTES) {
    void response.body?.cancel().catch(() => {});
    throw new Error("Registry response exceeds the size cap");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > MAX_REGISTRY_RESPONSE_BYTES) {
      void reader.cancel().catch(() => {});
      throw new Error("Registry response exceeds the size cap");
    }
    chunks.push(value);
  }
  return decodeUtf8(Buffer.concat(chunks));
}

/** Trusted storage uses a bounded GET and never follows a redirect. */
export async function readPublished(address: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  const response = await fetchImpl(address, {
    redirect: "manual",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS),
  });
  if (response.status !== 200) {
    void response.body?.cancel().catch(() => {});
    throw new Error("The published spec is unavailable.");
  }
  return readRegistryBody(response);
}

/** Check the bytes at the public read address, including after a write. */
async function hasCopy(address: string, target: string, fetchImpl: typeof fetch, expected = target): Promise<boolean> {
  try {
    return await matchesSpec(await readPublished(address, fetchImpl), target, expected);
  } catch {
    return false;
  }
}

/** The v1 ticket format has no caller-supplied fields apart from the canonical digest. */
async function uploadTicket(
  moderator: TransactionSigner | null | undefined, target: string, registryUrl: string, fetchImpl: typeof fetch,
): Promise<string | null> {
  if (!moderator || !("signMessages" in moderator) || typeof moderator.signMessages !== "function" ||
      !HASH_RE.test(target)) return null;
  const authority = moderator.address;
  const issuedAt = new Date().toISOString();
  const message = [
    "AgenC job-spec upload ticket v1",
    `authority=${authority}`,
    "agentPda=",
    `jobSpecHash=${target}`,
    `issuedAt=${issuedAt}`,
  ].join("\n");
  const [signed] = await moderator.signMessages([createSignableMessage(message)]);
  const signature = signed[authority];
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return null;
  const response = await fetchImpl(jobSpecUploadTicketUrl(registryUrl), {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/json; charset=utf-8", ...hostedEntitlementHeaders() },
    body: JSON.stringify({
      authority, jobSpecHash: target, issuedAt, message, signature: Buffer.from(signature).toString("hex"),
    }),
    signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS),
  });
  const reply = readJsonObject(await readRegistryBody(response));
  if (!response.ok || typeof reply.jobSpecHash !== "string" || reply.jobSpecHash.toLowerCase() !== target ||
      (reply.authority !== undefined && reply.authority !== authority) ||
      typeof reply.ticket !== "string" || !reply.ticket) return null;
  return reply.ticket;
}

async function pin(
  params: EnsureSpecRetrievableParams, objectUrl: string, target: string, fetchImpl: typeof fetch,
): Promise<boolean> {
  if (!params.payload || new URL(objectUrl).protocol !== "https:") return false;
  try {
    const payload = JSON.parse(values.canonicalJobSpecJson(params.payload));
    if (canonicalDigest(payload) !== target) return false;
    const envelope = {
      schemaVersion: 1,
      kind: "agenc.marketplace.jobSpecEnvelope",
      integrity: {
        algorithm: "sha256", canonicalization: "json-stable-v1", payloadHash: target, uri: objectUrl,
      },
      payload,
    };
    const headers: Record<string, string> = {
      "content-type": "application/json; charset=utf-8",
      ...hostedEntitlementHeaders(),
    };
    if (params.registryToken) {
      headers.authorization = `Bearer ${params.registryToken}`;
    } else {
      const ticket = await uploadTicket(params.moderator, target, params.registryUrl, fetchImpl);
      if (!ticket) return false;
      headers["x-agenc-job-spec-upload-ticket"] = ticket;
    }
    const response = await fetchImpl(objectUrl, {
      method: "PUT",
      redirect: "manual",
      headers,
      body: JSON.stringify(envelope),
      signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS),
    });
    const body = readJsonObject(await readRegistryBody(response));
    const hash = body.jobSpecHash ?? body.hash;
    if (!response.ok || typeof hash !== "string" || hash.toLowerCase() !== target) return false;
    return await hasCopy(objectUrl, target, fetchImpl);
  } catch {
    return false;
  }
}

export interface EnsureSpecRetrievableParams {
  /** Registry base URL (operator-configured, trusted). */
  registryUrl: string;
  /** Operator registry write token, when provisioned. */
  registryToken: string | null;
  /** Stores with `{hash}` in their address (operator-configured, trusted). */
  stores?: readonly string[];
  /** The hash the attestation binds to, lowercase hex. */
  targetHashHex: string;
  /** The exact hash-verified payload that was scanned; null when it was fetched (`resolvedFromUri`). */
  payload: Record<string, unknown> | null;
  /** Caller/on-chain URIs worth checking (non-https entries are skipped). */
  candidateUris?: readonly (string | undefined)[];
  /**
   * Set when the payload was ALREADY resolved by fetching this https URI and
   * hash-verifying it (specUri / post-pin flows) — retrievability is proven
   * by construction, no extra network is spent.
   */
  resolvedFromUri?: string | undefined;
  /** The service signer can request a ticket when there is no registry token. */
  moderator?: TransactionSigner | null;
  /** The type of document, used for public guidance. */
  what: string;
}

export async function ensureSpecRetrievable(
  params: EnsureSpecRetrievableParams,
  deps: RetrievabilityDeps = {},
): Promise<SpecRetrievability> {
  const target = params.targetHashHex.toLowerCase();
  const fetchImpl = deps.fetchImpl ?? deps.hosts?.fetch ?? fetch;
  const fetchSpec = deps.fetchSpecBody ?? fetchJobSpecBody;

  // Proven by construction: the payload was just fetched from this URI and
  // fail-closed hash-matched by the attest core.
  if (params.resolvedFromUri) {
    return { retrievable: true, pinned: false, specRegistryUri: params.resolvedFromUri };
  }

  // Legacy files also bind their original bytes. A file with the same digest
  // must still select the same payload when read as an envelope.
  const expected = params.payload ? canonicalDigest(params.payload) : target;
  const key = expected === target ? target : `${target} ${expected}`;
  const candidates = [...new Set((params.candidateUris ?? []).map(uri => uri?.trim() ?? "").filter(Boolean))];

  // 1. Already published under its own hash: where the caller says first, then
  //    at the registry and in the other stores.
  const published = publishedAddresses(params.registryUrl, params.stores ?? [], target);
  const objectUrl = published[0]!;
  const find = async (): Promise<PublishedCopy> => {
    for (const address of new Set([...candidates.filter((uri) => published.includes(uri)), ...published])) {
      if (await hasCopy(address, target, fetchImpl, expected)) return { address };
    }
    return null;
  };
  const copy = await (deps.published ? deps.published.get(key, find) : find());
  if (copy) return { retrievable: true, pinned: false, specRegistryUri: copy.address };

  // 2. Retrievable at the caller's (or on-chain) https URI — untrusted input,
  //    fetched through the SSRF guard.
  const others = candidates.filter(uri => {
    if (published.includes(uri)) return false;
    try {
      parseSpecUri(uri);
      return true;
    } catch {
      return false;
    }
  });
  // A legacy byte digest cannot be published from a canonical payload.
  if (expected !== target && candidates.length && !others.length && !candidates.some(uri => published.includes(uri))) {
    throw new ModerationRejectError(422, "Use a public HTTPS URL for the original file.");
  }
  const known = others.find((uri) => deps.elsewhere?.has(`${key} ${uri}`));
  if (known !== undefined) return { retrievable: true, pinned: false, specRegistryUri: known };
  await deps.beforeWork?.();
  for (const uri of others) {
    try {
      const body = await fetchSpec(uri);
      if (await matchesSpec(body.text, target, expected)) {
        void deps.elsewhere?.renew(`${key} ${uri}`, async () => true);
        return { retrievable: true, pinned: false, specRegistryUri: uri };
      }
    } catch {
      // Only report the outcome of the whole check.
    }
  }

  if (others.length) {
    // A different request may have finished its upload during the external read.
    const ready = await deps.published?.peek(key);
    if (ready) return { retrievable: true, pinned: false, specRegistryUri: ready.address };
  }
  const publish = async () => {
    if (deps.hosts?.paused(objectUrl) || !(await pin(params, objectUrl, target, fetchImpl))) return false;
    await deps.published?.renew(target, async () => ({ address: objectUrl }));
    return true;
  };
  if (params.payload && expected === target && await (deps.pins ? deps.pins.get(target, publish) : publish())) {
    return { retrievable: true, pinned: true, specRegistryUri: objectUrl };
  }
  const kind = params.what === "listing spec" ? "listing spec" : "task spec";
  throw new SpecNotRetrievableError(
    `SPEC_NOT_RETRIEVABLE. Publish the exact ${kind} and retry. For a raw-bytes hash, host the original file.`,
  );
}
