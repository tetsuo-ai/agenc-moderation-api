import { SERVICE_POLICY_TEXT } from "./listingPolicyText.js";
import { SERVICE_POLICY_HASH, SERVICE_SCANNER_HASH, MAX_LISTING_SECONDS } from "./listingPolicy.js";
/**
 * HTTP surface (WinterCG fetch handler — runs unchanged on Vercel functions
 * and the self-host Node adapter).
 *
 * PUBLIC endpoints (CORS-open; approval endpoints are rate-limited and optionally
 * API-keyed — plain bearer keys, NOT kit-entitlement gating):
 *
 *   POST /v1/moderation/check      { kind, spec } (local, no API key)
 *   POST /v1/moderation/listings   { listing, spec? | specUri?, payer? }
 *   POST /v1/moderation/tasks      { task, jobSpecHash?, spec? | specUri?, payer? }
 *   POST /api/task-moderation/attest   (compatibility: store-core remote
 *        attestor + agenc.ag proxy shapes) → { attested, moderation, txSignature }
 *
 * `payer` is the wallet that pays for the approval. With one, a CLEAN answer
 * carries `payment`: the approval as a transaction signed by this service,
 * for that wallet to sign and send. For a task the payer must be the task's
 * creator (revision 9). Without one the request is refused (402) unless the
 * deployment sets REQUESTER_PAYS=false and pays itself.
 *   GET  /v1/policy      the exact policy bytes (sha256 == policy_hash)
 *   GET  /v1/info        service identity: signer pubkey, cluster, hashes, TTL
 *   GET  /v1/health      liveness
 *   GET  /openapi.json   the OpenAPI document
 *
 * OPERATOR endpoint (needs `Authorization: Bearer <CRON_SECRET>`):
 *
 *   GET  /v1/cron/heartbeat   run the weekly liveness heartbeat check
 *        (heartbeat.ts); Vercel Cron calls it. Answers "disabled" without
 *        doing anything unless HEARTBEAT_ENABLED is on.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { isAddress } from "@solana/kit";
import { normalizeTaskModerationInput } from "@tetsuo-ai/marketplace-moderation";
import { loadConfig, type ServiceConfig } from "./config.js";
import {
  addressKey,
  addressLimit,
  clientIp,
  laneLimit,
  readLimit,
  limiterMode,
  type RateDecision,
} from "./rate-limit.js";
import { CheckCapacity, PostCapacity } from "./limits.js";
import {
  attestListing,
  attestTask,
  loadModeratorSigner,
  ModerationRejectError,
  ModerationSignerUnavailableError,
  SpecNotRetrievableError,
  type AttestDeps,
  type ModerationResult,
} from "./signer.js";
import { moderationPolicyBytes, moderationPolicyHashHex } from "./policy.js";
import { SCANNER_DESCRIPTOR, scannerHashHex } from "./scan.js";
import { openApiDocument } from "./openapi.js";
import { SERVICE_NAME, SERVICE_VERSION } from "./version.js";
import { HEARTBEAT_INTERVAL_SECONDS, runModerationHeartbeat } from "./heartbeat.js";
import { SIGNING_SURFACE_REVISION } from "./revision.js";
import { redactSecrets, publicCluster } from "./redact.js";
import { DEFAULT_JOB_SPEC_REGISTRY_URL, DEFAULT_JOB_SPEC_STORES } from "./retrievability.js";
import { judgeSpec } from "./judgement.js";
import { readJsonObject, readSpec } from "./spec-document.js";
import { LimitReachedError, PendingPaymentError } from "./errors.js";
import { Recent, RecentReads } from "./recent.js";

const HASH_RE = /^[0-9a-f]{64}$/;

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, authorization",
  "access-control-max-age": "86400",
  "access-control-expose-headers": "retry-after",
};

function json(body: unknown, status = 200, extra?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...CORS_HEADERS,
      ...extra,
    },
  });
}

function errorJson(status: number, message: string, extra?: Record<string, unknown>): Response {
  // A transport error can echo the RPC URL, which may carry a provider key.
  const transient = status === 503;
  const seconds = String(extra?.retryAfterSeconds ?? 5);
  return json({
    ok: false, error: redactSecrets(message), reasons: [], ...extra,
    ...(transient ? { retryable: true } : {}),
  }, status, transient ? { "retry-after": seconds } : {});
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function optionalObject(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** Map attest-core errors to HTTP responses; unexpected errors are retryable. */
function attestErrorResponse(error: unknown): Response {
  if (error instanceof ModerationSignerUnavailableError) {
    return errorJson(503, error.message);
  }
  if (error instanceof SpecNotRetrievableError) {
    // Fail-closed retrievability refusal — retryable once the spec is hosted.
    return errorJson(error.httpStatus, error.message, { code: error.code, retryable: true });
  }
  if (error instanceof LimitReachedError) {
    return tooMany(error.message, error.retryAfterSeconds);
  }
  if (error instanceof PendingPaymentError) {
    return errorJson(503, error.message, {
      code: error.code,
      retryAfterSeconds: Math.max(1, Math.ceil((error.until - Date.now()) / 1000)),
    });
  }
  if (error instanceof ModerationRejectError) {
    // Coded refusals (revision 9 program rules, the revision gate) carry their
    // machine-readable reason, and say when a retry can succeed.
    return errorJson(error.httpStatus, error.message, {
      ...(error.retryAfterSeconds ? { retryAfterSeconds: error.retryAfterSeconds } : {}),
      ...(error.code !== undefined ? { code: error.code } : {}),
      ...(error.retryable !== undefined ? { retryable: error.retryable } : {}),
    });
  }
  return errorJson(503, "Moderation could not finish. Try again shortly.", {
    retryable: true,
  });
}

function tooMany(message: string, retryAfterSeconds: number): Response {
  return json({ ok: false, error: message, reasons: [], retryable: true, retryAfterSeconds }, 429, {
    "retry-after": String(retryAfterSeconds),
  });
}

const LIMIT_WORDS: Record<NonNullable<RateDecision["deniedBy"]>, string> = {
  ip: "Too many requests from this address. Retry shortly.",
  subject: "Too many different requests for this task or listing. Retry shortly.",
  global: "The service-wide attestation ceiling for this window is exhausted. Retry shortly.",
  "shared-store-error":
    "Rate-limit store temporarily unavailable; requests are paused to protect the signer. Retry shortly.",
};

/** POST gate: API key (when configured) then the address's own limit. Returns a Response to short-circuit, or null to proceed. */
function gatePost(config: ServiceConfig, request: Request): Response | null {
  if (config.apiKeys.length > 0) {
    const header = request.headers.get("authorization") ?? "";
    const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
    if (!token || !config.apiKeys.includes(token)) {
      return errorJson(401, "This deployment requires an API key (Authorization: Bearer <key>).");
    }
  }
  const { deniedBy, retryAfterSeconds } = addressLimit(config, clientIp(request));
  return deniedBy ? tooMany(LIMIT_WORDS[deniedBy], retryAfterSeconds) : null;
}

/* ------------------------------- handlers -------------------------------- */

async function checkSpec(raw: string): Promise<Response> {
  const body = readJsonObject(raw, 400);
  if (Object.keys(body).some(key => key !== "kind" && key !== "spec")) {
    throw new ModerationRejectError(400, "Send only kind and spec.");
  }
  const { kind } = body;
  if (kind !== "job" && kind !== "service") throw new ModerationRejectError(400, "Use job or service for kind.");
  if (!Object.hasOwn(body, "spec")) throw new ModerationRejectError(400, "Provide a spec.");
  const spec = optionalObject(body.spec);
  if (!spec) throw new ModerationRejectError(400, "Send the spec as an object.");
  const doc = await readSpec(spec, { payloadOnly: true });
  const { specHash, verdict, reasons, policyHash, scannerHash } = await judgeSpec(kind, doc, true);
  return json({ ok: true, kind, specHash, verdict, reasons, policyHash, scannerHash });
}

async function handleCheck(request: Request, checks: CheckCapacity): Promise<Response> {
  try {
    return await checks.run(addressKey(clientIp(request)), request, checkSpec);
  } catch (error) {
    const refusal = error instanceof ModerationRejectError ? error : null;
    const status = refusal?.httpStatus ?? 503;
    const headers = status === 429 || status === 503
      ? { "retry-after": String(refusal?.retryAfterSeconds ?? 1) } : undefined;
    const message = status === 429 ? "The local check limit is full." : refusal?.message ?? "The check could not finish.";
    return json({ ok: false, message }, status, headers);
  }
}

function attestDeps(config: ServiceConfig, recent: RecentReads, ip: string): AttestDeps {
  return {
    recent,
    admit: async (lane, subject, verified) => {
      const { deniedBy, retryAfterSeconds } = await laneLimit(config, lane, subject, ip, verified);
      if (deniedBy) throw new LimitReachedError(LIMIT_WORDS[deniedBy], retryAfterSeconds);
    },
    rpcUrl: config.rpcUrl,
    attestationTtlSeconds: config.attestationTtlSeconds,
    jobSpecRegistryUrl: config.jobSpecRegistryUrl,
    jobSpecRegistryToken: config.jobSpecRegistryToken,
    jobSpecStores: config.jobSpecStores,
    requesterPays: config.requesterPays,
  };
}

/**
 * The wallet a caller names to pay for the approval. Anything that is not a
 * string is passed on as an empty one, so the signer refuses it as malformed
 * instead of treating the request as one that named no payer.
 */
function payerField(body: Record<string, unknown>): string | undefined {
  if (body.payer === undefined || body.payer === null) return undefined;
  return typeof body.payer === "string" ? body.payer : "";
}

type Answer = Record<string, unknown>;
type Body = Record<string, unknown>;
type PostHandler = (deps: AttestDeps, body: Body) => Promise<Answer>;

const handleListings: PostHandler = async (deps, body) => {
  const listing = optionalString(body.listing) ?? optionalString(body.listingPda);
  if (!listing || !isAddress(listing)) {
    throw new ModerationRejectError(400, "Provide a valid listing PDA (listing).");
  }
  const result = await attestListing(deps, {
    listing,
    spec: optionalObject(body.spec),
    specUri: optionalString(body.specUri),
    payer: payerField(body),
    computeBudget: body.computeBudget,
  });
  return { ok: true, attested: result.attestation !== null, ...result };
};

const handleTasks: PostHandler = async (deps, body) => {
  const task = optionalString(body.task) ?? optionalString(body.taskPda);
  if (!task || !isAddress(task)) {
    throw new ModerationRejectError(400, "Provide a valid task PDA (task).");
  }
  const jobSpecHash = optionalString(body.jobSpecHash)?.toLowerCase();
  if (jobSpecHash && !HASH_RE.test(jobSpecHash)) {
    throw new ModerationRejectError(400, "jobSpecHash must be 64 hex chars.");
  }
  const result = await attestTask(deps, {
    task,
    jobSpecHash,
    spec: optionalObject(body.spec),
    specUri: optionalString(body.specUri),
    payer: payerField(body),
    computeBudget: body.computeBudget,
  });
  return { ok: true, attested: result.attestation !== null, ...result };
};

/**
 * Compatibility endpoint for existing callers of the kit backend's
 * `POST /api/task-moderation/attest`:
 *
 *  - store-core `createRemoteTaskModerationAttestor` sends
 *    `{ taskPda, jobSpecHash, jobSpecUri, jobSpec, jobSpecCanonicalJson }`;
 *  - agenc.ag's proxy sends `{ taskPda, jobSpecHash, text,
 *    moderationPayloadHash, ... }` (the c14n moderation-input shape).
 *
 * Both reduce to pre-pin task attestation. The hash check is fail-closed:
 * the canonical payload hash OR the raw text-bytes sha256 must equal
 * `jobSpecHash` (the hash the task will pin). Responds with the kit-backend
 * shape `{ attested, moderation, txSignature }`, plus `payment` and
 * `moderator` when the caller named a `payer` (the approval is then the
 * caller's to sign and send, so `attested` is false and `txSignature` null).
 */
const handleCompatAttest: PostHandler = async (deps, body) => {
  const task = optionalString(body.taskPda) ?? optionalString(body.task);
  const jobSpecHash = optionalString(body.jobSpecHash)?.toLowerCase();
  if (!task || !isAddress(task)) throw new ModerationRejectError(400, "Invalid taskPda.");
  if (!jobSpecHash || !HASH_RE.test(jobSpecHash)) {
    throw new ModerationRejectError(400, "Invalid jobSpecHash.");
  }

  const text = body.text ?? body.jobSpecCanonicalJson;
  if (text !== undefined && typeof text !== "string") {
    throw new ModerationRejectError(422, "Use a JSON string for the spec text.");
  }
  const jobSpecObject = optionalObject(body.jobSpec) ?? optionalObject(body.spec);
  let payloadHashFromText: string | null = null;

  // Single source of truth: when `text` is present it is the authoritative
  // content (the on-chain job_spec_hash is a hash OF a document, so the bytes
  // define the content). We derive the scanned spec FROM `text` and never let a
  // separately-supplied `jobSpec` object override it — otherwise a caller could
  // bind an attestation to sha256(text) while the scanner saw an unrelated
  // object. `jobSpec` is honored ONLY when no `text` was provided.
  let spec: Record<string, unknown> | undefined;
  let rawText: string | undefined;
  if (text !== undefined) {
    rawText = text;
    // Kit-backend parity detail for the response's moderation object: the
    // c14n moderation-input hash (`agenc-task-moderation-c14n-v1`). Best
    // effort — the fail-closed binding check lives in the signer.
    try {
      payloadHashFromText = normalizeTaskModerationInput(text).payloadHash;
    } catch {
      payloadHashFromText = null;
    }
  } else {
    spec = jobSpecObject;
  }
  if (!spec && rawText === undefined) {
    throw new ModerationRejectError(400, "Provide the spec inline (jobSpec) or as text.");
  }

  // store-core's remote attestor also sends `jobSpecUri` (the hosted copy of
  // the spec). The inline spec/text still wins RESOLUTION (single source of
  // truth for what gets scanned), but the URI feeds the retrievability gate's
  // candidate list — a spec hosted there passes without being force-routed
  // through the registry pin path.
  const result = await attestTask(deps, {
    task,
    jobSpecHash,
    spec,
    specUri: optionalString(body.jobSpecUri),
    rawText,
    payer: payerField(body),
    computeBudget: body.computeBudget,
  });
  return {
    ok: true,
    attested: result.attestation !== null,
    moderation: {
      verdict: result.verdict,
      riskScore: result.riskScore,
      reasons: result.reasons,
      specHash: result.specHash,
      policyHash: result.policyHash,
      scannerHash: scannerHashHex(),
      expiresAt: result.payment?.expiresAt ?? result.attestation?.expiresAt ?? null,
      ...(payloadHashFromText ? { payloadHash: payloadHashFromText } : {}),
    },
    txSignature: result.attestation?.signature ?? null,
    ...(result.attestation || result.payment
      ? {
          retrievable: result.retrievable,
          pinned: result.pinned,
          specRegistryUri: result.specRegistryUri,
        }
      : {}),
    ...(result.payment ? { moderator: result.moderator, payment: result.payment } : {}),
  };
};

// A listing always needs its current name, tags, hash and state.
const POST_HANDLERS: Record<string, { handle: PostHandler; canReuse: (body: Body) => boolean }> = {
  "/v1/moderation/listings": {
    handle: handleListings,
    canReuse: () => false,
  },
  "/v1/moderation/tasks": {
    handle: handleTasks,
    canReuse: (body) =>
      optionalObject(body.spec) !== undefined || optionalString(body.jobSpecHash) !== undefined,
  },
  // Refuses a request without the hash of its text.
  "/api/task-moderation/attest": { handle: handleCompatAttest, canReuse: () => true },
};

/** Constant-time comparison of two strings (false when the lengths differ). */
function sameSecret(given: string, expected: string): boolean {
  const a = Buffer.from(given, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * The weekly liveness heartbeat's HTTP trigger (Vercel Cron). Off, it answers
 * "disabled" and touches nothing. On, it needs CRON_SECRET as a bearer token:
 * an unset secret keeps the trigger closed, because every send costs the
 * signer a fee. Even an authorized caller can make it send at most about
 * once a week, because the job reads the last heartbeat on chain first.
 */
async function handleHeartbeatCron(config: ServiceConfig, request: Request): Promise<Response> {
  if (!config.heartbeatEnabled) {
    return json({
      ok: true,
      sent: false,
      outcome: "disabled",
      message: "The heartbeat job is off. Set HEARTBEAT_ENABLED=true to turn it on.",
    });
  }
  if (!config.cronSecret) {
    return errorJson(
      503,
      "The heartbeat job is on but CRON_SECRET is not set, so this trigger stays closed.",
      { code: "CRON_SECRET_MISSING" },
    );
  }
  if (!sameSecret(request.headers.get("authorization") ?? "", `Bearer ${config.cronSecret}`)) {
    return errorJson(401, "This trigger needs the deployment's cron secret.");
  }
  try {
    const report = await runModerationHeartbeat({ rpcUrl: config.rpcUrl, enabled: true });
    return json({ ok: true, ...report });
  } catch {
    return errorJson(
      502,
      "The heartbeat check failed.",
      { retryable: true },
    );
  }
}

// The edge must distinguish policy scopes. Other query parameters do not change these responses.
const PUBLIC = { "cache-control": "public, max-age=0, s-maxage=60" };
const IDENTITY = { "cache-control": "public, max-age=0, s-maxage=60, stale-while-revalidate=600" };

async function handleInfo(config: ServiceConfig): Promise<Response> {
  let signerAddress: string | null = null;
  let signerConfigured = false;
  try {
    const signer = await loadModeratorSigner();
    signerAddress = signer.address;
    signerConfigured = true;
  } catch {
    /* verdict-only deployment */
  }
  return json({
    ok: true,
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    cluster: publicCluster(config.cluster),
    signerConfigured,
    moderator: signerAddress,
    policyHash: moderationPolicyHashHex(),
    scannerHash: scannerHashHex(),
    scannerDescriptor: SCANNER_DESCRIPTOR,
    listingPolicyHash: SERVICE_POLICY_HASH, listingScannerHash: SERVICE_SCANNER_HASH,
    listingMaxAgeSeconds: MAX_LISTING_SECONDS,
    attestationTtlSeconds: config.attestationTtlSeconds,
    // Who pays for an approval: the caller (it names a `payer` and sends the
    // transaction it gets back) or, when false, this service's signer.
    requesterPays: config.requesterPays,
    requesterComputeBudget: true,
    // The only program revision this build signs for (see revision.ts).
    signingRevision: SIGNING_SURFACE_REVISION,
    // The weekly moderation liveness heartbeat (see heartbeat.ts).
    heartbeat: {
      enabled: config.heartbeatEnabled,
      intervalSeconds: HEARTBEAT_INTERVAL_SECONDS,
    },
    // The retrievability gate: every attestation implies retrievable content.
    jobSpecRegistry: {
      url: config.jobSpecRegistryUrl === DEFAULT_JOB_SPEC_REGISTRY_URL ? DEFAULT_JOB_SPEC_REGISTRY_URL : null,
      pinCredential: config.jobSpecRegistryToken ? "registry-token" : "wallet-upload-ticket",
      stores: config.jobSpecStores.filter(store => DEFAULT_JOB_SPEC_STORES.includes(store)),
    },
    apiKeyRequired: config.apiKeys.length > 0,
    rateLimit: {
      mode: limiterMode(config),
      perIp: config.rateLimitPerIp,
      global: config.rateLimitGlobal,
      windowMs: config.rateLimitWindowMs,
    },
    check: { apiKeyRequired: false, perMinutePerAddress: 60, concurrentPerAddress: 20 },
    endpoints: [
      "POST /v1/moderation/check",
      ...Object.keys(POST_HANDLERS).map(path => "POST " + path),
      "GET /v1/policy",
      "GET /v1/info",
      "GET /v1/health",
      "GET /openapi.json",
      "GET /v1/cron/heartbeat",
    ],
  }, 200, IDENTITY);
}

/* --------------------------------- router -------------------------------- */

export type FetchHandler = (request: Request) => Promise<Response>;

/** Build the service's fetch handler. `configOverride` is a test seam. */
export function createModerationApi(configOverride?: Partial<ServiceConfig>): FetchHandler {
  // One set of recent reads per RPC endpoint: an operator changes it with a restart, a test at will.
  let recent: { rpcUrl: string; fallback?: string; reads: RecentReads } | null = null;
  const capacity = new PostCapacity();
  const checks = new CheckCapacity();
  // A request that was answered a moment ago gets the same answer. Short,
  // because a prepared approval has to land within about a minute.
  const answers = new Recent<Answer>(500, 15_000, error => {
    if (error instanceof PendingPaymentError) return Math.max(0, error.until - Date.now());
    // A rate decision can belong to just one caller. Do not give it to the next.
    if (error instanceof ModerationRejectError && error.httpStatus !== 503) return 0;
    return 2_000;
  }, 120_000);
  // One entry per active POST at most. Keep unfinished work separate from the answer cache.
  const active = new Map<string, Promise<Answer>>();

  return async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...CORS_HEADERS, "cache-control": "no-store" } });
    }

    if (path === "/v1/moderation/check") {
      return request.method === "POST" ? handleCheck(request, checks)
        : json({ ok: false, message: "Use POST for this check." }, 405);
    }

    try {
      const config: ServiceConfig = { ...loadConfig(), ...configOverride };
      if (request.method === "GET") {
        if (path === "/v1/health") return json({ ok: true }, 200, PUBLIC);
        if (path === "/v1/info") return handleInfo(config);
        if (path === "/v1/policy") {
          return new Response(url.searchParams.get("scope") === "listing" ? SERVICE_POLICY_TEXT : new Uint8Array(moderationPolicyBytes()), {
            status: 200,
            headers: {
              "content-type": "text/markdown; charset=utf-8",
              ...PUBLIC,
              ...CORS_HEADERS,
            },
          });
        }
        if (path === "/openapi.json") return json(openApiDocument(), 200, PUBLIC);
        if (path === "/v1/cron/heartbeat") return await handleHeartbeatCron(config, request);
        if (path === "/") return handleInfo(config);
        return errorJson(404, "Unknown path. See GET /v1/info for the endpoint list.");
      }

      if (request.method === "POST") {
        const endpoint = Object.hasOwn(POST_HANDLERS, path) ? POST_HANDLERS[path] : undefined;
        if (!endpoint) {
          return errorJson(404, "Unknown path. See GET /v1/info for the endpoint list.");
        }
        const gate = gatePost(config, request);
        if (gate) return gate;
        return await capacity.run(request, async (raw) => {
          const body = readJsonObject(raw, 400);
          if (recent?.rpcUrl !== config.rpcUrl || recent.fallback !== config.rpcFallbackUrl) {
            recent = {
              rpcUrl: config.rpcUrl,
              fallback: config.rpcFallbackUrl,
              reads: new RecentReads(config.rpcUrl, pool => readLimit(config, pool), config.rpcFallbackUrl),
            };
          }
          // Top-level field order does not affect a wallet request. Leave the spec and raw text intact.
          const fields = Object.keys(body).sort().map(key => [key, body[key]]);
          const key = createHash("sha256").update(path).update(JSON.stringify(fields)).digest("hex");
          const pending = active.get(key);
          if (pending) return json(await pending);
          const deps = attestDeps(config, recent.reads, clientIp(request));
          const answer = () => endpoint.handle(deps, body);
          const work = endpoint.canReuse(body) ? answers.get(key, answer) : answer();
          active.set(key, work);
          try {
            return json(await work);
          } finally {
            active.delete(key);
          }
        });
      }

      return errorJson(405, "Method not allowed.");
    } catch (error) {
      return attestErrorResponse(error);
    }
  };
}

export type { ModerationResult };
