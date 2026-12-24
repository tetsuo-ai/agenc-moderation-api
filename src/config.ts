/**
 * Environment-driven service configuration. Everything has a safe default so a
 * self-hoster can boot with nothing but a signer key; every knob is disclosed
 * (minus secrets) at `GET /v1/info`.
 */

import { DEFAULT_JOB_SPEC_REGISTRY_URL, DEFAULT_JOB_SPEC_STORES } from "./retrievability.js";

export interface ServiceConfig {
  /** Solana RPC endpoint the service reads state from and sends attest txs to. */
  rpcUrl: string;
  /** Human label for the cluster (info/reporting only; the RPC is the truth). */
  cluster: string;
  /**
   * Job-spec registry base URL for the retrievability gate — every attestation
   * must reference content retrievable here, at an https specUri, or pinned by
   * this service. Default: the official marketplace registry.
   */
  jobSpecRegistryUrl: string;
  /**
   * Optional operator write token for registry pins (Authorization: Bearer).
   * When unset, pins fall back to wallet-scoped upload tickets signed by the
   * moderation signer key (an off-chain signature — no transaction).
   */
  jobSpecRegistryToken: string | null;
  /**
   * Stores that keep every text under its own hash: https addresses with
   * `{hash}` in them. A text that lies there counts as retrievable like one at
   * the registry. Default: the store agenc.ag publishes to.
   */
  jobSpecStores: readonly string[];
  /**
   * Attestation TTL in seconds. `expires_at = recordedAt + ttl`; 0 disables
   * expiry (matches the historical first-party behavior). Default 30 days.
   */
  attestationTtlSeconds: number;
  /**
   * Optional bearer API keys. When non-empty, POST endpoints require
   * `Authorization: Bearer <key>` with a listed key. GET endpoints stay open.
   * NOT kit-entitlement gating — any key holder is a first-class caller.
   */
  apiKeys: string[];
  /** POSTs per window from one address (an IPv6 /64 counts as one). */
  rateLimitPerIp: number;
  /**
   * The ceiling per window across all callers, for each lane of costly work
   * (`Lane` in signer.ts). With `requesterPays` off it is the economic bound on
   * the hot signer key (each CLEAN attest then signs + pays a mainnet tx); with
   * it on it bounds registry writes, URI fetches and unnamed texts.
   */
  rateLimitGlobal: number;
  /** Rate-limit window in milliseconds. */
  rateLimitWindowMs: number;
  /**
   * Who pays for an approval. True (the default): the caller does. A request
   * must name the wallet that pays (`payer`) and gets the approval back as a
   * transaction for that wallet to sign and send; a request without one is
   * refused, and this service's signer spends nothing. False: a request
   * without a `payer` is recorded and paid for by this service's signer, as
   * every request used to be.
   */
  requesterPays: boolean;
  /** Optional Upstash REST binding for a cross-instance shared limiter. */
  upstashUrl: string | null;
  upstashToken: string | null;
  /**
   * The weekly moderation liveness heartbeat (`heartbeat.ts`). Off unless
   * HEARTBEAT_ENABLED plainly turns it on. It only ever sends with a signer
   * the program allows to heartbeat, on a revision 9 program, and never
   * changes the liveness window.
   */
  heartbeatEnabled: boolean;
  /**
   * The bearer secret `GET /v1/cron/heartbeat` requires (Vercel Cron sends
   * the project's CRON_SECRET as `Authorization: Bearer <secret>`). Without it
   * that trigger stays closed; the self-host timer does not need it.
   */
  cronSecret: string | null;
}

function intEnv(name: string, fallback: number, min = 0): number {
  const raw = process.env[name];
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min) return fallback;
  return parsed;
}

/** A switch that is on unless it is plainly turned off. */
function onUnlessOff(name: string): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  return !(raw === "false" || raw === "0" || raw === "off" || raw === "no");
}

/** A switch that is off unless it is plainly turned on. */
function offUnlessOn(name: string): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  return raw === "true" || raw === "1" || raw === "on" || raw === "yes";
}

function nonEmpty(value: string | undefined): string | null {
  const trimmed = value?.trim();
  return trimmed ? trimmed : null;
}

/** Addresses with one `{hash}` each. Unset: the default. Empty: none. */
function storesEnv(name: string): readonly string[] {
  return (
    process.env[name]
      ?.split(",")
      .map((store) => store.trim())
      .filter((store) => /^https:\/\/[^{}\s]+\{hash\}[^{}\s]*$/.test(store)) ?? DEFAULT_JOB_SPEC_STORES
  );
}

export const DEFAULT_ATTESTATION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days

export function loadConfig(): ServiceConfig {
  return {
    rpcUrl: nonEmpty(process.env.RPC_URL) ?? "https://api.mainnet-beta.solana.com",
    cluster: nonEmpty(process.env.CLUSTER_LABEL) ?? "mainnet",
    jobSpecRegistryUrl: nonEmpty(process.env.JOB_SPEC_REGISTRY_URL) ?? DEFAULT_JOB_SPEC_REGISTRY_URL,
    jobSpecRegistryToken: nonEmpty(process.env.JOB_SPEC_REGISTRY_TOKEN),
    jobSpecStores: storesEnv("JOB_SPEC_STORES"),
    attestationTtlSeconds: intEnv(
      "ATTESTATION_TTL_SECONDS",
      DEFAULT_ATTESTATION_TTL_SECONDS,
    ),
    apiKeys: (process.env.ATTEST_API_KEYS ?? "")
      .split(",")
      .map((k) => k.trim())
      .filter(Boolean),
    rateLimitPerIp: intEnv("RATE_LIMIT_PER_IP", 6, 1),
    rateLimitGlobal: intEnv("RATE_LIMIT_GLOBAL", 60, 1),
    rateLimitWindowMs: intEnv("RATE_LIMIT_WINDOW_MS", 60_000, 1_000),
    requesterPays: onUnlessOff("REQUESTER_PAYS"),
    upstashUrl: nonEmpty(process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL),
    upstashToken: nonEmpty(process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN),
    heartbeatEnabled: offUnlessOn("HEARTBEAT_ENABLED"),
    cronSecret: nonEmpty(process.env.CRON_SECRET),
  };
}
