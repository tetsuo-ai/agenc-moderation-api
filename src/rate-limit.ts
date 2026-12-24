/**
 * Two limits, in two places.
 *
 * PER ADDRESS, for every POST, before its body is read. Counted in this
 * instance's memory, so refusing costs no call to anything. With several
 * instances an address gets at most its limit from each. One IPv6 customer
 * holds a whole /64, so a /64 counts as one address. Asking about jobs that do
 * not exist costs a chain read each, so {@link MISSES_PER_ADDRESS} of them in
 * a window use up the address's limit as well.
 *
 * FOR EVERYONE TOGETHER, only before work that costs more than a read (see
 * `Lane` in signer.ts). Each lane has a ceiling of its own, and one task or
 * listing gets at most {@link PER_SUBJECT} places of it in a window. When the
 * Upstash REST env vars are set these counters live in shared storage and hold
 * across serverless instances; a ceiling that is reached is remembered until
 * the window ends, so the store is not asked again.
 *
 * When the shared store does not answer, work this service pays for waits (the
 * signer's money needs the exact count), and all other work goes on under this
 * instance's own count.
 */

import type { ServiceConfig } from "./config.js";
import type { Lane } from "./signer.js";

export interface RateDecision {
  allowed: boolean;
  /** Seconds the caller should wait before retrying (when denied). */
  retryAfterSeconds: number;
  /** Which bound denied: "ip" | "subject" | "global" | "shared-store-error" | null. */
  deniedBy: "ip" | "subject" | "global" | "shared-store-error" | null;
}

const ALLOWED: RateDecision = { allowed: true, retryAfterSeconds: 0, deniedBy: null };

/** How many tasks or listings that do not exist one address can ask about in a window. */
export const MISSES_PER_ADDRESS = 5;

/** How much costly work one task or listing can ask for in a window. */
export const PER_SUBJECT = 10;

/**
 * How the ceilings are counted right now — surfaced at /v1/info so an operator
 * can SEE whether they are truly service-wide:
 *  - "shared": Upstash configured — a ceiling holds across all instances.
 *  - "per-instance": no Upstash — a ceiling is per serverless instance, so
 *    autoscaling multiplies it. Fine for a single-instance self-host; provision
 *    Upstash for a signer that pays for approvals behind Vercel autoscaling.
 */
export function limiterMode(config: ServiceConfig): "shared" | "per-instance" {
  return config.upstashUrl && config.upstashToken ? "shared" : "per-instance";
}

/* ----------------------------- in-memory window --------------------------- */

interface WindowEntry {
  count: number;
  resetAt: number;
}

const MAX_WINDOWS = 100_000;
const localWindows = new Map<string, WindowEntry>();

function localIncr(key: string, windowMs: number): WindowEntry {
  const now = Date.now();
  const existing = localWindows.get(key);
  if (existing && existing.resetAt > now) {
    existing.count += 1;
    return existing;
  }
  const entry = { count: 1, resetAt: now + windowMs };
  localWindows.delete(key);
  localWindows.set(key, entry);
  // Bounded memory: the window that was opened first goes first.
  if (localWindows.size > MAX_WINDOWS) localWindows.delete(localWindows.keys().next().value!);
  return entry;
}

function secondsUntil(at: number): number {
  return Math.max(1, Math.ceil((at - Date.now()) / 1000));
}

/* ------------------------------ Upstash REST ------------------------------ */

/**
 * One shared-storage INCR with TTL via the Upstash REST pipeline. Returns the
 * post-increment count, or null on any transport/shape error.
 */
async function upstashIncr(
  url: string,
  token: string,
  key: string,
  windowMs: number,
): Promise<number | null> {
  try {
    const response = await fetch(`${url}/pipeline`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify([
        ["INCR", key],
        ["PEXPIRE", key, String(windowMs), "NX"],
      ]),
      signal: AbortSignal.timeout(2_000),
    });
    if (!response.ok) return null;
    const parsed = (await response.json()) as Array<{ result?: unknown }>;
    const count = parsed?.[0]?.result;
    return typeof count === "number" && Number.isFinite(count) ? count : null;
  } catch {
    return null;
  }
}

/* --------------------------------- limits --------------------------------- */

/** One POST from this address. Nothing but this instance's memory is asked. */
export function addressLimit(config: ServiceConfig, ip: string): RateDecision {
  const address = addressKey(ip);
  const posts = localIncr(`ip:${address}`, config.rateLimitWindowMs);
  const misses = localWindows.get(`miss:${address}`);
  const full =
    posts.count > config.rateLimitPerIp
      ? posts
      : misses && misses.count >= MISSES_PER_ADDRESS && misses.resetAt > Date.now()
        ? misses
        : null;
  return full ? { allowed: false, retryAfterSeconds: secondsUntil(full.resetAt), deniedBy: "ip" } : ALLOWED;
}

/** This address asked about a task or listing that does not exist. */
export function countMiss(config: ServiceConfig, ip: string): void {
  localIncr(`miss:${addressKey(ip)}`, config.rateLimitWindowMs);
}

/** Ceilings known to be reached, by key, until their window ends. */
const reached = new Map<string, number>();

/** Count one on `key`: null when it is still within `limit`, else when to come back. */
async function count(
  config: ServiceConfig,
  key: string,
  limit: number,
  exact: boolean,
): Promise<{ retryAfterSeconds: number; storeError?: true } | null> {
  const until = reached.get(key);
  if (until !== undefined) {
    if (until > Date.now()) return { retryAfterSeconds: secondsUntil(until) };
    reached.delete(key);
  }
  const windowMs = config.rateLimitWindowMs;
  if (config.upstashUrl && config.upstashToken) {
    const bucket = Math.floor(Date.now() / windowMs);
    const shared = await upstashIncr(
      config.upstashUrl,
      config.upstashToken,
      `agenc-moderation:${key}:${bucket}`,
      windowMs,
    );
    if (shared !== null) {
      if (shared <= limit) return null;
      const endsAt = (bucket + 1) * windowMs;
      reached.set(key, endsAt);
      if (reached.size > MAX_WINDOWS) reached.delete(reached.keys().next().value!);
      return { retryAfterSeconds: secondsUntil(endsAt) };
    }
    if (exact) return { retryAfterSeconds: 2, storeError: true };
  }
  const local = localIncr(key, windowMs);
  return local.count > limit ? { retryAfterSeconds: secondsUntil(local.resetAt) } : null;
}

/** A place for one piece of costly work on `subject` (a task or listing) in its lane. */
export async function laneLimit(config: ServiceConfig, lane: Lane, subject: string): Promise<RateDecision> {
  const exact = lane === "paid";
  for (const [key, limit, deniedBy] of [
    [`${lane}:${subject}`, PER_SUBJECT, "subject"],
    [lane, config.rateLimitGlobal, "global"],
  ] as const) {
    const denied = await count(config, key, limit, exact);
    if (denied) {
      return {
        allowed: false,
        retryAfterSeconds: denied.retryAfterSeconds,
        deniedBy: denied.storeError ? "shared-store-error" : deniedBy,
      };
    }
  }
  return ALLOWED;
}

/* --------------------------------- address -------------------------------- */

/**
 * Client IP for rate-limit bucketing. Prefers PLATFORM-SET, single-value
 * headers that a caller cannot forge — `x-vercel-forwarded-for` and `x-real-ip`
 * are written by Vercel/the proxy and are not attacker-appendable. Only if
 * neither is present do we parse `x-forwarded-for`, and then the RIGHTMOST hop
 * (the one the trusted proxy added) rather than the spoofable leftmost token.
 */
export function clientIp(request: Request): string {
  const platform =
    request.headers.get("x-vercel-forwarded-for")?.trim() ||
    request.headers.get("x-real-ip")?.trim();
  if (platform) return platform;
  const fwd = request.headers.get("x-forwarded-for");
  if (fwd) {
    const hops = fwd.split(",").map((h) => h.trim()).filter(Boolean);
    const rightmost = hops[hops.length - 1];
    if (rightmost) return rightmost;
  }
  return "unknown";
}

/** What an address is counted as: an IPv4 address itself, an IPv6 address by its /64. */
export function addressKey(ip: string): string {
  const v4 = /^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/i.exec(ip);
  if (v4) return v4[1]!;
  if (!ip.includes(":")) return ip;
  const [head = "", tail] = ip.replace(/^\[|\].*$|%.*$/g, "").toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const gap = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array<string>(gap).fill("0"), ...right];
  return `${groups.slice(0, 4).map((group) => group.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** Test hook. */
export function __resetRateLimiterForTests(): void {
  localWindows.clear();
  reached.clear();
}
