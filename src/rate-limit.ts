/**
 * Two limits, in two places.
 *
 * PER ADDRESS, for every POST, before its body is read. Counted in this
 * instance's memory, so refusing costs no call to anything. With several
 * instances an address gets at most its limit from each. One IPv6 customer
 * holds a whole /64, so a /64 counts as one address.
 *
 * Count batches of chain reads, then file work and approvals by lane.
 * Each lane has a ceiling of its own. One address gets at
 * most its own limit of places in it, and one task or listing at most
 * {@link PER_SUBJECT}. When the Upstash REST env vars are set these counters
 * live in shared storage and hold across serverless instances; a ceiling that
 * is reached is remembered until the window ends, so the store is not asked
 * again. A store that did not answer is left alone for five seconds.
 *
 * When the shared store does not answer, work this service pays for waits (the
 * signer's money needs the exact count), and all other work goes on under this
 * instance's own count.
 */

import { createHmac } from "node:crypto";
import type { ServiceConfig } from "./config.js";
import type { Lane } from "./signer.js";
import { LimitReachedError } from "./errors.js";

export interface RateDecision {
  allowed: boolean;
  /** Seconds the caller should wait before retrying (when denied). */
  retryAfterSeconds: number;
  /** Which bound denied: "ip" | "subject" | "global" | "shared-store-error" | null. */
  deniedBy: "ip" | "subject" | "global" | "shared-store-error" | null;
}

const ALLOWED: RateDecision = { allowed: true, retryAfterSeconds: 0, deniedBy: null };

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

type Windows = Map<string, WindowEntry>;

const MAX_WINDOWS = 100_000;
const addressWindows: Windows = new Map();
/** Apart from the addresses, so that very many of those push no ceiling out. */
const laneWindows: Windows = new Map();

function localIncr(windows: Windows, key: string, windowMs: number, now = Date.now()): WindowEntry {
  const existing = windows.get(key);
  if (existing && existing.resetAt > now) {
    existing.count += 1;
    return existing;
  }
  const entry = { count: 1, resetAt: now + windowMs };
  windows.delete(key);
  windows.set(key, entry);
  // Bounded memory: the window that was opened first goes first.
  if (windows.size > MAX_WINDOWS) windows.delete(windows.keys().next().value!);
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
      redirect: "error",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify([
        ["INCR", key],
        ["PEXPIRE", key, String(windowMs), "NX"],
      ]),
      signal: AbortSignal.timeout(1_000),
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      return null;
    }
    const parsed = (await response.json()) as Array<{ result?: unknown }>;
    const count = parsed?.[0]?.result;
    const expiry = parsed?.[1]?.result;
    return typeof count === "number" && Number.isSafeInteger(count) && count > 0 &&
      (expiry === 0 || expiry === 1) ? count : null;
  } catch {
    return null;
  }
}

/* --------------------------------- limits --------------------------------- */

/** One POST from this address. Nothing but this instance's memory is asked. */
export function addressLimit(config: ServiceConfig, ip: string): RateDecision {
  const posts = localIncr(addressWindows, addressKey(ip), config.rateLimitWindowMs);
  return posts.count > config.rateLimitPerIp
    ? { allowed: false, retryAfterSeconds: secondsUntil(posts.resetAt), deniedBy: "ip" }
    : ALLOWED;
}

/** Ceilings known to be reached, by key, until their window ends. */
const reached = new Map<string, number>();
// Keep the few per-class budgets independent of the address and subject maps.
const attempts: Windows = new Map();
let saturatedUntil = 0;

/** After a store that did not answer, nobody waits for it again until then. */
const STORE_PAUSE_MS = 5_000;
let storePausedUntil = 0;

function reach(key: string, until: number): { retryAfterSeconds: number } {
  // A late reply from the previous window cannot reopen this one.
  if (until > Date.now()) {
    if (reached.size >= MAX_WINDOWS) {
      for (const [id, end] of reached) if (end <= Date.now()) reached.delete(id);
    }
    // Never evict a live refusal even with unusually long configured windows.
    if (reached.size < MAX_WINDOWS) reached.set(key, Math.max(until, reached.get(key) ?? 0));
    else saturatedUntil = Math.max(saturatedUntil, until);
  }
  return { retryAfterSeconds: secondsUntil(until) };
}

/** When a ceiling that is known to be reached opens again, or null. */
function closedUntil(key: string): number | null {
  if (saturatedUntil > Date.now()) return saturatedUntil;
  const until = reached.get(key);
  if (until === undefined) return null;
  if (until > Date.now()) return until;
  reached.delete(key);
  return null;
}

/** Count one on `key`: null when it is still within `limit`, else when to come back. */
async function count(
  config: ServiceConfig,
  key: string,
  limit: number,
  exact: boolean,
  bucket = Math.floor(Date.now() / config.rateLimitWindowMs),
): Promise<{ retryAfterSeconds: number; storeError?: true } | null> {
  const windowMs = config.rateLimitWindowMs;
  if (config.upstashUrl && config.upstashToken) {
    // Instances agree within a window. No visitor address goes to shared storage.
    const sharedKey = key.includes(":ip:")
      ? key.slice(0, key.indexOf(":ip:") + 4) + createHmac("sha256", config.upstashToken)
          .update(`moderation-limit:${bucket}:${key}`).digest("hex")
      : key;
    const shared =
      Date.now() < storePausedUntil
        ? null
        : await upstashIncr(
            config.upstashUrl,
            config.upstashToken,
            `agenc-moderation:${sharedKey}:${bucket}`,
            windowMs,
          );
    if (shared !== null) {
      // The request that took the last place may continue. Later ones wait locally.
      if (shared >= limit) {
        const full = reach(key, (bucket + 1) * windowMs);
        if (shared > limit) return full;
      }
      return null;
    }
    if (Date.now() >= storePausedUntil) storePausedUntil = Date.now() + STORE_PAUSE_MS;
    if (exact) return { retryAfterSeconds: secondsUntil(storePausedUntil), storeError: true };
  }
  const local = localIncr(laneWindows, key, windowMs);
  return local.count > limit ? reach(key, local.resetAt) : null;
}

/** One counter per outgoing batch. A list hit has capacity even after ordinary lookups stop. */
const READ_LIMITS = { lookup: 1200, listed: 2400, list: 120 };
export type ReadPool = keyof typeof READ_LIMITS;
export async function readLimit(config: ServiceConfig, pool: ReadPool): Promise<void> {
  const key = `reads:${pool}`;
  const until = closedUntil(key);
  const denied = until === null
    ? await count(config, key, READ_LIMITS[pool], false)
    : { retryAfterSeconds: secondsUntil(until) };
  if (denied) throw new LimitReachedError("Too many chain reads. Retry shortly.", denied.retryAfterSeconds);
}

/** The chain can qualify a request for the last quarter. Every request counts against the total. */
export async function laneLimit(
  config: ServiceConfig,
  lane: Lane,
  subject: string,
  ip: string,
  verified = false,
): Promise<RateDecision> {
  const total = config.rateLimitGlobal;
  const open = total - Math.floor(total / 4);
  const counts: Array<[string, number, "ip" | "subject" | "global"]> = [
    [`${lane}:ip:${addressKey(ip)}`, config.rateLimitPerIp, "ip"],
    [`${lane}:${subject}`, PER_SUBJECT, "subject"],
  ];
  if (!verified && open < total) counts.push([`${lane}:open`, open, "global"]);
  counts.push([lane, total, "global"]);
  const now = Date.now();
  const bucket = Math.floor(now / config.rateLimitWindowMs);
  const end = (bucket + 1) * config.rateLimitWindowMs;
  for (const [index, [key, limit, deniedBy]] of counts.entries()) {
    // Another request may have filled any remaining counter during the last await.
    for (let i = index; i < counts.length; i++) {
      const [id, , by] = counts[i]!;
      const until = closedUntil(id);
      if (until !== null) return { allowed: false, retryAfterSeconds: secondsUntil(until), deniedBy: by };
    }
    if (index === 0) {
      // Bound attempts even when most are refused at the subject check. Align
      // this budget with shared windows so a bucket cannot span two budgets.
      const duration = limiterMode(config) === "shared" ? end - now : config.rateLimitWindowMs;
      const used = localIncr(attempts, `${lane}:${verified}`, duration, now);
      if (used.count > Math.max(100, total * 2)) {
        return { allowed: false, retryAfterSeconds: secondsUntil(used.resetAt), deniedBy: "global" };
      }
    }
    const denied = await count(config, key, limit, lane === "paid", bucket);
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
  if (ip.length > 60 || !ip.includes(":")) return ip.slice(0, 60);
  const [head = "", tail] = ip.replace(/^\[|\].*$|%.*$/g, "").toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const gap = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array<string>(gap).fill("0"), ...right];
  return `${groups.slice(0, 4).map((group) => group.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** Test hook. */
export function __resetRateLimiterForTests(): void {
  addressWindows.clear();
  laneWindows.clear();
  reached.clear();
  attempts.clear();
  saturatedUntil = 0;
  storePausedUntil = 0;
}
