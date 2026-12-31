import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { values } from "@tetsuo-ai/marketplace-sdk";
import { loadConfig, type ServiceConfig } from "../src/config.js";
import { __resetRateLimiterForTests, laneLimit } from "../src/rate-limit.js";
import { createModerationApi } from "../src/router.js";
import { FakeNetwork, REGISTRY, RPC, someAddress, STORE, TEXTS } from "./fake-network.js";

const payer = someAddress(700_000);
const spec = { title: "Summarize the survey." };
const budget = { computeUnitPriceMicroLamports: "25000", maxPriorityFeeLamports: "50000", marginPercent: 20 };
const config = {
  ...loadConfig(), rateLimitGlobal: 300, rateLimitPerIp: 30, rateLimitWindowMs: 60_000,
  rpcUrl: RPC, jobSpecRegistryUrl: REGISTRY, jobSpecStores: [TEXTS], jobSpecRegistryToken: null,
  requesterPays: true, upstashUrl: STORE, upstashToken: "test", apiKeys: [],
};
let net: FakeNetwork;
let client = 0;
const api = (options?: Partial<ServiceConfig>) => createModerationApi({ ...config, ...options });
function post(body: unknown, path = "/v1/moderation/tasks") {
  const n = ++client;
  return new Request("http://svc.test" + path, {
    method: "POST", headers: { "x-vercel-forwarded-for": `10.0.${n >> 8}.${n & 255}` },
    body: JSON.stringify(body),
  });
}

async function task(n: number) {
  const { hex, bytes, uri } = await net.publish(spec, net.texts);
  const description = new Uint8Array(64);
  description.set(bytes);
  return { task: net.task(someAddress(n), { creator: payer, description }), spec,
    jobSpecHash: hex, specUri: uri, payer, computeBudget: budget };
}

function unavailable(response: Response, seconds = 5) {
  expect(response.status).toBe(503);
  expect(response.headers.get("retry-after")).toBe(String(seconds));
}

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["Date"], now: 1_800_000_000_000 });
  __resetRateLimiterForTests();
  net = new FakeNetwork();
  await net.start();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete process.env.MODERATION_SIGNER_SECRET;
});

it.each(["named", "new", "other", "paid"] as const)("reserves a quarter of %s across instances", async (lane) => {
  let allowed = 0;
  for (let i = 0; i < 10_000; i++) {
    if (i % 1000 === 0) __resetRateLimiterForTests();
    const ip = `10.0.${i >> 8}.${i & 255}`;
    if ((await laneLimit(config, lane, String(i), ip, false)).allowed) allowed++;
  }
  expect(allowed).toBe(225);
  for (let i = 0; i <= 75; i++) {
    expect((await laneLimit(config, lane, "verified" + i, "192.0.2." + i, true)).allowed).toBe(i < 75);
  }
  expect(net.calls.store).toBeLessThan(1250);
});

it("keeps room for an older committed job across many addresses", async () => {
  const handle = api({ rateLimitGlobal: 8 });
  const statuses = [];
  for (let i = 0; i < 20; i++) {
    const job = await task(i);
    net.task(job.task, { creator: payer, createdAt: 1n });
    statuses.push((await handle(post(job))).status);
  }
  const last = await task(150);
  const description = new Uint8Array(64);
  description.set(values.hexToBytes(last.jobSpecHash));
  net.task(last.task, { creator: payer, createdAt: 1n, description });
  expect((await handle(post(last))).status).toBe(200);
  expect(statuses.filter(status => status === 200)).toHaveLength(6);
  expect(statuses.filter(status => status === 429)).toHaveLength(14);
  expect(net.calls.simulateTransaction).toBe(7);
});

it("keeps provider capacity and counts prepared payments even for a published listing", async () => {
  const handle = api({ rateLimitGlobal: 4 });
  const { bytes, uri } = await net.publish(spec, net.texts);
  const statuses = [];
  for (let i = 0; i < 7; i++) {
    const listing = net.listing(someAddress(i), { specHash: bytes, specUri: uri, authority: payer });
    statuses.push((await handle(post({ listing, spec, specUri: uri,
      payer: i >= 5 ? payer : someAddress(111), computeBudget: budget }, "/v1/moderation/listings"))).status);
  }
  expect(statuses).toEqual([200, 200, 200, 429, 429, 200, 429]);
  expect(net.calls.simulateTransaction).toBe(4);
});

it("counts batches across instances and keeps listed jobs separate", async () => {
  const handle = api();
  const job = await task(500);
  // A full minute of earlier batches in other instances.
  net.counters.set("agenc-moderation:reads:lookup:30000000", 1200);
  expect((await handle(post({ ...job, task: someAddress(600) }))).status).toBe(429);
  expect(net.calls.getAccountInfo).toBeUndefined();
  expect((await handle(post(job))).status).toBe(200);
  expect(net.calls.getProgramAccounts).toBe(1);
});

it("shares work while reading the current listing and refreshes after it settles", async () => {
  const handle = api();
  const { bytes, uri } = await net.publish(spec, net.texts);
  const listing = net.listing(someAddress(1), { specHash: bytes, specUri: uri, authority: payer });
  const ask = () => handle(post({ listing, payer }, "/v1/moderation/listings"));
  const pair = await Promise.all([ask(), ask()]);
  expect(pair.map(r => r.status)).toEqual([200, 200]);
  const first = net.calls.store;
  expect(first).toBeGreaterThan(0);
  await ask();
  expect(net.calls.store - first).toBe(4);
});

it("shares an approval across equivalent JSON and counts cold wallet work", async () => {
  const job = await task(1);
  const handle = api();
  const reordered = Object.fromEntries(Object.entries(job).reverse());
  const answers = await Promise.all([handle(post(job)), handle(post(reordered))]);
  const once = { ...net.calls };
  expect(answers.map(r => r.status)).toEqual([200, 200]);
  expect(await answers[0].text()).toBe(await answers[1].text());
  expect((await handle(post(job))).status).toBe(200);
  expect(net.calls).toEqual(once);
  expect(once).toEqual({ getAccountInfo: 4, getMultipleAccounts: 1, "texts GET": 1, getLatestBlockhash: 1,
    getMinimumBalanceForRentExemption: 1, simulateTransaction: 1, store: 8 });
});

it.each(["down", "limited", "slow"])("backs off a %s RPC across different jobs", async (mode) => {
  const handle = api();
  const original = fetch;
  let calls = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (String(url) !== RPC) return original(url, init);
    calls++;
    if (mode === "limited") return new Response(null, { status: 429 });
    if (mode === "slow") return new Promise((_resolve, reject) =>
      init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    throw new Error("offline");
  });
  const start = performance.now();
  const first = await handle(post(await task(1)));
  expect(performance.now() - start).toBeLessThan(4000);
  unavailable(first);
  unavailable(await handle(post(await task(2))));
  expect(calls).toBe(1);
  vi.setSystemTime(Date.now() + 5001);
  vi.stubGlobal("fetch", original);
  expect((await handle(post(await task(2)))).status).toBe(200);
}, 8000);

it("uses either published copy and pauses a missing registry, including writes", async () => {
  const handle = api();
  const original = fetch;
  const job = await task(1);
  let registry = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (!String(url).startsWith(REGISTRY)) return original(url, init);
    registry++;
    return new Response(null, { status: 503 });
  });
  expect((await handle(post({ ...job, specUri: undefined }))).status).toBe(200);
  const needed = { task: net.task(someAddress(2), { creator: payer }), payer, spec: { title: "Sort the notes." } };
  unavailable(await handle(post(needed)));
  unavailable(await handle(post(needed)));
  expect(registry).toBe(1);
  expect(net.calls.getLatestBlockhash).toBe(1);
  vi.setSystemTime(Date.now() + 5001);
  vi.stubGlobal("fetch", original);
  expect((await handle(post(needed))).status).toBe(200);
  expect(net.calls["registry PUT"]).toBe(1);
});

it("uses the registry when the file store is unavailable and skips it on the next hash", async () => {
  const handle = api();
  const original = fetch;
  let reads = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (!String(url).startsWith("https://texts.test")) return original(url, init);
    reads++;
    throw new Error("offline");
  });
  for (const n of [1, 2]) {
    const payload = { ...spec, n };
    const { hex, uri } = await net.publish(payload, net.texts);
    await net.publish(payload);
    const job = { task: net.task(someAddress(n), { creator: payer }), payer, spec: payload, jobSpecHash: hex, specUri: uri };
    expect((await handle(post(job))).status).toBe(200);
  }
  expect(reads).toBe(1);
  expect(net.calls["registry GET"]).toBe(2);
});

it("waits for the signer on a payment request", async () => {
  const job = await task(1);
  delete process.env.MODERATION_SIGNER_SECRET;
  unavailable(await api()(post(job)));
  unavailable(await api()(post({ listing: someAddress(2) }, "/v1/moderation/listings")));
  expect(net.total).toBe(0);
});

it("retries a missing account, an unreadable hosted document and a missing pin", async () => {
  const handle = api();
  const job = await task(1);
  unavailable(await handle(post({ ...job, task: someAddress(2) })), 2);
  net.texts.set(job.jobSpecHash, "temporarily unavailable");
  unavailable(await handle(post({ ...job, spec: undefined })));
  unavailable(await handle(post({ task: job.task, payer })));
  expect(net.calls.getLatestBlockhash).toBeUndefined();
});

it("cancels a stalled body and caps simultaneous reads", async () => {
  vi.useFakeTimers();
  const handle = api();
  const cancelled = vi.fn();
  const slow = () => handle(new Request(post({}), {
    method: "POST", duplex: "half", body: new ReadableStream({ cancel: cancelled }),
  } as RequestInit));
  const pending = Array.from({ length: 128 }, slow);
  const extra = slow();
  await vi.advanceTimersByTimeAsync(5001);
  const timeout = new Response(null, { status: 599 });
  const first = await Promise.race([pending[0], Promise.resolve(timeout)]);
  expect(first.status).toBe(503);
  expect((await extra).status).toBe(429);
  expect(cancelled).toHaveBeenCalled();
  expect((await handle(post({}))).status).toBe(400);
});

it("limits body reads before parsing across ten thousand addresses in one minute", async () => {
  const handle = api();
  let refused = 0;
  let read = 0;
  for (let second = 0; second < 60; second++) {
    vi.setSystemTime(1_800_000_000_000 + second * 1000);
    for (let n = 0; n < 5000; n++) {
      const i = (second % 2) * 5000 + n;
      const req = new Request("http://svc.test/v1/moderation/tasks", {
        method: "POST", headers: { "x-vercel-forwarded-for": `10.0.${i >> 8}.${i & 255}` },
        duplex: "half", body: new ReadableStream({
          pull(controller) { read++; controller.close(); },
        }, { highWaterMark: 0 }),
      } as RequestInit);
      if ((await handle(req)).status === 429) refused++;
    }
  }
  expect(net.total).toBe(0);
  expect(read).toBe(60 * 256);
  expect(refused).toBe(300_000 - read);
}, 60_000);

it("gives large bodies a separate byte budget", async () => {
  const handle = api();
  const data = { notes: "a".repeat(512 * 1024 - 20) };
  for (let i = 0; i < 16; i++) expect((await handle(post(data))).status).toBe(400);
  const next = post(data);
  next.headers.set("content-length", String(512 * 1024));
  expect((await handle(next)).status).toBe(429);
  expect(next.bodyUsed).toBe(false);
  expect(net.total).toBe(0);
});

it("shares an upload by hash across different tasks and pauses unsuccessful writes", async () => {
  const handle = api();
  const jobs = [1, 2].map(n => ({ task: net.task(someAddress(n), { creator: payer }), spec, payer }));
  const original = fetch;
  let writes = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (init?.method !== "PUT") return original(url, init);
    writes++;
    return new Response(null, { status: 503 });
  });
  const replies = await Promise.all(jobs.map(job => handle(post(job))));
  expect(replies.map(r => r.status)).toEqual([503, 503]);
  const once = { ...net.calls };
  unavailable(await handle(post(jobs[0])));
  expect(writes).toBe(1);
  expect(net.calls["registry POST"]).toBe(1);
  expect(net.calls).toEqual(once);
  vi.setSystemTime(Date.now() + 5001);
  vi.stubGlobal("fetch", original);
  expect((await handle(post(jobs[0]))).status).toBe(200);
});

it("uses the second read endpoint only after a failed call and returns to the first", async () => {
  const handle = api({ rpcFallbackUrl: "https://second.test" });
  const original = fetch;
  let primary = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (String(url) === "https://second.test") return original(RPC, init);
    if (String(url) === RPC && ++primary === 1) return new Response(null, { status: 429 });
    return original(url, init);
  });
  const result = await handle(post(await task(1)));
  expect(result.status).toBe(200);
  expect(primary).toBe(1);
  vi.setSystemTime(Date.now() + 5001);
  expect((await handle(post(await task(2)))).status).toBe(200);
  expect(primary).toBeGreaterThan(1);
});

it("keeps a slow counter store out of the way of requester payments", async () => {
  const handle = api({ requesterPays: false });
  const original = fetch;
  let attempts = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (!String(url).startsWith(STORE)) return original(url, init);
    attempts++;
    return new Promise((_resolve, reject) =>
      init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
  });
  const start = performance.now();
  expect((await handle(post(await task(1)))).status).toBe(200);
  const wait = await handle(post({ ...await task(2), computeBudget: undefined, payer: undefined }));
  expect(wait.status).toBe(429);
  expect(wait.headers.get("retry-after")).toBe("5");
  expect(attempts).toBe(1);
  expect(performance.now() - start).toBeLessThan(1800);
  expect(net.calls.sendTransaction).toBeUndefined();
});

it("limits the wait for a slow registry and uses the other copy", async () => {
  const handle = api();
  const original = fetch;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (!String(url).startsWith(REGISTRY)) return original(url, init);
    return new Promise((_resolve, reject) =>
      init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
  });
  const start = performance.now();
  expect((await handle(post({ ...await task(1), specUri: undefined }))).status).toBe(200);
  expect(performance.now() - start).toBeLessThan(4000);
}, 12500);

it("does not issue a clean answer on a service-paid request when the signer is offline", async () => {
  const job = await task(1);
  delete process.env.MODERATION_SIGNER_SECRET;
  unavailable(await api({ requesterPays: false })(post({ ...job, payer: undefined, computeBudget: undefined })));
});

it("checks expiry results before spending a service place", async () => {
  vi.stubGlobal("fetch", async () => Response.json([{ result: 1 }, { error: "offline" }]));
  expect((await laneLimit(config, "paid", "task", "192.0.2.1")).deniedBy).toBe("shared-store-error");
});

it("waits for a service payment to settle before another send", async () => {
  const handle = api({ requesterPays: false });
  const original = fetch;
  const job = await task(1);
  const request = () => post({ task: job.task, spec, jobSpecHash: job.jobSpecHash });
  let sends = 0;
  let polls = 0;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (String(url) === RPC) {
      const { id, method } = JSON.parse(String(init?.body));
      if (method === "sendTransaction") {
        sends++;
        return Response.json({ jsonrpc: "2.0", id, result: "1".repeat(64) });
      }
      if (method === "getSignatureStatuses") {
        polls++;
        vi.setSystemTime(Date.now() + 16_000);
        return Response.json({ jsonrpc: "2.0", id, result: { context: { slot: 1 }, value: [null] } });
      }
    }
    return original(url, init);
  });
  const first = await handle(request());
  unavailable(first, 90);
  expect(polls).toBe(1);
  vi.setSystemTime(Date.now() + 5000);
  unavailable(await handle(request()), 85);
  expect(sends).toBe(1);
}, 15000);

it("keeps a recent answer through a burst of validation errors", async () => {
  const handle = api();
  const job = await task(1);
  expect((await handle(post(job))).status).toBe(200);
  const once = { ...net.calls };
  for (let second = 1; second <= 3; second++) {
    vi.setSystemTime(Date.now() + 2000);
    for (let i = 0; i < 200; i++) {
      expect((await handle(post({ spec, i, second }))).status).toBe(400);
    }
  }
  expect((await handle(post(job))).status).toBe(200);
  expect(net.calls).toEqual(once);
});
