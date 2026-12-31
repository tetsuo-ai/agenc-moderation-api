/**
 * What a request costs: cheap checks before anything is asked, one address
 * bounded on its own, shared ceilings and one round of reads for requests
 * that need the same facts.
 */
import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { findTaskModerationPda, ListingState, TaskStatus, values } from "@tetsuo-ai/marketplace-sdk";
import { __resetRateLimiterForTests, addressLimit, laneLimit, PER_SUBJECT } from "../src/rate-limit.js";
import { createModerationApi } from "../src/router.js";
import { loadConfig, type ServiceConfig } from "../src/config.js";
import { FakeNetwork, REGISTRY, RPC, someAddress, STORE, TEXTS } from "./fake-network.js";

const CREATOR = someAddress(900_001);
const SPEC = { kind: "agenc.marketplace.jobSpec", title: "Summarize three research papers" };

// The guard for strangers' addresses refuses to connect to this computer, so what it brings is given here.
vi.mock("../src/ssrf-fetch.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/ssrf-fetch.js")>()),
  fetchJobSpecBody: async () => {
    const text = JSON.stringify(SPEC);
    return { text, sha256: createHash("sha256").update(text).digest("hex") };
  },
}));

let net: FakeNetwork;
let clients = 0;

function api(config: Partial<ServiceConfig> = {}) {
  return createModerationApi({
    rpcUrl: RPC, jobSpecRegistryUrl: REGISTRY, jobSpecRegistryToken: "test", jobSpecStores: [TEXTS],
    attestationTtlSeconds: 3_600,
    rateLimitPerIp: 6, rateLimitGlobal: 5, rateLimitWindowMs: 60_000,
    upstashUrl: STORE, upstashToken: "test", requesterPays: true, apiKeys: [],
    ...config,
  });
}

/** A POST from an address of its own, unless one is named. */
function post(body: unknown, { path = "/v1/moderation/tasks", ip = "" } = {}): Request {
  clients += 1;
  return new Request(`http://svc.test${path}`, {
    method: "POST",
    headers: { "x-vercel-forwarded-for": ip || `10.${clients >> 16}.${(clients >> 8) & 255}.${clients & 255}` },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

/**
 * A posted request as the AgenC wallet makes it: the text is published in its
 * store, not at the registry, and the task's description carries the hash.
 */
async function postedJob(n: number, fields: { createdAt?: bigint } = {}) {
  const spec = { ...SPEC, job: n };
  const { hex, bytes, uri } = await net.publish(spec, net.texts);
  const description = new Uint8Array(64);
  description.set(bytes);
  const task = net.task(someAddress(n), { creator: CREATOR, description, ...fields });
  return { task, jobSpecHash: hex, spec, specUri: uri, payer: CREATOR };
}

/** A task that names no text on chain, with a spec nobody published. */
function plainJob(n: number, text = 0, createdAt = Math.floor(Date.now() / 1000)) {
  const task = net.task(someAddress(n), { creator: CREATOR, createdAt: BigInt(createdAt) });
  return { task, spec: { ...SPEC, job: n, text }, payer: CREATOR };
}

const budget = (price: number) => ({
  computeUnitPriceMicroLamports: String(price), maxPriorityFeeLamports: "50000", marginPercent: 20,
});

beforeEach(async () => {
  // The clock runs, but every test begins with a new minute: the shared counts go by the minute.
  vi.useFakeTimers({ toFake: ["Date"], shouldAdvanceTime: true, now: Math.ceil(Date.now() / 60_000) * 60_000 });
  __resetRateLimiterForTests();
  net = new FakeNetwork();
  await net.start();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete process.env.MODERATION_SIGNER_SECRET;
});

describe("cheap checks come first", () => {
  it("refuses what has no valid form without asking anything, and uses up no ceiling", async () => {
    const handler = api();
    const job = await postedJob(1);
    const wrong: Array<[Request, number]> = [];
    for (let round = 0; round < 10; round += 1) {
      wrong.push(
        [post("{nope"), 400],
        [post([1, 2]), 400],
        [post({ task: "not-a-task", spec: SPEC }), 400],
        // 32 base58 characters, but not 32 bytes.
        [post({ task: "1".repeat(31) + "zz", spec: SPEC, payer: CREATOR }), 400],
        [post({ task: job.task, jobSpecHash: "zz", payer: CREATOR }), 400],
        [post({ task: job.task, jobSpecHash: job.jobSpecHash, spec: SPEC, payer: CREATOR }), 422],
        [post({ task: job.task, jobSpecHash: job.jobSpecHash, payer: CREATOR }), 400],
        [post({ task: job.task, jobSpecHash: job.jobSpecHash, specUri: "http://store.test/", payer: CREATOR }), 422],
        [post({ task: job.task, jobSpecHash: job.jobSpecHash, spec: job.spec }), 402],
        [post({ listing: "xx" }, { path: "/v1/moderation/listings" }), 400],
        [post({ taskPda: job.task }, { path: "/api/task-moderation/attest" }), 400],
        [post(job, { path: "/v1/moderation/shirts" }), 404],
        [post("x".repeat(600 * 1024)), 413],
      );
    }
    for (const [request, status] of wrong) expect((await handler(request)).status).toBe(status);
    expect(net.total).toBe(0);

    const answer = await handler(post(job));
    expect(answer.status).toBe(200);
    expect(((await answer.json()) as { payment: { payer: string } }).payment.payer).toBe(CREATOR);
  });

  it("bounds one address on its own, in memory, whatever it sends", async () => {
    const handler = api();
    const statuses: number[] = [];
    for (let i = 0; i < 20; i += 1) statuses.push((await handler(post("{nope", { ip: "203.0.113.7" }))).status);
    expect(statuses).toEqual([...Array(6).fill(400), ...Array(14).fill(429)]);
    const refused = await handler(post("{nope", { ip: "203.0.113.7" }));
    expect(Number(refused.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(net.total).toBe(0);
    expect((await handler(post(await postedJob(1)))).status).toBe(200);
  });

  it("counts the addresses of one IPv6 /64 as one", async () => {
    const handler = api();
    const statuses: number[] = [];
    for (let i = 0; i < 10; i += 1) {
      statuses.push((await handler(post("{nope", { ip: `2001:db8:1:2::${i.toString(16)}` }))).status);
    }
    expect(statuses.filter((status) => status === 429)).toHaveLength(4);
    expect((await handler(post("{nope", { ip: "2001:db8:1:3::1" }))).status).toBe(400);
  });
});

describe("a job has to exist and wait for a check", () => {
  const askAbout = async (handler: ReturnType<typeof api>, count: number, from = 5_000) => {
    const answers = await Promise.all(
      Array.from({ length: count }, (_, n) =>
        handler(post({ task: someAddress(from + n), spec: SPEC, payer: CREATOR })),
      ),
    );
    return answers.filter((answer) => answer.status === 503).length;
  };

  it("compares very many tasks that do not exist with one list of the open ones", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
    const handler = api();
    const job = await postedJob(1);
    expect(await askAbout(handler, 3_000)).toBe(128);
    expect(net.calls).toEqual({ getMultipleAccounts: 1, getProgramAccounts: 1, store: 2 });

    // An open job goes through meanwhile. One that is made now is on the next list.
    expect((await handler(post(job))).status).toBe(200);
    const fresh = await postedJob(2);
    const early = await handler(post(fresh));
    expect(early.status).toBe(503);
    expect(await early.json()).toMatchObject({ ok: false, retryable: true });
    vi.setSystemTime(Date.now() + 5_001);
    expect((await handler(post(fresh))).status).toBe(200);
    expect(net.calls.getProgramAccounts).toBe(2);

    // Quiet again after ten seconds: a new job is found at once.
    vi.setSystemTime(Date.now() + 10_001);
    expect((await handler(post(await postedJob(3)))).status).toBe(200);
    expect(net.calls.getProgramAccounts).toBe(2);
  });

  it("lists only open tasks without a worker, and all listings", async () => {
    const handler = api();
    const { hex, bytes } = await net.publish(SPEC);
    await postedJob(3);
    const taken = net.task(someAddress(1), { creator: CREATOR, status: TaskStatus.InProgress, currentWorkers: 1 });
    const listing = net.listing(someAddress(2), { specHash: bytes, authority: CREATOR, state: ListingState.Paused });
    await askAbout(handler, 100);
    const answer = await handler(post({ task: taken, jobSpecHash: hex, spec: SPEC, payer: CREATOR }));
    expect(answer.status).toBe(503);
    const path = "/v1/moderation/listings";
    expect((await handler(post({ listing, spec: SPEC, payer: CREATOR }, { path }))).status).toBe(200);
    expect((await handler(post({ listing: taken, spec: SPEC, payer: CREATOR }, { path }))).status).toBe(503);
    expect(net.calls.getProgramAccounts).toBe(2);
  });

  it("does not believe a list without a single job", async () => {
    const handler = api();
    const accounts = net.accounts;
    const job = await postedJob(1);
    net.accounts = new Map();
    await askAbout(handler, 100);
    net.accounts = accounts;
    expect((await handler(post(job))).status).toBe(200);
  });

  it("looks them up in groups when the RPC node gives no list", async () => {
    net.listsAccounts = false;
    const handler = api();
    for (let n = 0; n < 5; n++) {
      if (n === 2 || n === 4) vi.setSystemTime(Date.now() + 1_000);
      expect(await askAbout(handler, 90, 5000 + 90 * n)).toBe(90);
    }
    expect(net.calls.getProgramAccounts).toBe(1);
    expect(net.calls.getMultipleAccounts).toBeLessThanOrEqual(6);
    expect((await handler(post(await postedJob(1)))).status).toBe(200);
  });

  it("does not close an address because of tasks that do not exist", async () => {
    // A shop's server or a relay sends the requests of many people from one address.
    const handler = api({ rateLimitPerIp: 100 });
    const ip = "203.0.113.7";
    for (let n = 0; n < 20; n += 1) {
      const request = post({ task: someAddress(5_000 + n), spec: SPEC, payer: CREATOR }, { ip });
      expect((await handler(request)).status).toBe(503);
    }
    expect((await handler(post(await postedJob(1), { ip }))).status).toBe(200);
  });

  it("reads no more of an account than its own are large", async () => {
    const handler = api();
    net.put(someAddress(1), new Uint8Array(1_000_000));
    expect((await handler(post({ task: someAddress(1), spec: SPEC, payer: CREATOR }))).status).toBe(404);
    expect((await handler(post(await postedJob(2)))).status).toBe(200);
    expect(net.largest).toBeLessThanOrEqual(2_048);
  });

  it("finds a task that was created a moment after it was first asked for", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
    const handler = api();
    const job = await postedJob(1);
    const account = net.accounts.get(job.task)!;
    net.accounts.delete(job.task);
    expect((await handler(post(job))).status).toBe(503);
    net.accounts.set(job.task, account);
    expect((await handler(post(job))).status).toBe(503);
    expect(net.calls.getAccountInfo).toBe(1);
    vi.setSystemTime(Date.now() + 2_001);
    expect((await handler(post(job))).status).toBe(200);
  });

  it.each([
    ["taken", { status: TaskStatus.InProgress, currentWorkers: 1 }],
    ["open with a worker", { currentWorkers: 1 }],
    ["finished", { status: TaskStatus.Completed, completions: 1 }],
    ["cancelled", { status: TaskStatus.Cancelled }],
  ])("answers 409 for a task that is %s", async (_name, fields) => {
    const { hex } = await net.publish(SPEC);
    const task = net.task(someAddress(1), { creator: CREATOR, ...fields });
    const answer = await api()(post({ task, jobSpecHash: hex, spec: SPEC, payer: CREATOR }));
    expect(answer.status).toBe(409);
    expect(await answer.json()).toMatchObject({ ok: false, code: "TASK_NOT_WAITING" });
    expect(net.calls).toEqual({ getAccountInfo: 1, store: 1 });
  });

  it("answers 409 for a retired listing and 404 for an account that is no listing or task", async () => {
    const handler = api();
    const { bytes } = await net.publish(SPEC);
    const retired = net.listing(someAddress(1), { specHash: bytes, authority: CREATOR, state: ListingState.Retired });
    const path = "/v1/moderation/listings";
    const answer = await handler(post({ listing: retired, spec: SPEC, payer: CREATOR }, { path }));
    expect(answer.status).toBe(409);
    expect(await answer.json()).toMatchObject({ code: "LISTING_RETIRED" });

    const job = await postedJob(2);
    // The right kind under another program, and another kind under this program.
    net.put(someAddress(3), net.accounts.get(job.task)!.data, someAddress(77));
    expect((await handler(post({ ...job, task: someAddress(3) }))).status).toBe(404);
    expect((await handler(post({ ...job, task: retired }))).status).toBe(404);
  });
});

describe("the same facts are read once", () => {
  it("answers a repeated request from memory, also while the first is being worked out", async () => {
    const handler = api();
    net.rpcDelayMs = 20;
    const job = { ...(await postedJob(1)), computeBudget: budget(25_000) };
    const first = await Promise.all(Array.from({ length: 100 }, () => handler(post(job))));
    const once = { ...net.calls };
    expect(once.simulateTransaction).toBe(1);
    expect(once.getLatestBlockhash).toBe(1);
    expect(once["texts GET"]).toBe(1);
    expect(once["registry GET"]).toBeUndefined();
    expect(once.store).toBe(8);
    const bodies = new Set(await Promise.all(first.map((answer) => answer.text())));
    expect(bodies.size).toBe(1);
    for (let i = 0; i < 100; i += 1) {
      const again = await handler(post(job));
      expect(again.status).toBe(200);
      expect(bodies.has(await again.text())).toBe(true);
    }
    expect(net.calls).toEqual(once);
  });

  it("prepares a fresh approval once the last one is 15 seconds old", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
    const handler = api();
    const job = await postedJob(1);
    const text = async () => (await handler(post(job))).text();
    const first = await text();
    vi.setSystemTime(Date.now() + 14_000);
    expect(await text()).toBe(first);
    vi.setSystemTime(Date.now() + 1_001);
    expect(await text()).not.toBe(first);
    expect(net.calls.getLatestBlockhash).toBe(2);
  });

  it("works out other terms for the same approval with only counter calls", async () => {
    const handler = api({ rateLimitGlobal: 50 });
    const job = await postedJob(1);
    expect((await handler(post({ ...job, computeBudget: budget(1) }))).status).toBe(200);
    const once = { ...net.calls };
    const prices = new Set<string>();
    for (let price = 2; price <= PER_SUBJECT; price += 1) {
      const answer = await handler(post({ ...job, computeBudget: budget(price) }));
      expect(answer.status).toBe(200);
      prices.add(((await answer.json()) as { payment: { transaction: string } }).payment.transaction);
    }
    expect(prices.size).toBe(PER_SUBJECT - 1);
    expect(net.calls).toEqual({ ...once, store: once.store + 3 * (PER_SUBJECT - 1) });
    expect((await handler(post({ ...job, computeBudget: budget(11) }))).status).toBe(429);
  });

  it("measures what a payment consumes once in five minutes, and again when the deposit changes", async () => {
    const handler = api();
    const job = { ...(await postedJob(1)), computeBudget: budget(1) };
    for (let minute = 0; minute < 5; minute += 1) {
      vi.setSystemTime(Date.now() + 55_000);
      expect((await handler(post(job))).status).toBe(200);
    }
    expect(net.calls.simulateTransaction).toBe(1);
    // The approval has landed: its record exists, and renewing it takes no deposit.
    const [record] = await findTaskModerationPda({
      task: job.task, jobSpecHash: values.hexToBytes(job.jobSpecHash), moderator: net.moderator,
    });
    net.put(record, new Uint8Array(234));
    vi.setSystemTime(Date.now() + 16_000);
    const renewed = await handler(post(job));
    expect(await renewed.json()).toMatchObject({ payment: { depositLamports: "0" } });
    expect(net.calls.simulateTransaction).toBe(2);
  });
});

describe("a listing's words can change", () => {
  const path = "/v1/moderation/listings";

  async function listed(title: string) {
    const { bytes, uri, hex } = await net.publish({ ...SPEC, title }, net.texts);
    net.listing(someAddress(1), {
      specHash: bytes, specUri: uri, authority: CREATOR, updatedAt: BigInt(Math.floor(Date.now() / 1000)),
    });
    return { spec: { ...SPEC, title }, hex };
  }

  it("checks the latest listing state on repeated inline requests", async () => {
    const handler = api();
    const old = await listed("Summarize the report.");
    const ask = () => handler(post({ listing: someAddress(1), spec: old.spec, payer: CREATOR }, { path }));
    expect((await ask()).status).toBe(200);
    await listed("Summarize the chapter.");
    expect((await ask()).status).toBe(422);
  });

  it("checks new words against the chain of now, also when the old ones were just read", async () => {
    const handler = api();
    const old = await listed("The first words");
    expect((await handler(post({ listing: someAddress(1), spec: old.spec, payer: CREATOR }, { path }))).status).toBe(200);
    const next = await listed("The second words");
    const answer = await handler(post({ listing: someAddress(1), spec: next.spec, payer: CREATOR }, { path }));
    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({ specHash: next.hex });
    vi.setSystemTime(Date.now() + 16_000);
    expect((await handler(post({ listing: someAddress(1), spec: old.spec, payer: CREATOR }, { path }))).status).toBe(422);
  });

  it.each([
    ["nothing", {}],
    ["null", { spec: null }],
    ["a hash this endpoint does not read", { jobSpecHash: "ab".repeat(32) }],
  ])("approves the words of now when a request sends %s for a text", async (_name, extra) => {
    const handler = api();
    const request = () => post({ listing: someAddress(1), payer: CREATOR, ...extra }, { path });
    const old = await listed("The first words");
    expect(await (await handler(request())).json()).toMatchObject({ verdict: "clean", specHash: old.hex });
    const next = await listed("The second words");
    expect(await (await handler(request())).json()).toMatchObject({ verdict: "clean", specHash: next.hex });
  });
});

describe("published texts and the cost of each approval", () => {
  it("asks for a posted job's text only where the wallet published it", async () => {
    const handler = api({ rateLimitGlobal: 50 });
    const job = await postedJob(1);
    for (let price = 1; price <= PER_SUBJECT; price += 1) {
      const answer = await handler(post({ ...job, computeBudget: budget(price) }));
      expect(await answer.json()).toMatchObject({ verdict: "clean", pinned: false, specRegistryUri: job.specUri });
    }
    expect(net.calls["texts GET"]).toBe(1);
    expect(net.calls["registry GET"]).toBeUndefined();
    expect(net.calls.store).toBe(35);
  });

  it("counts the approval once across different sources", async () => {

    const handler = api({ rateLimitGlobal: 31 });
    const jobs = await Promise.all(Array.from({ length: 6 }, (_, n) => postedJob(n, n % 2 ? {} : { createdAt: 1n })));
    for (let n = 0; n < 60; n += 1) {
      const job = jobs[n % 6]!;
      const variant = [
        { ...job, note: n },
        { ...job, specUri: `https://elsewhere.test/${n}.json` },
        { ...job, specUri: undefined, note: n },
        { task: job.task, jobSpecHash: job.jobSpecHash, specUri: job.specUri, payer: CREATOR, note: n },
        { task: job.task, jobSpecHash: job.jobSpecHash, specUri: `https://elsewhere.test/${n}`, payer: CREATOR },
      ][n % 5];
      expect((await handler(post(variant))).status).toBe(200);
    }
    expect(net.counters.get(`agenc-moderation:named:${Math.floor(Date.now() / 60_000)}`)).toBe(30);
    expect((await handler(post(await postedJob(100)))).status).toBe(200);
  });

  it("reads each published text once, however many are asked for in turn", async () => {
    const handler = api({ rateLimitGlobal: 200 });
    const jobs = await Promise.all(Array.from({ length: 40 }, (_, n) => postedJob(n)));
    for (let round = 0; round < 5; round += 1) {
      const answers = await Promise.all(jobs.map(({ task, jobSpecHash, specUri, payer }) =>
        handler(post({ task, jobSpecHash, specUri, payer, round }))));
      expect(new Set(answers.map((answer) => answer.status))).toEqual(new Set([200]));
    }
    expect(net.calls["texts GET"]).toBe(40);
    expect(net.calls["registry GET"]).toBeUndefined();
  });

  it("looks for a text that is published nowhere once in two seconds", async () => {
    const handler = api({ rateLimitGlobal: 50 });
    const job = await postedJob(1);
    net.texts.clear();
    const { task, jobSpecHash, specUri, payer } = job;
    for (let n = 0; n < 9; n += 1) {
      const uri = n % 2 ? specUri : `${REGISTRY}/api/job-specs/${jobSpecHash}`;
      expect((await handler(post({ task, jobSpecHash, specUri: uri, payer, note: n }))).status).toBe(503);
    }
    expect(net.calls["texts GET"]).toBe(1);
    expect(net.calls["registry GET"]).toBe(1);
    expect(net.calls.store).toBe(29);
    net.texts.set(jobSpecHash, job.spec);
    vi.setSystemTime(Date.now() + 2_001);
    expect((await handler(post({ task, jobSpecHash, specUri, payer, note: 31 }))).status).toBe(200);
  });

  it("knows an address elsewhere that served the text, and counts each payment", async () => {
    const handler = api({ rateLimitGlobal: 10 });
    const { bytes } = await values.canonicalJobSpecHash(SPEC);
    const description = new Uint8Array(64);
    description.set(bytes, 32);
    const task = net.task(someAddress(1), { creator: CREATOR, description });
    const job = { task, spec: SPEC, specUri: "https://elsewhere.test/spec.json", payer: CREATOR };
    for (let price = 1; price <= PER_SUBJECT; price += 1) {
      const answer = await handler(post({ ...job, computeBudget: budget(price) }));
      expect(await answer.json()).toMatchObject({ verdict: "clean", retrievable: true });
    }
    expect(net.calls.store).toBe(35);
  });

  it("reads a listing's spec there once, and counts each approval", async () => {
    const handler = api({ rateLimitGlobal: 50 });
    const { hex, bytes } = await net.publish(SPEC);
    const specUri = `${REGISTRY}/api/job-specs/${hex}`;
    const listing = net.listing(someAddress(1), { specHash: bytes, specUri, authority: CREATOR });
    for (let price = 1; price <= PER_SUBJECT; price += 1) {
      const answer = await handler(
        post({ listing, payer: CREATOR, computeBudget: budget(price) }, { path: "/v1/moderation/listings" }),
      );
      expect(answer.status).toBe(200);
      expect(await answer.json()).toMatchObject({ verdict: "clean", specHash: hex, specRegistryUri: specUri });
    }
    expect(net.calls["registry GET"]).toBe(1);
    expect(net.calls.store).toBe(43);
  });

  it("refuses what the registry has under that address when it is another text", async () => {
    const { hex, bytes } = await net.publish(SPEC);
    net.specs.set(hex, { ...SPEC, title: "Something else" });
    const specUri = `${REGISTRY}/api/job-specs/${hex}`;
    const listing = net.listing(someAddress(1), { specHash: bytes, specUri, authority: CREATOR });
    const answer = await api()(post({ listing, payer: CREATOR }, { path: "/v1/moderation/listings" }));
    expect(answer.status).toBe(503);
    expect(net.calls.simulateTransaction).toBeUndefined();
  });

  it("counts every other fetch, also of the registry's address for a text the chain does not name", async () => {
    const handler = api();
    const task = net.task(someAddress(1), { creator: CREATOR });
    for (let n = 0; n < 8; n += 1) {
      const jobSpecHash = (n + 1).toString(16).padStart(64, "0");
      await handler(post({ task, jobSpecHash, specUri: `${REGISTRY}/api/job-specs/${jobSpecHash}`, payer: CREATOR }));
    }
    expect(net.calls["registry GET"]).toBe(4);
    expect(net.calls.store).toBeGreaterThan(0);
  });
});

describe("one call that hangs", () => {
  it("is given up by everyone who waits for it, and every RPC call has such an end", async () => {
    const handler = api({ requesterPays: true, rateLimitGlobal: 10 });
    for (let n = 0; n < 3; n += 1) await handler(post({ ...(await postedJob(n)), computeBudget: budget(1) }));
    expect(net.unbounded).toBe(0);
    net.silent.add("getLatestBlockhash");
    vi.setSystemTime(Date.now() + 6_000);
    const started = performance.now();
    const answers = await Promise.all([10, 11, 12].map(async (n) => handler(post(await postedJob(n)))));
    expect(answers.map((answer) => answer.status)).toEqual([503, 503, 503]);
    expect(performance.now() - started).toBeLessThan(8_000);
    net.silent.clear();
    vi.setSystemTime(Date.now() + 2_001);
    expect((await handler(post(await postedJob(13)))).status).toBe(200);
  }, 15_000);
});

describe("ceilings for approvals", () => {
  it("is not pushed out of memory by very many addresses", async () => {
    const config = { ...loadConfig(), rateLimitGlobal: 3, rateLimitPerIp: 100, upstashUrl: null, upstashToken: null };
    const place = async (n: number) => (await laneLimit(config, "paid", `task-${n}`, `203.0.113.${n}`)).allowed;
    expect([await place(1), await place(2), await place(3), await place(4)]).toEqual([true, true, true, false]);
    for (let n = 0; n < 100_001; n += 1) addressLimit(config, `10.${n >> 16}.${(n >> 8) & 255}.${n & 255}`);
    expect(await place(5)).toBe(false);
  });

  it("holds back unnamed texts when their ceiling is reached, and no posted, hired or listed job", async () => {
    const handler = api();
    const statuses: number[] = [];
    for (let n = 0; n < 8; n += 1) statuses.push((await handler(post(plainJob(100 + n)))).status);
    expect(statuses).toEqual([200, 200, 200, 200, 429, 429, 429, 429]);
    expect(net.calls["registry PUT"]).toBe(4);

    // The named lane is independent.
    for (let n = 0; n < 4; n += 1) expect((await handler(post(await postedJob(200 + n)))).status).toBe(200);
    const { hex, bytes } = await net.publish(SPEC);
    const description = new Uint8Array(64);
    description.set(bytes, 32);
    const hired = net.task(someAddress(300), { creator: CREATOR, description });
    expect((await handler(post({ task: hired, jobSpecHash: hex, spec: SPEC, payer: CREATOR }))).status).toBe(200);
    const listing = net.listing(someAddress(301), { specHash: bytes, authority: CREATOR });
    const listed = await handler(
      post({ listing, spec: SPEC, payer: CREATOR }, { path: "/v1/moderation/listings" }),
    );
    expect(listed.status).toBe(200);
  });

  it("keeps older tasks and new ones apart", async () => {
    const handler = api();
    const yesterday = Math.floor(Date.now() / 1000) - 86_400;
    const old: number[] = [];
    for (let n = 0; n < 7; n += 1) old.push((await handler(post(plainJob(100 + n, 0, yesterday)))).status);
    expect(old).toEqual([200, 200, 200, 200, 429, 429, 429]);
    expect((await handler(post(plainJob(200)))).status).toBe(200);
  });

  it("gives one address its own share of a ceiling, across instances", async () => {
    // Instances share nothing but the store; in this process the counts in memory are cleared instead.
    const statuses: number[] = [];
    for (let n = 0; n < 10; n += 1) {
      __resetRateLimiterForTests();
      const handler = api({ rateLimitGlobal: 100 });
      statuses.push((await handler(post(plainJob(100 + n), { ip: "203.0.113.7" }))).status);
    }
    expect(statuses).toEqual([...Array(6).fill(200), ...Array(4).fill(429)]);
    expect((await api({ rateLimitGlobal: 100 })(post(plainJob(200)))).status).toBe(200);
  });

  it("does not answer one caller with the place another one did not get", async () => {
    const handler = api({ rateLimitGlobal: 4 });
    const { bytes } = await values.canonicalJobSpecHash(SPEC);
    const specUri = "https://store.test/spec.json";
    const path = "/v1/moderation/listings";
    const updatedAt = BigInt(Math.floor(Date.now() / 1000));
    const others = [1, 2].map((n) =>
      net.listing(someAddress(n), { specHash: bytes, specUri, authority: CREATOR, updatedAt }));
    const stranger = someAddress(900_002);
    net.calls = {};
    for (let i = 0; i < 3; i++) {
      expect((await handler(post({ listing: others[0], payer: stranger }, { path }))).status).toBe(200);
    }
    // The same text at the same address, on another listing: the ceiling for strangers is reached ...
    __resetRateLimiterForTests();
    const later = api({ rateLimitGlobal: 4 });
    expect((await later(post({ listing: others[1], payer: stranger }, { path }))).status).toBe(429);
    // ... and the provider, who asks a moment later, is counted on its own.
    expect((await later(post({ listing: others[1], payer: CREATOR }, { path }))).status).toBe(200);
  });

  it("gives one task a bounded number of different texts", async () => {
    const handler = api({ rateLimitGlobal: 100 });
    for (let text = 0; text < PER_SUBJECT; text += 1) {
      expect((await handler(post(plainJob(1, text)))).status).toBe(200);
    }
    const more = await handler(post(plainJob(1, PER_SUBJECT)));
    expect(more.status).toBe(429);
    expect(await more.json()).toMatchObject({ ok: false, reasons: [], retryAfterSeconds: expect.any(Number) });
    expect((await handler(post(plainJob(2)))).status).toBe(200);
  });

  it("counts only chain reads once a ceiling is reached", async () => {
    const handler = api();
    for (let n = 0; n < 5; n += 1) await handler(post(await postedJob(n)));
    expect(net.calls.store).toBe(32);
    for (let n = 0; n < 5; n += 1) await handler(post(plainJob(100 + n)));
    expect(net.calls.store).toBe(62);
    await handler(post(plainJob(105)));
    const asked = net.calls.store!;
    // New subjects need two reads. There is no further question about admission.
    for (let n = 0; n < 5; n += 1) expect((await handler(post(plainJob(106 + n)))).status).toBe(429);
    expect(net.calls.store).toBe(asked + 10);
  });

  it("goes on without the store when the caller pays, and waits for it when this service pays", async () => {
    net.storeUp = false;
    expect((await api()(post(plainJob(1)))).status).toBe(200);
    const paying = await api({ requesterPays: false })(post({ ...plainJob(2), payer: undefined }));
    expect(paying.status).toBe(429);
    expect(((await paying.json()) as { error: string }).error).toContain("store temporarily unavailable");
    expect(net.calls.sendTransaction).toBeUndefined();
  });
});


it("counts the visitor in shared storage with a window-specific identifier", async () => {
  const address = "192.0.2.50";
  const config = { ...loadConfig(), upstashUrl: STORE, upstashToken: "test" };
  await laneLimit(config, "new", "task", address);
  const first = [...net.counters.keys()].find(key => key.includes(":ip:"))!;
  expect(first).not.toContain(address);
  vi.setSystemTime(Date.now() + config.rateLimitWindowMs);
  await laneLimit(config, "new", "task", address);
  const keys = [...net.counters.keys()].filter(key => key.includes(":ip:"));
  expect(keys.map(key => key.split(":").at(-2))).toEqual([expect.any(String), expect.any(String)]);
  expect(keys[0]!.split(":").at(-2)).not.toBe(keys[1]!.split(":").at(-2));
});
