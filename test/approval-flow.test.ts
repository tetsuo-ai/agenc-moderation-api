/** Offline requests, including the files produced by the released builders.
 * Wallet 46c6c4a0 services.ts and site 986ae598 api-listing.ts, jobspec-upload.ts,
 * job-spec-template.ts, marketplace-job-spec and quickstart-mainnet/page.mdx.
 */
import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { findTaskJobSpecPda, getTaskJobSpecDecoder, getTaskJobSpecEncoder, values } from "@tetsuo-ai/marketplace-sdk";
import { getCompiledTransactionMessageDecoder, getTransactionDecoder } from "@solana/kit";
import { base58Encode } from "../src/base58.js";
import { createModerationApi } from "../src/router.js";
import { __resetRateLimiterForTests } from "../src/rate-limit.js";
import { checkApprovalTransaction } from "./wallet-approval-check.js";
import { FakeNetwork, REGISTRY, RPC, someAddress, STORE, TEXTS } from "./fake-network.js";
import samples from "./fixtures/released.json" with { type: "json" };

const external = vi.hoisted(() => vi.fn());
vi.mock("../src/ssrf-fetch.js", async original => ({
  ...await original<typeof import("../src/ssrf-fetch.js")>(),
  fetchJobSpecBody: external,
}));

const now = 1_800_000_000_000;
const payer = someAddress(501);
const subject = someAddress(502);
const computeBudget = { computeUnitPriceMicroLamports: "25000", maxPriorityFeeLamports: "50000", marginPercent: 20 };
const config = {
  rpcUrl: RPC, jobSpecRegistryUrl: REGISTRY, jobSpecRegistryToken: null, jobSpecStores: [TEXTS],
  upstashUrl: STORE, upstashToken: "test", rateLimitPerIp: 30, rateLimitGlobal: 300, rateLimitWindowMs: 60_000,
  requesterPays: true, apiKeys: [],
};
let net: FakeNetwork;
let handle: ReturnType<typeof createModerationApi>;
const compat = "/api/task-moderation/attest";
type Kind = "task" | "listing";
const path = (kind: Kind) => "/v1/moderation/" + kind + "s";
const post = (route: string, data: unknown, ip = "192.0.2.1") =>
  handle(new Request("http://svc.test" + route, {
    method: "POST", body: JSON.stringify(data), headers: { "x-vercel-forwarded-for": ip },
  }));

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["Date"], now });
  __resetRateLimiterForTests();
  net = new FakeNetwork();
  await net.start();
  handle = createModerationApi(config);
  external.mockRejectedValue(new Error("Unavailable"));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
  delete process.env.MODERATION_SIGNER_SECRET;
});

async function job(kind: Kind, spec: Record<string, unknown>, at = subject) {
  const { bytes, hex } = await values.canonicalJobSpecHash(spec);
  const specUri = TEXTS.replace("{hash}", hex);
  const description = new Uint8Array(64);
  description.set(bytes);
  if (kind === "task") net.task(at, { description, creator: payer });
  else net.listing(at, { authority: payer, specHash: bytes, specUri, updatedAt: BigInt(now / 1000) });
  return { [kind]: at, payer, spec, specUri, ...(kind === "task" && { jobSpecHash: hex }) };
}

async function check(response: Response, kind: Kind, payload: Record<string, unknown>) {
  const { bytes: hash, hex } = await values.canonicalJobSpecHash(payload);
  const body = await response.json();
  expect(response.status).toBe(200);
  expect(body.moderation ?? body).toMatchObject({ verdict: "clean", reasons: [], specHash: hex });
  expect(body).toMatchObject({ attested: false, retrievable: true, moderator: net.moderator });
  await checkApprovalTransaction(Buffer.from(body.payment.transaction, "base64"), {
    payer, moderator: net.moderator, maxDepositLamports: 1_838_960n,
    target: kind === "task" ? { kind, task: subject, hash } : { kind, listing: subject, hash },
  });
  return body;
}

it.each([
  ["walletTask", "task"], ["walletListing", "listing"], ["walletHosted", "task"],
  ["siteTask", "task"], ["siteListing", "listing"], ["sdkTask", "task"], ["sdkListing", "listing"],
  ["kit", "task"],
] as const)("checks the %s payload inline and from the published document", async (name, kind) => {
  const document = samples[name];
  const payload = "payload" in document ? document.payload : document;
  const body = await job(kind, payload);
  const original = fetch;
  vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
    String(url) === body.specUri ? Promise.resolve(Response.json(document)) : original(url, init));
  const inline = await check(await post(path(kind), body), kind, payload);
  expect(inline.pinned).toBe(false);
  await check(await post(path(kind), { ...body, spec: undefined }), kind, payload);
  expect(net.calls["registry PUT"]).toBeUndefined();
  expect(net.calls.store).toBeGreaterThan(0);
});

it.each(["text", "jobSpecCanonicalJson", "jobSpec"])("checks the kit envelope through %s", async field => {
  const { kit } = samples;
  const { jobSpecHash, specUri } = await job("task", kit.payload);
  const request = { taskPda: subject, payer, jobSpecHash, jobSpecUri: specUri,
    [field]: field === "jobSpec" ? kit : JSON.stringify(kit) + "\n" };
  const result = await check(await post(compat, request), "task", kit.payload);
  expect(result.pinned).toBe(true);
  expect(result.moderation.expiresAt).toBe(result.payment.expiresAt);
  expect(net.specs.get(kit.integrity.payloadHash)).toEqual(kit.payload);
  expect(net.calls["registry GET"]).toBe(2);
});

it("checks a required original-file address before trying a legacy read", async () => {
  const payload = { title: "Sort the notes." };
  await job("task", payload);
  const text = JSON.stringify(payload, null, 2) + "\n";
  const jobSpecHash = createHash("sha256").update(text).digest("hex");
  const input = { taskPda: subject, payer, jobSpecHash, text };
  for (const jobSpecUri of ["notes.test/text", "https://localhost/text"]) {
    expect((await post(compat, { ...input, jobSpecUri })).status).toBe(422);
  }
  expect(external).not.toHaveBeenCalled();
  external.mockResolvedValue({ text });
  const result = await post(compat, { ...input, jobSpecUri: "https://notes.test/text" });
  expect(await result.json()).toMatchObject({ retrievable: true, pinned: false, moderation: { specHash: jobSpecHash } });
  expect(net.calls["registry POST"]).toBeUndefined();
});

// RPC requests, file reads, ticket requests, uploads and shared commands.
function costs() {
  const count = (name: string) => net.calls[name] ?? 0;
  const rpc = Object.keys(net.calls).filter(name => !name.includes(" ") && name !== "store");
  return [rpc.reduce((n, name) => n + count(name), 0), count("texts GET") + count("registry GET"),
    count("registry POST"), count("registry PUT"), 2 * count("store")];
}

describe.each(["task", "listing"] as const)("%s approval", kind => {
  const route = path(kind);
  const spec = kind === "task" ? samples.walletHosted.payload : samples.walletListing;
  const send = (body: unknown) => post(route, body);

  it.each([true, false])("counts a cold and warm wallet payment with published=%s", async published => {
    const body = { ...await job(kind, spec), computeBudget };
    if (published) await net.publish(spec, net.texts);
    const cold = await send(body);
    expect(await cold.json()).toMatchObject({ verdict: "clean", pinned: !published, payment: { payer } });
    const first = costs();
    net.calls = {};
    expect((await send(body)).status).toBe(200);
    expect(first).toEqual([kind === "task" ? 8 : 7, published ? 1 : 3, published ? 0 : 1,
      published ? 0 : 1, kind === "task" ? 16 : 14]);
    expect(costs()).toEqual(kind === "task" ? [0, 0, 0, 0, 0] : [1, 0, 0, 0, 8]);
  });

  it("counts ordinary work outside the reserved places", async () => {
    const body = { ...await job(kind, spec), computeBudget };
    const { bytes } = await net.publish(spec, net.texts);
    if (kind === "task") net.task(subject, { creator: payer });
    else net.listing(subject, { authority: someAddress(503), specHash: bytes, specUri: body.specUri });
    expect((await send(body)).status).toBe(200);
    const cold = costs();
    net.calls = {};
    expect((await send(body)).status).toBe(200);
    expect(cold).toEqual(kind === "task" ? [8, 1, 0, 0, 18] : [7, 1, 0, 0, 16]);
    expect(costs()).toEqual(kind === "task" ? [0, 0, 0, 0, 0] : [1, 0, 0, 0, 10]);
    if (kind === "listing") expect(net.calls.getAccountInfo).toBe(1);
  });

  it("shares one publication between separate approvals of the same text", async () => {
    const first = await job(kind, spec);
    const second = await job(kind, spec, someAddress(504));
    const replies = await Promise.all([send(first), send(second)]);
    for (const response of replies) expect(await response.json()).toMatchObject({ retrievable: true, payment: { payer } });
    expect(net.calls).toMatchObject({ "registry POST": 1, "registry PUT": 1, "registry GET": 2 });
  });

  it("uses a copy another request published during a file lookup", async () => {
    const first = { ...await job(kind, spec), specUri: "https://files.test/spec" };
    const second = await job(kind, spec, someAddress(505));
    let resume!: () => void;
    const wait = new Promise<void>(resolve => { resume = resolve; });
    const started = new Promise<void>(resolve => {
      external.mockImplementationOnce(async () => {
        resolve();
        await wait;
        throw new Error("Unavailable");
      });
    });
    const slow = send(first);
    await started;
    const fast = await send(second);
    resume();
    expect(await fast.json()).toMatchObject({ pinned: true, payment: { payer } });
    expect(await (await slow).json()).toMatchObject({ pinned: false, payment: { payer } });
    expect(net.calls).toMatchObject({ "registry POST": 1, "registry PUT": 1 });
  });

  it("records one approval after verifying the published copy when the service pays", async () => {
    handle = createModerationApi({ ...config, requesterPays: false });
    const body = { ...await job(kind, spec), payer: undefined };
    const original = fetch;
    const sent: string[] = [];
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      if (String(url) === RPC) {
        const { method, id, params } = JSON.parse(String(init?.body));
        if (method === "sendTransaction") {
          const transaction = getTransactionDecoder().decode(Buffer.from(params[0], "base64"));
          const message = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
          if (message.version !== 0) throw new Error("Expected a v0 approval.");
          expect(message.instructions).toHaveLength(1);
          const signature = base58Encode(transaction.signatures[net.moderator]!);
          sent.push(signature);
          return Response.json({ jsonrpc: "2.0", id, result: signature });
        }
        if (method === "getSignatureStatuses") {
          return Response.json({ jsonrpc: "2.0", id, result: { context: { slot: 1 },
            value: [{ err: null, confirmationStatus: "confirmed" }] } });
        }
      }
      return original(url, init);
    });
    const replies = await Promise.all([send(body), send(body)]);
    expect(sent).toHaveLength(1);
    expect(net.calls).toMatchObject({ "registry POST": 1, "registry PUT": 1, "registry GET": 2 });
    for (const response of replies) {
      const recorded = await response.json();
      expect(recorded.payment).toBeUndefined();
      expect(recorded).toMatchObject({
        attested: true, pinned: true, attestation: { signature: sent[0] },
      });
    }
  });

  it("shares the first publication through the fresh read and checks a later copy", async () => {
    const body = await job(kind, spec);
    const original = fetch;
    let stored = false;
    let readBack = false;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      if (init?.method === "PUT") stored = true;
      else if (stored && String(url).startsWith(REGISTRY)) readBack = true;
      return original(url, init);
    });
    const pair = await Promise.all([send(body), send(body)]);
    const [first, second] = await Promise.all(pair.map(r => check(r, kind, spec)));
    expect(second).toEqual(first);
    expect(first.pinned).toBe(true);
    expect(readBack).toBe(true);
    expect(net.calls).toMatchObject({ "registry POST": 1, "registry PUT": 1, "registry GET": 2 });
    handle = createModerationApi(config);
    const later = await check(await send(body), kind, spec);
    expect(later.pinned).toBe(false);
    expect(net.calls).toMatchObject({ "registry POST": 1, "registry PUT": 1, "registry GET": 3 });
  });

  it("checks a chain address only when the digest has no public copy", async () => {
    await job(kind, spec);
    const { hex, bytes } = await values.canonicalJobSpecHash(spec);
    const uri = "https://localhost/notes";
    if (kind === "task") {
      const [pin] = await findTaskJobSpecPda({ task: subject });
      net.put(pin, getTaskJobSpecEncoder().encode({
        ...getTaskJobSpecDecoder().decode(new Uint8Array(4096)),
        task: subject, jobSpecHash: bytes, jobSpecUri: uri,
      }));
    } else {
      net.listing(subject, { authority: payer, specHash: bytes, specUri: uri });
    }
    const input = { [kind]: subject, payer };
    expect((await send(input)).status).toBe(422);
    expect(external).not.toHaveBeenCalled();
    expect(net.calls.store).toBeGreaterThan(0);
    net.specs.set(hex, spec);
    vi.setSystemTime(now + 5_001);
    await check(await send(input), kind, spec);
  });

  it("points to the record and avoids a second send while confirmation is pending", async () => {
    handle = createModerationApi({ ...config, requesterPays: false });
    const body = { ...await job(kind, spec), payer: undefined };
    await net.publish(spec);
    const original = fetch;
    let sends = 0;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      if (String(url) === RPC && JSON.parse(String(init?.body)).method === "sendTransaction") {
        sends++;
        throw new Error("No response");
      }
      return original(url, init);
    });
    const first = await send(body);
    expect(first.status).toBe(503);
    expect(await first.json()).toMatchObject({ code: "CONFIRMATION_PENDING", retryAfterSeconds: 90,
      error: expect.stringMatching(/record first.*do not pay again/i) });
    vi.setSystemTime(now + 5_000);
    const next = await send({ ...body, request: 2 });
    expect(next.status).toBe(503);
    expect(next.headers.get("retry-after")).toBe("85");
    expect(sends).toBe(1);
  });

  it("requires a payer even when a budget was supplied", async () => {
    const body = { ...await job(kind, spec), payer: undefined };
    expect((await send(body)).status).toBe(402);
    expect((await send({ ...body, computeBudget })).status).toBe(402);
    expect(net.total).toBe(0);
  });

  it("rejects unusable addresses only when the text needs them", async () => {
    const body = await job(kind, spec);
    for (const specUri of ["files.test/spec", "https://", "https://localhost/spec", "https://files.test:8080/spec",
      "https://127.0.0.1/spec", "https://bad..test/spec"]) {
      const bad = { ...body, spec: undefined, specUri };
      expect((await send(bad)).status).toBe(422);
    }
    expect(external).not.toHaveBeenCalled();
    await net.publish(spec);
    await check(await send({ ...body, specUri: "files.test/spec" }), kind, spec);
  });

  it.each(["rpc", "registry", "file store", "ticket", "upload", "read back", "external", "signer"])(
    "recovers after a temporary %s failure", async dependency => {
      const body = await job(kind, spec);
      const original = fetch;
      const secret = process.env.MODERATION_SIGNER_SECRET;
      const file = dependency === "file store";
      const other = dependency === "external";
      const input = {
        ...body, spec: file || other ? undefined : spec,
        specUri: other ? "https://files.test/spec" : body.specUri,
      };
      if (file) await net.publish(spec, net.texts);
      if (dependency === "signer") delete process.env.MODERATION_SIGNER_SECRET;
      vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
        if ((dependency === "rpc" && String(url) === RPC) || (file && String(url) === body.specUri) ||
            (dependency === "registry" && String(url).startsWith(REGISTRY)) ||
            (dependency === "ticket" && String(url).endsWith("upload-tickets")) ||
            (dependency === "upload" && init?.method === "PUT")) return new Response(null, { status: 503 });
        if (dependency === "read back" && net.calls["registry PUT"] && String(url).startsWith(REGISTRY)) {
          return Response.json({ title: "Sort the notes." });
        }
        return original(url, init);
      });
      const refused = await send(input);
      expect(refused.status).toBe(503);
      expect(refused.headers.get("retry-after")).toBe("5");
      expect(await refused.json()).toMatchObject({ ok: false, retryable: true });
      expect(net.calls.getLatestBlockhash).toBeUndefined();
      vi.stubGlobal("fetch", original);
      process.env.MODERATION_SIGNER_SECRET = secret;
      external.mockResolvedValue({ text: JSON.stringify(spec) });
      vi.setSystemTime(now + 5_001);
      await check(await send(input), kind, spec);
    },
  );

  it("continues locally during a counter outage and resumes shared counting", async () => {
    const body = await job(kind, spec);
    net.storeUp = false;
    await check(await send(body), kind, spec);
    expect(net.calls.store).toBe(1);
    net.storeUp = true;
    vi.setSystemTime(now + 5_001);
    await check(await send({ ...body, request: 2 }), kind, spec);
    expect(net.counters.size).toBeGreaterThan(0);
  });

  it("uses strict UTF-8 before parsing either a request or its public copy", async () => {
    const payload = { title: "Survey \ufffd notes" };
    const body = await job(kind, payload);
    // A replacement decoder would silently convert the bad byte to the signed character.
    const malformed = (object: unknown) => {
      const [left, right] = JSON.stringify(object).split("\ufffd");
      return Buffer.concat([Buffer.from(left!), Buffer.from([255]), Buffer.from(right!)]);
    };
    const response = await handle(new Request("http://svc.test" + route, {
      method: "POST", body: malformed(body),
    }));
    expect(response.status).toBe(400);
    expect(net.total).toBe(0);
    const original = fetch;
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
      String(url) === body.specUri ? Promise.resolve(new Response(malformed(payload))) : original(url, init));
    expect((await send({ ...body, spec: undefined })).status).toBe(503);
    expect(net.calls.getLatestBlockhash).toBeUndefined();
  });

  it("cancels a slow body and refuses excess bytes before any dependency", async () => {
    vi.useFakeTimers();
    const cancelled = vi.fn();
    const stalled = handle(new Request("http://svc.test" + route, {
      method: "POST", duplex: "half", body: new ReadableStream({ cancel: cancelled }),
    } as RequestInit));
    const deadline = Promise.race([stalled, new Promise<Response>(resolve =>
      setTimeout(() => resolve(new Response(null, { status: 599 })), 5_100))]);
    await vi.advanceTimersByTimeAsync(5_101);
    expect((await deadline).status).toBe(503);
    expect(cancelled).toHaveBeenCalledTimes(1);
    expect((await send({ title: "a".repeat(512 * 1024) })).status).toBe(413);
    expect(net.total).toBe(0);
  });

  it("admits a published request among 10,000 simultaneous addresses", async () => {
    const body = await job(kind, spec);
    await net.publish(spec, net.texts);
    const responses = await Promise.all(Array.from({ length: 10_000 }, (_, i) =>
      post(route, i === 86 ? body : { [kind]: someAddress(i + 1000), payer, spec: samples.sdkTask },
        `192.0.${i >> 8}.${i & 255}`)));
    await check(responses[86]!, kind, spec);
    expect(responses.filter(r => r.status === 429)).toHaveLength(10_000 - 128);
    expect(responses.filter(r => r.status === 503)).toHaveLength(127);
    expect(net.calls["texts GET"]).toBe(1);
    expect(net.calls.getProgramAccounts).toBe(1);
    expect(net.calls["registry PUT"]).toBeUndefined();
  }, 30_000);
});
