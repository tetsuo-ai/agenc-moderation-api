import { Server, type IncomingMessage } from "node:http";
import { startServer } from "../src/server.js";
import { nodeRequestToWeb } from "../src/node-adapter.js";
import { Readable } from "node:stream";
import { afterEach, expect, it, vi } from "vitest";
import { lookup } from "node:dns/promises";
import { fetchJobSpecBody } from "../src/ssrf-fetch.js";
import { signAndSend } from "../src/signer.js";
import { generateKeyPairSigner } from "@solana/kit";

vi.mock("node:dns/promises", () => ({ lookup: vi.fn(() => new Promise(() => {})) }));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("limits outstanding lookups and releases the caller after one second", async () => {
  vi.useFakeTimers();
  const results: string[] = [];
  for (let i = 0; i < 5; i++) {
    void fetchJobSpecBody("https://files.test/spec").catch(error => results.push(error.message));
  }
  await vi.advanceTimersByTimeAsync(1001);
  expect(lookup).toHaveBeenCalledTimes(4);
  expect(results).toHaveLength(5);
});

it("puts a deadline on the service payer's first RPC", async () => {
  let signal: AbortSignal | undefined;
  vi.stubGlobal("fetch", async (_input: string, init?: RequestInit) => {
    signal = init?.signal ?? undefined;
    return new Promise((_resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("late")), 4000);
      signal?.addEventListener("abort", () => { clearTimeout(timer); reject(signal!.reason); });
    });
  });
  const signer = await generateKeyPairSigner();
  await expect(signAndSend("https://rpc.test", { programAddress: signer.address }, signer)).rejects.toThrow();
  expect(signal?.aborted).toBe(true);
});

it("bounds active sockets, header time, request time and socket reuse", async () => {
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.stubEnv("MODERATION_SIGNER_SECRET", "");
  vi.spyOn(Server.prototype, "listen").mockImplementation(function (this: Server, ...args: unknown[]) {
    (args.at(-1) as () => void)();
    return this;
  } as typeof Server.prototype.listen);
  try {
    const server = await startServer(0);
    expect(server.maxConnections).toBe(256);
    expect(server.headersTimeout).toBe(5000);
    expect(server.requestTimeout).toBe(10000);
    expect(server.maxRequestsPerSocket).toBe(100);
    expect(server.keepAliveTimeout).toBeLessThanOrEqual(3000);
  } finally {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  }
});

it("uses the direct peer and waits for a body reader", async () => {
  const request = Object.assign(Readable.from(["{}"]), {
    headers: { "x-real-ip": "192.0.2.1" }, method: "POST", url: "/", socket: { remoteAddress: "127.0.0.1" },
  });
  const web = nodeRequestToWeb(request as unknown as IncomingMessage);
  await new Promise(resolve => setImmediate(resolve));
  expect(request.readableDidRead).toBe(false);
  expect(web.headers.get("x-real-ip")).toBe("127.0.0.1");
  expect(await web.text()).toBe("{}");
});
