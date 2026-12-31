/** The self-hosted server, on a port of its own on this computer. */
import { connect } from "node:net";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { __resetRateLimiterForTests } from "../src/rate-limit.js";
import { startServer } from "../src/server.js";

let server: Server;

beforeEach(async () => {
  __resetRateLimiterForTests();
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.stubEnv("RATE_LIMIT_PER_IP", "2");
  vi.stubEnv("MODERATION_SIGNER_SECRET", "");
  server = await startServer(0, "127.0.0.1");
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

/** One raw request; resolves with the status line. */
function send(lines: string[], localAddress = "127.0.0.1", body = ""): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect({ port: (server.address() as AddressInfo).port, host: "127.0.0.1", localAddress });
    let answer = "";
    socket.on("data", (chunk) => (answer += chunk));
    socket.on("end", () => resolve(answer.split("\r\n")[0]!));
    socket.on("error", reject);
    socket.write([...lines, "Connection: close", `Content-Length: ${body.length}`, "", body].join("\r\n"));
  });
}

const POST = ["POST /v1/moderation/tasks HTTP/1.1", "Host: svc.test"];

// Only Linux answers on every address of 127.0.0.0/8 without being set up for it.
it.runIf(process.platform === "linux")("counts each connection's address when no proxy names one", async () => {
  const statuses: string[] = [];
  for (let i = 0; i < 3; i += 1) statuses.push(await send(POST, "127.0.0.2", "{nope"));
  expect(statuses).toEqual(["HTTP/1.1 400 Bad Request", "HTTP/1.1 400 Bad Request", "HTTP/1.1 429 Too Many Requests"]);
  expect(await send(POST, "127.0.0.3", "{nope")).toBe("HTTP/1.1 400 Bad Request");
});

it("answers a request with an unusable Host header and goes on", async () => {
  expect(await send(["GET /v1/health HTTP/1.1", "Host: a b"])).toBe("HTTP/1.1 500 Internal Server Error");
  expect(await send(["GET /v1/health HTTP/1.1", "Host: svc.test"])).toBe("HTTP/1.1 200 OK");
});
