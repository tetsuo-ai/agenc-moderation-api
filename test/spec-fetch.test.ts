import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fetchJobSpecBody, isPublicAddress, JOB_SPEC_TIMEOUT_MS } from "../src/ssrf-fetch.js";

const { lookup, request } = vi.hoisted(() => ({ lookup: vi.fn(), request: vi.fn() }));
vi.mock("node:dns/promises", () => ({ lookup }));
vi.mock("node:https", () => ({ request }));

const uri = "https://spec.test/file";
const answer = { address: "2606:4700:4700::1111", family: 6 };
const body = '{"title":"Summarize the report."}';

beforeEach(() => {
  lookup.mockResolvedValue([answer]);
  request.mockImplementation((_url, _options, start) => {
    const req = new EventEmitter();
    return Object.assign(req, {
      end() {
        const response = Readable.from([Buffer.from(body)]);
        start(Object.assign(response, { statusCode: 200, headers: {} }));
      },
      destroy() {},
    });
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.resetAllMocks();
});

it("uses the checked address on a fresh connection with identity encoding", async () => {
  expect((await fetchJobSpecBody(uri)).text).toBe(body);
  const options = request.mock.calls[0]![1];
  expect(options.agent).toBe(false);
  expect(options.headers["accept-encoding"]).toBe("identity");
  const receive = vi.fn();
  options.lookup("spec.test", { all: true }, receive);
  expect(receive).toHaveBeenCalledWith(null, [answer]);
  expect(lookup).toHaveBeenCalledTimes(1);
});

it("includes name resolution in the overall time limit", async () => {
  vi.useFakeTimers();
  lookup.mockImplementation(() => new Promise(resolve => setTimeout(() => resolve([answer]), JOB_SPEC_TIMEOUT_MS + 1)));
  const result = fetchJobSpecBody(uri).catch(error => error);
  await vi.advanceTimersByTimeAsync(JOB_SPEC_TIMEOUT_MS + 2);
  expect((await result).message).toMatch(/timed out/);
  expect(request).not.toHaveBeenCalled();
});

it("requires the identity representation of the JSON file", async () => {
  request.mockImplementationOnce((_url, _options, start) => {
    const req = new EventEmitter();
    return Object.assign(req, {
      end() {
        start(Object.assign(Readable.from([Buffer.from(body)]), {
          statusCode: 200, headers: { "content-encoding": "gzip" },
        }));
      },
      destroy() {},
    });
  });
  await expect(fetchJobSpecBody(uri)).rejects.toThrow(/without compression/);
});

it("limits the address classifier to native global addresses", () => {
  const localV4 = ["10.0.0.1", "127.0.0.1", "169.254.0.1", "192.168.0.1", "192.0.2.1"];
  const localV6 = ["::1", "fc00::1", "fe80::1", "2001:db8::1", "3fff::1"];
  expect(localV4.map(ip => isPublicAddress(ip, 4))).toEqual(localV4.map(() => false));
  expect(localV6.map(ip => isPublicAddress(ip, 6))).toEqual(localV6.map(() => false));
  expect(isPublicAddress(answer.address, answer.family)).toBe(true);
  expect(lookup).not.toHaveBeenCalled();
  expect(request).not.toHaveBeenCalled();
});
