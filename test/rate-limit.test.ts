import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  __resetRateLimiterForTests,
  addressKey,
  addressLimit,
  clientIp,
  laneLimit,
  limiterMode,
  readLimit,
} from "../src/rate-limit.js";
import { loadConfig, type ServiceConfig } from "../src/config.js";

const BASE: ServiceConfig = {
  ...loadConfig(),
  rateLimitPerIp: 3,
  rateLimitGlobal: 100,
  rateLimitWindowMs: 60_000,
  upstashUrl: null,
  upstashToken: null,
};

beforeEach(() => __resetRateLimiterForTests());
afterEach(() => vi.restoreAllMocks());

describe("clientIp — trusts platform-set headers, not spoofable x-forwarded-for", () => {
  function req(headers: Record<string, string>): Request {
    return new Request("http://svc.test/v1/moderation/tasks", { method: "POST", headers });
  }

  it("prefers x-vercel-forwarded-for over any client x-forwarded-for", () => {
    expect(
      clientIp(req({ "x-vercel-forwarded-for": "8.8.8.8", "x-forwarded-for": "1.2.3.4, 5.6.7.8" })),
    ).toBe("8.8.8.8");
  });

  it("prefers x-real-ip over x-forwarded-for", () => {
    expect(clientIp(req({ "x-real-ip": "9.9.9.9", "x-forwarded-for": "1.2.3.4" }))).toBe("9.9.9.9");
  });

  it("uses the RIGHTMOST x-forwarded-for hop (proxy-added), not the spoofable leftmost", () => {
    // Attacker prepends a rotating fake; the trusted proxy appends the real IP last.
    expect(clientIp(req({ "x-forwarded-for": "203.0.113.99, 70.0.0.1" }))).toBe("70.0.0.1");
  });

  it("falls back to 'unknown' when no IP headers are present", () => {
    expect(clientIp(req({}))).toBe("unknown");
  });
});

describe("rate limiter (in-memory, no Upstash)", () => {
  it("bounds per IP and denies past the limit", () => {
    const ip = "203.0.113.7";
    expect(addressLimit(BASE, ip).allowed).toBe(true);
    expect(addressLimit(BASE, ip).allowed).toBe(true);
    expect(addressLimit(BASE, ip).allowed).toBe(true);
    const denied = addressLimit(BASE, ip);
    expect(denied.allowed).toBe(false);
    expect(denied.deniedBy).toBe("ip");
    expect(denied.retryAfterSeconds).toBeGreaterThan(0);
  });

  it.each([
    ["203.0.113.7", "203.0.113.7"],
    ["203.0.113.7:4711", "203.0.113.7"],
    ["::ffff:203.0.113.7", "203.0.113.7"],
    ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
    ["2001:0DB8:0001:0002::9", "2001:db8:1:2::/64"],
    ["2001:db8::1", "2001:db8:0:0::/64"],
    ["[2001:db8:1:2::1]:443", "2001:db8:1:2::/64"],
    ["fe80::1%eth0", "fe80:0:0:0::/64"],
    ["unknown", "unknown"],
    ["y".repeat(70), "y".repeat(60)],
  ])("counts %s as %s", (ip, key) => {
    expect(addressKey(ip)).toBe(key);
  });

  it("reports per-instance mode when no Upstash is configured", () => {
    expect(limiterMode(BASE)).toBe("per-instance");
  });
});

describe("a configured shared store that errors holds back what this service pays for, and only that", () => {
  const withUpstash: ServiceConfig = {
    ...BASE,
    upstashUrl: "https://kv.example",
    upstashToken: "tok",
  };

  it("reports shared mode when Upstash is configured", () => {
    expect(limiterMode(withUpstash)).toBe("shared");
  });

  it("denies (does NOT silently fall back to per-instance) when Upstash is unreachable", async () => {
    // Simulate Upstash outage: the pipeline fetch always rejects.
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    const decision = await laneLimit(withUpstash, "paid", "task", "203.0.113.7");
    expect(decision.allowed).toBe(false);
    expect(decision.deniedBy).toBe("shared-store-error");
  });

  it("denies on a non-200 Upstash response too", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("nope", { status: 500 })),
    );
    const decision = await laneLimit(withUpstash, "paid", "task", "203.0.113.7");
    expect(decision.allowed).toBe(false);
    expect(decision.deniedBy).toBe("shared-store-error");
  });

  it("goes on under this instance's own count for work the caller pays for", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    const config = { ...withUpstash, rateLimitGlobal: 2 };
    expect((await laneLimit(config, "new", "task-1", "203.0.113.1")).allowed).toBe(true);
    expect((await laneLimit(config, "new", "task-2", "203.0.113.2")).allowed).toBe(true);
    expect((await laneLimit(config, "new", "task-3", "203.0.113.3")).deniedBy).toBe("global");
    expect((await laneLimit(config, "other", "task-3", "203.0.113.3")).allowed).toBe(true);
  });

  it("does not wait for a store that just failed, and asks it again after five seconds", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: 1_800_000_000_000 });
    try {
      const fetchMock = vi.fn().mockRejectedValue(new Error("network down"));
      vi.stubGlobal("fetch", fetchMock);
      for (let n = 0; n < 10; n += 1) await laneLimit(withUpstash, "new", `task-${n}`, `203.0.113.${n}`);
      expect((await laneLimit(withUpstash, "paid", "task", "203.0.113.7")).deniedBy).toBe("shared-store-error");
      expect(fetchMock).toHaveBeenCalledTimes(1);
      vi.setSystemTime(Date.now() + 5_000);
      fetchMock.mockImplementation(async () => new Response(JSON.stringify([{ result: 1 }, { result: 1 }])));
      expect((await laneLimit(withUpstash, "paid", "task", "203.0.113.7")).allowed).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(5);
    } finally {
      vi.useRealTimers();
    }
  });

  it("allows within limit when Upstash returns a healthy count", async () => {
    // A fresh response for each counter.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify([{ result: 1 }, { result: 1 }]), { status: 200 })),
    );
    const decision = await laneLimit(withUpstash, "paid", "task", "203.0.113.7");
    expect(decision.allowed).toBe(true);
  });
});

describe("shared window boundaries", () => {
  const config = { ...BASE, upstashUrl: "https://kv.test", upstashToken: "test", rateLimitPerIp: 30, rateLimitGlobal: 300 };
  const ip = "192.0.2.1";
  beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"], now: 1_800_000_000_000 }); });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it.each([
    ["ip", 30, 0],
    ["subject", 10, 1],
    ["open", 225, 2],
    ["total", 300, 3],
  ] as const)("remembers the last place in the %s counter", async (counter, last, index) => {
    let calls = 0;
    const store = vi.fn(async () => Response.json([{ result: calls++ === index ? last : 1 }, { result: 0 }]));
    vi.stubGlobal("fetch", store);
    expect((await laneLimit(config, "other", "first", ip)).allowed).toBe(true);
    const retry = () => laneLimit(config, "other", counter === "subject" ? "first" : "second",
      counter === "ip" ? ip : "192.0.2.2", counter !== "open");
    vi.setSystemTime(Date.now() + 59_999);
    expect(await retry()).toEqual({
      allowed: false, retryAfterSeconds: 1, deniedBy: index < 2 ? counter : "global",
    });
    expect(store).toHaveBeenCalledTimes(4);
    if (counter === "open") expect((await laneLimit(config, "other", "third", ip, true)).allowed).toBe(true);
    vi.setSystemTime(Date.now() + 1);
    expect((await retry()).allowed).toBe(true);
  });

  it("checks a shared subject again after an address count finishes", async () => {
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    let calls = 0;
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      const key = JSON.parse(String(init.body))[0][1] as string;
      if (++calls === 1) await gate;
      return Response.json([{ result: key.includes(":first:") ? 10 : 1 }, { result: 1 }]);
    });
    const slow = laneLimit(config, "named", "first", ip, true);
    expect((await laneLimit(config, "named", "first", "192.0.2.2", true)).allowed).toBe(true);
    release();
    expect((await slow).deniedBy).toBe("subject");
    expect(calls).toBe(4);
  });

  it("spends no further store commands for full read pools and lanes", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", async () => {
      calls++;
      return Response.json([{ result: calls === 1 ? 1200 : calls === 4 ? 300 : 1 }, { result: 1 }]);
    });
    await readLimit(config, "lookup");
    expect((await laneLimit(config, "named", "first", ip, true)).allowed).toBe(true);
    await expect(readLimit(config, "lookup")).rejects.toMatchObject({ httpStatus: 429 });
    for (let i = 0; i < 10_000; i++) {
      const decision = await laneLimit(config, "named", String(i), `192.0.${i >> 8}.${i & 255}`, i % 2 === 0);
      if (decision.allowed) throw new Error("The shared window is full.");
    }
    expect(calls).toBe(4);
  });
});
