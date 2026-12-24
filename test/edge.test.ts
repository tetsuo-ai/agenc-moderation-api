/** What the edge answers for the service: which paths start it, and what it may keep. */
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { createModerationApi } from "../src/router.js";

const config = JSON.parse(readFileSync(new URL("../vercel.json", import.meta.url), "utf8")) as {
  buildCommand: string;
  rewrites: Array<{ source: string; destination: string }>;
};
// The sources use nothing but plain regular expressions, which Vercel anchors like this.
const starts = (path: string) => config.rewrites.some(({ source }) => new RegExp(`^${source}$`).test(path));
const get = (path: string) => createModerationApi()(new Request(`http://svc.test${path}`));

afterEach(() => {
  delete process.env.MODERATION_SIGNER_SECRET;
});

describe("vercel.json", () => {
  it("routes every endpoint the service lists, and its root", async () => {
    const { endpoints } = (await (await get("/v1/info")).json()) as { endpoints: string[] };
    expect(endpoints.length).toBeGreaterThan(7);
    for (const endpoint of endpoints) {
      const path = endpoint.split(" ")[1]!;
      expect([path, starts(path), starts(`${path}/`)]).toEqual([path, true, true]);
    }
    expect(starts("/")).toBe(true);
    expect(config.rewrites.every(({ destination }) => destination === "/api/index")).toBe(true);
  });

  it.each(["/shirts-22443.jpg", "/v1", "/v1/infos", "/x/v1/info", "/openapi_json", "/v1/moderation", "/v1/moderation/tasks/x"])(
    "starts nothing for %s",
    (path) => expect(starts(path)).toBe(false),
  );

  it("leaves an unknown path an answer in the service's own form", () => {
    const written = /printf '([^']*)' > public\/404\.html/.exec(config.buildCommand)![1]!;
    expect(JSON.parse(written)).toEqual({ ok: false, error: expect.stringContaining("/v1/info"), reasons: [] });
  });
});

describe("answers the edge may keep", () => {
  it.each([
    ["/v1/policy", 86_400],
    ["/openapi.json", 86_400],
    ["/v1/info", 60],
    ["/", 60],
  ])("%s for %d seconds, and never with a query string", async (path, seconds) => {
    expect((await get(path)).headers.get("cache-control")).toMatch(new RegExp(`^public, .*s-maxage=${seconds}(,|$)`));
    expect((await get(`${path}?x=1`)).headers.get("cache-control")).toBe("no-store");
  });

  it.each(["/v1/health", "/v1/cron/heartbeat", "/nope"])("not %s", async (path) => {
    expect((await get(path)).headers.get("cache-control")).toBe("no-store");
  });
});
