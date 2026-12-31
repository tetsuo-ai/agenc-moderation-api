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
  it.each(["/v1/policy", "/openapi.json", "/v1/info", "/", "/v1/health"])(
    "keeps %s for a minute including query strings", async path => {
      const header = (await get(path)).headers.get("cache-control");
      expect(header).toMatch(/^public, .*s-maxage=60(,|$)/);
      expect((await get(`${path}?x=1`)).headers.get("cache-control")).toBe(header);
      if (path === "/v1/info") expect(header).toContain("stale-while-revalidate=600");
    },
  );

  it("keeps the two policy documents distinct", async () => {
    const task = await get("/v1/policy?x=1");
    const listing = await get("/v1/policy?scope=listing&x=1");
    expect(listing.headers.get("cache-control")).toContain("s-maxage=60");
    expect(await listing.text()).not.toBe(await task.text());
  });

  it.each(["/v1/cron/heartbeat", "/nope"])("not %s", async (path) => {
    expect((await get(path)).headers.get("cache-control")).toBe("no-store");
  });
});

it("explains how to check a pending payment on every approval route", async () => {
  const { paths } = await (await get("/openapi.json")).json();
  for (const route of ["/v1/moderation/tasks", "/v1/moderation/listings", "/api/task-moderation/attest"]) {
    const { responses } = paths[route].post;
    expect(responses[503].description).toMatch(/CONFIRMATION_PENDING.*record first.*do not pay again/i);
    expect(responses[422].description).toContain("HTTPS");
    expect(responses[402]).toBeDefined();
    expect(responses[413]).toBeDefined();
  }
});

it("lets exactly the documented paths, the document and the root through the edge", async () => {
  const { paths } = await (await get("/openapi.json")).json();
  const { endpoints } = await (await get("/v1/info")).json() as { endpoints: string[] };
  const expected = [...Object.keys(paths), "/openapi.json"].sort();
  expect(endpoints.map(endpoint => endpoint.split(" ")[1]).sort()).toEqual(expected);
  expect(expected).toContain("/v1/moderation/check");
  // Only literal alternatives and trailing slashes are allowed in the second rewrite.
  const literals = expected.map(path => path.slice(1).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  expect(config.rewrites.map(r => r.source)).toEqual(["/", "/((?:" + literals.join("|") + ")/*)"]);
  for (const route of expected) {
    expect(starts(route + "/")).toBe(true);
    expect(starts(route + "/extra")).toBe(false);
  }
});
