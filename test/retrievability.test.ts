/**
 * Retrievability gate unit tests — "every attestation implies retrievable
 * content". These drive ensureSpecRetrievable directly with injected fetch
 * seams (no live network, no signer env).
 */
import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { generateKeyPairSigner, getCompiledTransactionMessageDecoder, getTransactionDecoder } from "@solana/kit";
import { values } from "@tetsuo-ai/marketplace-sdk";
import {
  ensureSpecRetrievable,
  jobSpecRegistryObjectUrl,
  jobSpecUploadTicketUrl,
} from "../src/retrievability.js";
import { SpecNotRetrievableError } from "../src/errors.js";

const REGISTRY = "https://registry.test";

const PAYLOAD = {
  kind: "agenc.marketplace.jobSpec",
  title: "Summarize three research papers",
  shortDescription: "Read the linked papers and produce a two-page summary.",
};

async function canonicalHex(payload: Record<string, unknown>): Promise<string> {
  return (await values.canonicalJobSpecHash(payload)).hex.toLowerCase();
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** A fetch stub that records calls and dispatches on method+URL. */
function fetchStub(
  handler: (method: string, url: string, init?: RequestInit) => Response | Promise<Response>,
): { impl: typeof fetch; calls: Array<{ method: string; url: string; init?: RequestInit }> } {
  const calls: Array<{ method: string; url: string; init?: RequestInit }> = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ method, url, init });
    return handler(method, url, init);
  }) as typeof fetch;
  return { impl, calls };
}

describe("registry URL construction", () => {
  it("appends /api/job-specs/<hash> to a bare origin", () => {
    expect(jobSpecRegistryObjectUrl("https://marketplace.agenc.tech", "ab".repeat(32))).toBe(
      `https://marketplace.agenc.tech/api/job-specs/${"ab".repeat(32)}`,
    );
  });

  it("respects a custom registry path and derives the ticket URL beside it", () => {
    expect(jobSpecRegistryObjectUrl("https://host.test/api/job-specs", "ab".repeat(32))).toBe(
      `https://host.test/api/job-specs/${"ab".repeat(32)}`,
    );
    expect(jobSpecUploadTicketUrl("https://host.test/api/job-specs")).toBe(
      "https://host.test/api/job-spec-upload-tickets",
    );
    expect(jobSpecUploadTicketUrl("https://marketplace.agenc.tech")).toBe(
      "https://marketplace.agenc.tech/api/job-spec-upload-tickets",
    );
  });

  it("allows http bases for local dev but refuses other protocols and credentials", () => {
    // http is tolerated: the base is trusted operator config (localnet registries).
    expect(jobSpecRegistryObjectUrl("http://127.0.0.1:8799", "ab".repeat(32))).toBe(
      `http://127.0.0.1:8799/api/job-specs/${"ab".repeat(32)}`,
    );
    expect(() => jobSpecRegistryObjectUrl("ftp://registry.test", "ab".repeat(32))).toThrow(
      /https/,
    );
    expect(() => jobSpecRegistryObjectUrl("https://user:pw@registry.test", "ab".repeat(32))).toThrow(
      /credentials/,
    );
  });
});

describe("ensureSpecRetrievable", () => {
  it("short-circuits with ZERO network when the payload was resolved from a URI", async () => {
    const { impl, calls } = fetchStub(() => {
      throw new Error("network must not be touched");
    });
    const result = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: null,
        targetHashHex: await canonicalHex(PAYLOAD),
        payload: PAYLOAD,
        resolvedFromUri: "https://specs.example/spec.json",
        moderator: null,
        what: "task spec",
      },
      {
        fetchImpl: impl,
        fetchSpecBody: () => Promise.reject(new Error("must not fetch")),
      },
    );
    expect(result).toEqual({
      retrievable: true,
      pinned: false,
      specRegistryUri: "https://specs.example/spec.json",
    });
    expect(calls).toHaveLength(0);
  });

  it("accepts a registry object whose canonical payload hash matches", async () => {
    const target = await canonicalHex(PAYLOAD);
    const envelope = {
      schemaVersion: 1,
      kind: "agenc.marketplace.jobSpecEnvelope",
      integrity: {
        algorithm: "sha256",
        canonicalization: "json-stable-v1",
        payloadHash: target,
        uri: `${REGISTRY}/api/job-specs/${target}`,
      },
      payload: PAYLOAD,
    };
    const { impl, calls } = fetchStub((method, url) =>
      method === "GET" && url === `${REGISTRY}/api/job-specs/${target}`
        ? jsonResponse(envelope)
        : jsonResponse({ ok: false }, 500),
    );
    const result = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: null,
        targetHashHex: target,
        payload: PAYLOAD,
        moderator: null,
        what: "task spec",
      },
      { fetchImpl: impl },
    );
    expect(result).toEqual({
      retrievable: true,
      pinned: false,
      specRegistryUri: `${REGISTRY}/api/job-specs/${target}`,
    });
    expect(calls.map((c) => c.method)).toEqual(["GET"]);
  });

  it("aborts an over-cap registry body mid-stream (no Content-Length) and fails closed", async () => {
    const target = await canonicalHex(PAYLOAD);
    let enqueued = 0;
    const chunk = new Uint8Array(256 * 1024);
    const oversized = new ReadableStream<Uint8Array>({
      pull(controller) {
        // 64 × 256 KiB = 16 MiB — 16× the cap; the reader must cancel long
        // before draining it all.
        if (enqueued >= 64) {
          controller.close();
          return;
        }
        enqueued += 1;
        controller.enqueue(chunk);
      },
    });
    const { impl } = fetchStub((method) =>
      method === "GET" ? new Response(oversized, { status: 200 }) : jsonResponse({ ok: false }, 404),
    );
    await expect(
      ensureSpecRetrievable(
        {
          registryUrl: REGISTRY,
          registryToken: null,
          targetHashHex: target,
          payload: PAYLOAD,
          moderator: null,
          what: "task spec",
        },
        { fetchImpl: impl },
      ),
    ).rejects.toBeInstanceOf(SpecNotRetrievableError);
    // The stream was cancelled at the cap, not drained: ~5 chunks reach the
    // 1 MiB cap; allow a little reader lookahead but nowhere near the 64 total.
    expect(enqueued).toBeLessThanOrEqual(8);
  });

  it("REJECTS a registry 200 whose content does not hash-match (fail-closed)", async () => {
    const target = await canonicalHex(PAYLOAD);
    const { impl } = fetchStub((method) =>
      method === "GET"
        ? jsonResponse({ payload: { title: "some other spec entirely" } })
        : jsonResponse({ ok: false }, 404),
    );
    await expect(
      ensureSpecRetrievable(
        {
          registryUrl: REGISTRY,
          registryToken: null,
          targetHashHex: target,
          payload: PAYLOAD,
          moderator: null,
          what: "task spec",
        },
        { fetchImpl: impl },
      ),
    ).rejects.toBeInstanceOf(SpecNotRetrievableError);
  });

  it("accepts a caller https URI serving the exact raw bytes (legacy binding)", async () => {
    const text = JSON.stringify({ version: 1, payload: PAYLOAD });
    const rawHex = createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
    const { impl, calls } = fetchStub(() => jsonResponse({ ok: false }, 404));
    const result = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: null,
        targetHashHex: rawHex,
        payload: PAYLOAD,
        candidateUris: ["not-https", undefined, "https://specs.example/spec.json"],
        moderator: null,
        what: "task spec",
      },
      {
        fetchImpl: impl,
        fetchSpecBody: async () => ({ text, sha256: rawHex }),
      },
    );
    expect(result).toEqual({
      retrievable: true,
      pinned: false,
      specRegistryUri: "https://specs.example/spec.json",
    });
    // Registry was consulted first (404), then the URI; no PUT was attempted.
    expect(calls.map((c) => c.method)).toEqual(["GET"]);
  });

  it("pins with an operator registry token (Bearer) — no upload ticket minted", async () => {
    const target = await canonicalHex(PAYLOAD);
    const objectUrl = `${REGISTRY}/api/job-specs/${target}`;
    const key = await generateKeyPairSigner();
    const signMessages = vi.fn(key.signMessages);
    const moderator = { ...key, signMessages };
    let stored: unknown;
    const { impl, calls } = fetchStub((method, url, init) => {
      if (method === "GET") return stored ? jsonResponse(stored) : jsonResponse({}, 404);
      if (method === "PUT" && url === objectUrl) {
        stored = JSON.parse(String(init?.body));
        return jsonResponse({ ok: true, jobSpecHash: target, jobSpecUri: objectUrl }, 201);
      }
      return jsonResponse({ ok: false }, 500);
    });
    const result = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: "operator-token",
        targetHashHex: target,
        payload: PAYLOAD,
        moderator,
        what: "task spec",
      },
      { fetchImpl: impl },
    );
    expect(result).toEqual({ retrievable: true, pinned: true, specRegistryUri: objectUrl });
    const put = calls.find((c) => c.method === "PUT");
    expect(put).toBeDefined();
    const headers = put?.init?.headers as Record<string, string>;
    expect(headers.authorization).toBe("Bearer operator-token");
    expect(headers["x-agenc-job-spec-upload-ticket"]).toBeUndefined();
    expect(signMessages).not.toHaveBeenCalled();
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(0);
    // The published envelope is exactly the registry's schema shape.
    const envelope = JSON.parse(String(put?.init?.body)) as Record<string, unknown>;
    expect(envelope).toEqual({
      schemaVersion: 1,
      kind: "agenc.marketplace.jobSpecEnvelope",
      integrity: {
        algorithm: "sha256",
        canonicalization: "json-stable-v1",
        payloadHash: target,
        uri: objectUrl,
      },
      payload: PAYLOAD,
    });
  });

  it("pins via a wallet-scoped upload ticket when no token is configured", async () => {
    const target = await canonicalHex(PAYLOAD);
    const objectUrl = `${REGISTRY}/api/job-specs/${target}`;
    const key = await generateKeyPairSigner();
    const signMessages = vi.fn(key.signMessages);
    const moderator = { ...key, signMessages };
    let stored: unknown;
    const { impl, calls } = fetchStub((method, url, init) => {
      if (method === "GET") return stored ? jsonResponse(stored) : jsonResponse({}, 404);
      if (method === "POST" && url === `${REGISTRY}/api/job-spec-upload-tickets`) {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(body.authority).toBe(moderator.address);
        expect(body.jobSpecHash).toBe(target);
        expect(String(body.message)).toContain("AgenC job-spec upload ticket v1");
        expect(String(body.signature)).toMatch(/^[0-9a-f]{128}$/);
        return jsonResponse(
          {
            ok: true,
            ticket: "TICKET.SIG",
            jobSpecHash: target,
            authority: moderator.address,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
            header: "x-agenc-job-spec-upload-ticket",
          },
          201,
        );
      }
      if (method === "PUT" && url === objectUrl) {
        stored = JSON.parse(String(init?.body));
        return jsonResponse({ ok: true, jobSpecHash: target, jobSpecUri: objectUrl }, 201);
      }
      return jsonResponse({ ok: false }, 500);
    });
    const result = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: null,
        targetHashHex: target,
        payload: PAYLOAD,
        moderator,
        what: "task spec",
      },
      { fetchImpl: impl },
    );
    expect(result).toEqual({ retrievable: true, pinned: true, specRegistryUri: objectUrl });
    expect(calls.map(call => call.method)).toEqual(["GET", "POST", "PUT", "GET"]);
    const ticket = JSON.parse(String(calls[1]!.init?.body));
    expect(target).toMatch(/^[a-f0-9]{64}$/);
    const message = [
      "AgenC job-spec upload ticket v1",
      `authority=${key.address}`,
      "agentPda=",
      `jobSpecHash=${target}`,
      `issuedAt=${new Date(ticket.issuedAt).toISOString()}`,
    ].join("\n");
    expect(ticket.message).toBe(message);
    expect(signMessages).toHaveBeenCalledTimes(1);
    const bytes = Buffer.from(signMessages.mock.calls[0]![0][0]!.content);
    expect(bytes.toString("utf8")).toBe(message);
    // For every suffix the fixed "Ag" declares a legacy message with 103
    // read-only signers out of 65. As a wire count, 65 signatures alone
    // exceed the 1232-byte transaction limit.
    expect([...bytes.subarray(0, 2)]).toEqual([65, 103]);
    expect(bytes[1]!).toBeGreaterThan(bytes[0]!);
    expect(bytes[0]! * 64).toBeGreaterThan(1232);
    expect(() => getCompiledTransactionMessageDecoder().decode(bytes)).toThrow();
    expect(() => getTransactionDecoder().decode(bytes)).toThrow();
    const put = calls.find((c) => c.method === "PUT");
    const headers = put?.init?.headers as Record<string, string>;
    expect(headers["x-agenc-job-spec-upload-ticket"]).toBe("TICKET.SIG");
  });

  it("stops when the registry declines a ticket", async () => {
    const target = await canonicalHex(PAYLOAD);
    const moderator = await generateKeyPairSigner();
    const { impl, calls } = fetchStub(() => jsonResponse({}, 404));
    await expect(ensureSpecRetrievable({
      registryUrl: REGISTRY, registryToken: null, targetHashHex: target,
      payload: PAYLOAD, moderator, what: "task spec",
    }, { fetchImpl: impl })).rejects.toBeInstanceOf(SpecNotRetrievableError);
    expect(calls.map(call => call.method)).toEqual(["GET", "POST"]);
  });

  it("waits for the published copy to be readable", async () => {
    const target = await canonicalHex(PAYLOAD);
    const { impl, calls } = fetchStub(method => method === "PUT"
      ? jsonResponse({ jobSpecHash: target }, 201) : jsonResponse({}, 404));
    await expect(ensureSpecRetrievable({
      registryUrl: REGISTRY, registryToken: "test", targetHashHex: target,
      payload: PAYLOAD, moderator: null, what: "task spec",
    }, { fetchImpl: impl })).rejects.toBeInstanceOf(SpecNotRetrievableError);
    expect(calls.map(call => call.method)).toEqual(["GET", "PUT", "GET"]);
  });

  it("cannot pin a raw-bytes (non-canonical) binding and refuses with guidance", async () => {
    const text = JSON.stringify({ version: 1, payload: PAYLOAD });
    const rawHex = createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
    const { impl, calls } = fetchStub(() => jsonResponse({ ok: false }, 404));
    await expect(
      ensureSpecRetrievable(
        {
          registryUrl: REGISTRY,
          registryToken: "operator-token",
          targetHashHex: rawHex,
          payload: PAYLOAD,
          moderator: null,
          what: "task spec",
        },
        { fetchImpl: impl },
      ),
    ).rejects.toThrow(/SPEC_NOT_RETRIEVABLE.*raw-bytes hash/s);
    // The pin PUT was never even attempted for a raw-bytes binding.
    expect(calls.filter((c) => c.method === "PUT")).toHaveLength(0);
  });

  it("refuses (503, retryable, coded) when NOTHING is retrievable or pinnable", async () => {
    const target = await canonicalHex(PAYLOAD);
    const { impl } = fetchStub((method) =>
      // Registry 404s the GET, refuses the ticket mint (401).
      jsonResponse({ ok: false }, method === "GET" ? 404 : 401),
    );
    const moderator = await generateKeyPairSigner();
    const error = await ensureSpecRetrievable(
      {
        registryUrl: REGISTRY,
        registryToken: null,
        targetHashHex: target,
        payload: PAYLOAD,
        candidateUris: ["https://gone.example/spec.json"],
        moderator,
        what: "task spec",
      },
      {
        fetchImpl: impl,
        fetchSpecBody: () => Promise.reject(new Error("Upstream responded with status 404")),
      },
    ).then(
      () => null,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(SpecNotRetrievableError);
    const rejected = error as SpecNotRetrievableError;
    expect(rejected.httpStatus).toBe(503);
    expect(rejected.code).toBe("SPEC_NOT_RETRIEVABLE");
    expect(rejected.retryable).toBe(true);
    expect(rejected.message).toContain("SPEC_NOT_RETRIEVABLE");
    expect(rejected.message).not.toContain(REGISTRY);
    expect(rejected.message).not.toContain("gone.example");
  });
});

it("requires the same payload even when the original file hash also matches", async () => {
  const payload = { version: 1, payload: PAYLOAD };
  const targetHashHex = await canonicalHex(payload);
  const { impl } = fetchStub(() => new Response(values.canonicalJobSpecJson(payload)));
  // A file read selects the inner payload. The approved payload includes both fields.
  await expect(ensureSpecRetrievable({
    registryUrl: REGISTRY, registryToken: null, targetHashHex, payload, what: "task spec",
  }, { fetchImpl: impl })).rejects.toBeInstanceOf(SpecNotRetrievableError);
});
