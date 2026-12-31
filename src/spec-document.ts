import { createHash } from "node:crypto";
import { values } from "@tetsuo-ai/marketplace-sdk";
import { ModerationRejectError } from "./errors.js";

type Document = Record<string, unknown>;
export const MAX_DEPTH = 64;
export const MAX_NODES = 20_000;

function object(value: unknown): value is Document {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function decodeUtf8(bytes: Uint8Array): string {
  // Preserve the full input. A BOM at the start is outside the JSON grammar.
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}

/** JSON.parse checks the grammar. Inspect the original tokens too, before using parsed values. */
export function readJsonObject(text: string, status = 422): Document {
  const invalid = () => new ModerationRejectError(status, "Use a bounded JSON object with unique keys, well-formed text and canonical numbers.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw invalid();
  }
  if (!object(parsed)) throw invalid();

  let nodes = 0;
  const stack: Set<string>[] = [];
  const tokens = /"(?:[^"\\]|\\.)*"(\s*:)?|[{}[\]]|[\d.eE+-]+|true|false|null/g;
  for (const [token, colon] of text.matchAll(tokens)) {
    if (token === "}" || token === "]") {
      stack.pop();
      continue;
    }
    if (!colon && ++nodes > MAX_NODES) throw invalid();
    if (token === "{" || token === "[") {
      if (stack.length >= MAX_DEPTH) throw invalid();
      stack.push(new Set());
    } else if (token.startsWith('"')) {
      const value: string = JSON.parse(colon ? token.slice(0, -colon.length) : token);
      if (/[\uD800-\uDFFF]/u.test(value)) throw invalid();
      if (colon) {
        const keys = stack[stack.length - 1]!;
        if (value === "__proto__" || keys.has(value)) throw invalid();
        keys.add(value);
      }
    } else if (/^[-\d]/.test(token)) {
      const n = Number(token);
      if (!Number.isFinite(n) || (Number.isInteger(n) && !Number.isSafeInteger(n)) || String(n) !== token) {
        throw invalid();
      }
    }
  }
  return parsed;
}

function snapshot(spec: Document): Document {
  try {
    return readJsonObject(JSON.stringify(spec, (_, value: unknown) => {
      if (value === undefined || typeof value === "function" || typeof value === "symbol" ||
          (typeof value === "number" && (!Number.isFinite(value) || Object.is(value, -0)))) {
        throw new TypeError();
      }
      return value;
    }));
  } catch {
    throw new ModerationRejectError(422, "The spec must be a bounded JSON object.");
  }
}

export function canonicalDigest(payload: Document): string {
  return createHash("sha256").update(values.canonicalJobSpecJson(payload)).digest("hex");
}

export interface SpecDocument {
  payload: Document;
  canonical: string;
  rawHash: string | undefined;
}

/** One interpretation for inline, original file, registry and public store reads. */
export async function readSpec(source: Document | string, options?: { payloadOnly: boolean }): Promise<SpecDocument> {
  const doc = typeof source === "string" ? readJsonObject(source) : snapshot(source);
  const integrity = doc.integrity;
  const envelope = integrity !== undefined || doc.kind === "agenc.marketplace.jobSpecEnvelope";
  const legacy = doc.version === 1 && object(doc.payload) && Object.keys(doc).length === 2;
  if (options?.payloadOnly && (envelope || legacy)) {
    throw new ModerationRejectError(422, "Send the spec payload without its envelope.");
  }
  const payload = envelope || legacy ? doc.payload : doc;
  if (!object(payload)) throw new ModerationRejectError(422, "The spec needs an object payload.");

  const canonical = canonicalDigest(payload);
  if (envelope) {
    if (!object(integrity) ||
        Object.keys(doc).some(k => !["integrity", "payload", "schemaVersion", "kind"].includes(k)) ||
        (doc.schemaVersion !== undefined && doc.schemaVersion !== 1) ||
        (doc.kind !== undefined && doc.kind !== "agenc.marketplace.jobSpecEnvelope") ||
        Object.keys(integrity).some(k => !["algorithm", "canonicalization", "payloadHash", "uri"].includes(k)) ||
        integrity.algorithm !== "sha256" || integrity.canonicalization !== "json-stable-v1" ||
        integrity.payloadHash !== canonical ||
        (integrity.uri !== undefined && typeof integrity.uri !== "string")) {
      throw new ModerationRejectError(422, "Use a job spec envelope with matching integrity metadata.");
    }
  }
  const rawHash = typeof source === "string" && !envelope
    ? createHash("sha256").update(source, "utf8").digest("hex")
    : undefined;
  return { payload, canonical, rawHash };
}

export async function matchesSpec(text: string, target: string, expected = target): Promise<boolean> {
  const { canonical, rawHash } = await readSpec(text);
  return canonical === expected && (canonical === target || rawHash === target);
}
