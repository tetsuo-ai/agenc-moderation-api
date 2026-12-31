import type { SpecDocument } from "./spec-document.js";
import { values } from "@tetsuo-ai/marketplace-sdk";
import { ModerationRejectError } from "./errors.js";
import { SERVICE_POLICY_HASH, SERVICE_SCANNER_HASH } from "./listingPolicy.js";
import { moderationPolicyHashHex } from "./policy.js";
import { scannerHashHex, scanText, type ScanResult } from "./scan.js";

export interface SpecJudgement extends ScanResult {
  specHash: string;
  policyHash: string;
  scannerHash: string;
}

type ListingFields = { name?: ArrayLike<number>; tags?: ArrayLike<number> };

/** A cached spec can be used by several listings. Check the current fields separately. */
export function withListingFields(spec: SpecJudgement, fields: ListingFields, excerpts = false): SpecJudgement {
  let result = spec;
  for (const field of [fields.name, fields.tags]) {
    if (!field) continue;
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(field)).replace(/\0+$/, "");
    } catch {
      throw new ModerationRejectError(422, "Use UTF-8 for the listing name and tags.");
    }
    if (!text.trim()) continue;
    const scan = scanText({ text }, true, excerpts);
    if (scan.riskScore > result.riskScore) result = { ...spec, ...scan };
  }
  return result;
}

function walletFields(payload: Record<string, unknown>): ListingFields {
  const custom = payload.custom as { listingMetadata?: { displayName?: unknown } } | undefined;
  const name = payload.name ?? custom?.listingMetadata?.displayName;
  const tags = payload.tags;
  try {
    return {
      name: typeof name === "string" ? values.encodeListingName(name) : undefined,
      tags: Array.isArray(tags) && tags.every(t => typeof t === "string") ? values.encodeListingTags(tags) : undefined,
    };
  } catch {
    // The SDK exception can include a tag.
    throw new ModerationRejectError(422, "Use a name and tags that fit the listing format.");
  }
}

/** Judge the validated snapshot at the same point in both approval paths and the local check. */
export async function judgeSpec(
  kind: "job" | "service",
  document: Pick<SpecDocument, "payload" | "canonical">,
  check = false,
): Promise<SpecJudgement> {
  const service = kind === "service";
  const result = {
    ...scanText(document.payload, service, check),
    specHash: document.canonical,
    policyHash: service ? SERVICE_POLICY_HASH : moderationPolicyHashHex(),
    scannerHash: service ? SERVICE_SCANNER_HASH : scannerHashHex(),
  };
  return service && check ? withListingFields(result, walletFields(document.payload), true) : result;
}
