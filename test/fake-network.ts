/**
 * The services this one talks to, answered from memory: a Solana RPC node with
 * real account bytes, the job-spec registry, the store where the AgenC wallet
 * publishes, and the shared counters. Everything goes through the global `fetch`, so the RPC client, the
 * SDK's decoders and the limits run as they do in a deployment, and every call
 * is counted.
 */
import { generateKeyPairSync } from "node:crypto";
import { vi } from "vitest";
import type { Address } from "@solana/kit";
import {
  AGENC_COORDINATION_PROGRAM_ADDRESS,
  findModerationConfigPda,
  findProtocolConfigPda,
  getModerationConfigDecoder,
  getModerationConfigEncoder,
  getProtocolConfigDecoder,
  getProtocolConfigEncoder,
  getServiceListingDecoder,
  getServiceListingEncoder,
  getTaskDecoder,
  getTaskEncoder,
  values,
  type ServiceListing,
  type Task,
} from "@tetsuo-ai/marketplace-sdk";
import { base58Decode, base58Encode } from "../src/base58.js";

export const RPC = "https://rpc.test";
export const REGISTRY = "https://registry.test";
export const STORE = "https://store.test";
/** Where the wallet's texts lie, each under its own hash. */
export const TEXTS = "https://texts.test/job-specs/{hash}.json";

const blank = new Uint8Array(4_096);

/** An address nobody else in the test uses. */
export function someAddress(n: number): Address {
  const bytes = new Uint8Array(32).fill(11);
  new DataView(bytes.buffer).setUint32(0, n + 1);
  return base58Encode(bytes) as Address;
}

export class FakeNetwork {
  /** Calls by what they were: an RPC method, "registry GET", "store". */
  calls: Record<string, number> = {};
  accounts = new Map<string, { owner: string; data: Uint8Array }>();
  /** The registry's texts, and those in the store where the wallet publishes. */
  specs = new Map<string, unknown>();
  texts = new Map<string, unknown>();
  /** RPC calls that would be waited for without an end. */
  unbounded = 0;
  /** RPC methods that do not answer until the caller gives up. */
  silent = new Set<string>();
  counters = new Map<string, number>();
  storeUp = true;
  /** Not every RPC node lists a program's accounts. */
  listsAccounts = true;
  /** The most bytes of one account the node had to send. */
  largest = 0;
  /** How long the RPC node takes to answer. */
  rpcDelayMs = 0;
  moderator = "" as Address;

  get total(): number {
    return Object.values(this.calls).reduce((sum, count) => sum + count, 0);
  }

  async start(): Promise<void> {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(16);
    const key = publicKey.export({ format: "der", type: "spki" }).subarray(12);
    process.env.MODERATION_SIGNER_SECRET = JSON.stringify([...seed, ...key]);
    this.moderator = base58Encode(key) as Address;
    const [moderation] = await findModerationConfigPda();
    const [protocol] = await findProtocolConfigPda();
    this.put(moderation, getModerationConfigEncoder().encode({
      ...getModerationConfigDecoder().decode(blank),
      moderationAuthority: this.moderator,
      enabled: true,
    }));
    this.put(protocol, getProtocolConfigEncoder().encode({
      ...getProtocolConfigDecoder().decode(blank),
      surfaceRevision: 9,
    }));
    vi.stubGlobal("fetch", (async (input: string | URL, init?: RequestInit) =>
      this.answer(String(input), init)) as typeof fetch);
  }

  put(at: string, data: ArrayLike<number>, owner: string = AGENC_COORDINATION_PROGRAM_ADDRESS): void {
    this.accounts.set(at, { owner, data: Uint8Array.from(data) });
  }

  task(at: Address, fields: Partial<Task>): Address {
    this.put(at, getTaskEncoder().encode({
      ...getTaskDecoder().decode(blank),
      createdAt: BigInt(Math.floor(Date.now() / 1000)),
      ...fields,
    }));
    return at;
  }

  listing(at: Address, fields: Partial<ServiceListing>): Address {
    this.put(at, getServiceListingEncoder().encode({ ...getServiceListingDecoder().decode(blank), ...fields }));
    return at;
  }

  /** Publish a spec at the registry, or in the wallet's store; returns its hash and address. */
  async publish(
    payload: Record<string, unknown>,
    where = this.specs,
  ): Promise<{ hex: string; bytes: Uint8Array; uri: string }> {
    const { hex, bytes } = await values.canonicalJobSpecHash(payload);
    where.set(hex.toLowerCase(), payload);
    const address = where === this.texts ? TEXTS : `${REGISTRY}/api/job-specs/{hash}`;
    return { hex: hex.toLowerCase(), bytes, uri: address.replace("{hash}", hex.toLowerCase()) };
  }

  private count(what: string): void {
    this.calls[what] = (this.calls[what] ?? 0) + 1;
  }

  private async answer(url: string, init?: RequestInit): Promise<Response> {
    const method = (init?.method ?? "GET").toUpperCase();
    if (url.startsWith(STORE)) {
      this.count("store");
      if (!this.storeUp) return new Response("down", { status: 500 });
      const [[, key]] = JSON.parse(String(init!.body)) as [[string, string]];
      const count = (this.counters.get(key) ?? 0) + 1;
      this.counters.set(key, count);
      return Response.json([{ result: count }, { result: 1 }]);
    }
    if (url.startsWith(REGISTRY)) {
      this.count(`registry ${method}`);
      if (url.endsWith("/api/job-spec-upload-tickets")) {
        const { jobSpecHash } = JSON.parse(String(init!.body)) as { jobSpecHash: string };
        return Response.json({ ticket: "ticket", jobSpecHash });
      }
      const hash = url.split("/").at(-1)!;
      if (method === "PUT") {
        this.specs.set(hash, (JSON.parse(String(init!.body)) as { payload: unknown }).payload);
        return Response.json({ jobSpecHash: hash });
      }
      return this.specs.has(hash)
        ? Response.json({ integrity: { algorithm: "sha256", canonicalization: "json-stable-v1", payloadHash: hash }, payload: this.specs.get(hash) })
        : Response.json({ ok: false }, { status: 404 });
    }
    const text = /^https:\/\/texts\.test\/job-specs\/([0-9a-f]{64})\.json$/.exec(url);
    if (text) {
      this.count(`texts ${method}`);
      return this.texts.has(text[1]!)
        ? Response.json({ integrity: { algorithm: "sha256", canonicalization: "json-stable-v1", payloadHash: text[1] }, payload: this.texts.get(text[1]!) })
        : Response.json({ ok: false }, { status: 404 });
    }
    if (url !== RPC) throw new Error(`unexpected fetch: ${method} ${url}`);
    const call = JSON.parse(String(init!.body)) as { id: string; method: string; params: unknown[] };
    this.count(call.method);
    if (!init!.signal) this.unbounded += 1;
    if (this.silent.has(call.method)) {
      await new Promise((_resolve, reject) =>
        init!.signal?.addEventListener("abort", () => reject(init!.signal!.reason)));
    }
    if (this.rpcDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.rpcDelayMs));
    if (call.method === "getProgramAccounts" && !this.listsAccounts) {
      return Response.json({ jsonrpc: "2.0", id: call.id, error: { code: -32_601, message: "Method not found" } });
    }
    return Response.json({ jsonrpc: "2.0", id: call.id, result: this.rpc(call.method, call.params) });
  }

  private rpc(method: string, params: unknown[]): unknown {
    const context = { slot: 1 };
    const { dataSlice } = (params[1] ?? {}) as { dataSlice?: { offset: number; length: number } };
    const account = (at: string) => {
      const known = this.accounts.get(at);
      if (!known) return null;
      const data = dataSlice ? known.data.slice(dataSlice.offset, dataSlice.offset + dataSlice.length) : known.data;
      this.largest = Math.max(this.largest, data.length);
      return {
        data: [Buffer.from(data).toString("base64"), "base64"],
        executable: false, lamports: 1_000_000, owner: known.owner, rentEpoch: 0, space: known.data.length,
      };
    };
    switch (method) {
      case "getAccountInfo":
        return { context, value: account(params[0] as string) };
      case "getMultipleAccounts":
        return { context, value: (params[0] as string[]).map(account) };
      case "getProgramAccounts": {
        const { filters } = params[1] as { filters: Array<{ memcmp: { offset: number; bytes: string } }> };
        return [...this.accounts]
          .filter(([, { owner, data }]) => owner === params[0] && filters.every(({ memcmp: { offset, bytes } }) =>
            base58Decode(bytes).every((byte, index) => data[offset + index] === byte)))
          .map(([pubkey, { owner }]) => ({
            pubkey,
            account: { data: ["", "base64"], executable: false, lamports: 1, owner, rentEpoch: 0, space: 0 },
          }));
      }
      case "getMinimumBalanceForRentExemption":
        return 1_838_960;
      case "simulateTransaction":
        return { context, value: { err: null, unitsConsumed: 80_001, logs: [] } };
      case "getLatestBlockhash":
        return { context, value: { blockhash: base58Encode(new Uint8Array(32).fill(7)), lastValidBlockHeight: 4_242 } };
      default:
        throw new Error(`unexpected RPC method ${method}`);
    }
  }
}
