/**
 * What one instance remembers for a moment.
 *
 * Many requests need the same few facts: the same task, the program's revision
 * stamp, a spec's copy at the registry, a recent blockhash. Each is read once
 * and kept for seconds, and everyone who asks while it is being read waits for
 * that one read. Nothing here is shared between instances, and nothing here
 * decides about money: the program checks every approval again when it lands.
 */

import { createSolanaRpc, type Address, type Base58EncodedBytes } from "@solana/kit";
import {
  AGENC_COORDINATION_PROGRAM_ADDRESS,
  fetchMaybeServiceListing,
  fetchMaybeTask,
  getServiceListingDiscriminatorBytes,
  getTaskDiscriminatorBytes,
  type fetchMaybeHireRecord,
} from "@tetsuo-ai/marketplace-sdk";
import { base58Encode } from "./base58.js";
import type { PublishedCopy } from "./retrievability.js";
import type { CheckedSpec } from "./signer.js";

type Rpc = ReturnType<typeof createSolanaRpc>;
type Maybe<Fetch extends (...args: never[]) => unknown> = Awaited<ReturnType<Fetch>>;

const SECOND = 1_000;
const MINUTE = 60 * SECOND;

/** Values by key, each kept for a while, at most `max` of them (the oldest goes first). */
export class Recent<T> {
  readonly #entries = new Map<string, { since: number; until: number; value: Promise<T> }>();

  constructor(
    private readonly max: number,
    private readonly keepMs: number | ((value: T) => number),
    /** How long a failure is answered again without a new attempt. */
    private readonly keepFailureMs = 0,
    /** How long an attempt that has not settled is waited for before another one starts. */
    private readonly attemptMs = 15 * SECOND,
  ) {}

  #known(key: string): Promise<T> | undefined {
    const entry = this.#entries.get(key);
    const now = Date.now();
    // Nothing is older than the clock says: one that was set back keeps nothing alive.
    return entry && entry.since <= now && now < entry.until ? entry.value : undefined;
  }

  has(key: string): boolean {
    return this.#known(key) !== undefined;
  }

  /** The value kept under `key`, else what `load` brings. */
  get(key: string, load: () => Promise<T>): Promise<T> {
    return this.#known(key) ?? this.renew(key, load);
  }

  /** What `load` brings now, for everyone who asks from here on. */
  renew(key: string, load: () => Promise<T>): Promise<T> {
    // Until it has settled, everyone who asks gets this attempt.
    const now = Date.now();
    const entry = { since: now, until: now + this.attemptMs, value: load() };
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    if (this.#entries.size > this.max) this.#entries.delete(this.#entries.keys().next().value!);
    entry.value.then(
      (value) => {
        entry.until = Date.now() + (typeof this.keepMs === "number" ? this.keepMs : this.keepMs(value));
      },
      () => {
        entry.until = Date.now() + this.keepFailureMs;
      },
    );
    return entry.value;
  }
}

/** No RPC call is waited for longer: many requests may be waiting for the same one. */
export const rpcDeadline = () => ({ abortSignal: AbortSignal.timeout(5 * SECOND) });

/** The most accounts one `getMultipleAccounts` call may name. */
const GROUP_MAX = 100;
const CALL_EVERY_MS = 250;
const CALLS_IN_RESERVE = 60;
const WAITING_MAX = 2_000;
/** Every account this service reads is smaller than this. Of a larger one nobody needs the rest. */
const READ_CONFIG = {
  commitment: "confirmed",
  encoding: "base64",
  dataSlice: { offset: 0, length: 2_048 },
} as const;

/**
 * The same RPC client, but single account reads leave in groups. A quiet
 * instance reads at once. A busy one has used up its reserve of calls and gets
 * a new one every 250 ms, and everything asked for until then leaves together,
 * up to 100 accounts in one call. An account that is already waiting is not
 * asked for twice. So however many tasks an instance is asked about, it settles
 * at four of these calls a second.
 */
export function groupAccountReads(rpc: Rpc): Rpc {
  interface Read {
    account: Address;
    answer: Promise<unknown>;
    resolve: (answer: unknown) => void;
    reject: (error: unknown) => void;
  }
  const waiting = new Map<Address, Read>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  let calls = CALLS_IN_RESERVE;
  let countedAt = Date.now();

  async function readGroup(group: Read[]): Promise<void> {
    const options = rpcDeadline();
    try {
      if (group.length === 1) {
        group[0]!.resolve(await rpc.getAccountInfo(group[0]!.account, READ_CONFIG).send(options));
        return;
      }
      const { context, value } = await rpc
        .getMultipleAccounts(group.map((read) => read.account), READ_CONFIG)
        .send(options);
      if (value.length !== group.length) throw new Error("The RPC answered for another number of accounts.");
      group.forEach((read, index) => read.resolve({ context, value: value[index] }));
    } catch (error) {
      for (const read of group) read.reject(error);
    }
  }

  function send(): void {
    timer = null;
    calls -= 1;
    const group = [...waiting.values()].slice(0, GROUP_MAX);
    for (const { account } of group) waiting.delete(account);
    void readGroup(group);
    if (waiting.size > 0) schedule();
  }

  function schedule(): void {
    if (timer) return;
    const now = Date.now();
    calls = Math.min(CALLS_IN_RESERVE, calls + Math.max(0, now - countedAt) / CALL_EVERY_MS);
    countedAt = now;
    // Even at once means after this turn: reads asked for together leave together.
    timer = setTimeout(send, calls >= 1 ? 0 : (1 - calls) * CALL_EVERY_MS);
  }

  const getAccountInfo = (account: Address) => ({
    send: async () => {
      const already = waiting.get(account);
      if (already) return already.answer;
      if (waiting.size >= WAITING_MAX) {
        throw new Error("Too many account reads are waiting. Retry shortly.");
      }
      const read = { account } as Read;
      read.answer = new Promise((resolve, reject) => Object.assign(read, { resolve, reject }));
      waiting.set(account, read);
      schedule();
      return read.answer;
    },
  });
  return new Proxy(rpc, {
    get: (target, name) =>
      name === "getAccountInfo" ? getAccountInfo : (target as unknown as Record<PropertyKey, unknown>)[name],
  });
}

/** So many tasks and listings an instance looks up one by one in ten seconds. */
const LOOKUPS_WHEN_QUIET = 50;

/** What an account that can still get an approval has in common with all others of its kind. */
const WAITING = {
  /** A task that is open (status 0) and has no worker. The two bytes lie side by side. */
  task: [[0n, getTaskDiscriminatorBytes()], [185n, new Uint8Array(2)]],
  listing: [[0n, getServiceListingDiscriminatorBytes()]],
} as const;

/** Everything the attest core reads more than once, for one RPC endpoint and one registry. */
export class RecentReads {
  readonly rpc: Rpc;

  #lookups = { count: 0, until: 0 };
  #busyUntil = 0;
  readonly #lists = new Recent<ReadonlySet<string>>(2, 5 * SECOND, 5 * SECOND);

  /** The task at this address, or null when there is none that waits for an approval. */
  async task(at: Address): Promise<Maybe<typeof fetchMaybeTask> | null> {
    if (!this.tasks.has(at) && (await this.#isUnlisted("task", at))) return null;
    return this.tasks.get(at, () => fetchMaybeTask(this.rpc, at));
  }

  /** A provider can change a listing's words at any time: `now` asks the chain again. */
  async listing(at: Address, now: boolean): Promise<Maybe<typeof fetchMaybeServiceListing> | null> {
    if (!this.listings.has(at) && (await this.#isUnlisted("listing", at))) return null;
    const read = () => fetchMaybeServiceListing(this.rpc, at);
    return now ? this.listings.renew(at, read) : this.listings.get(at, read);
  }

  /**
   * When very many different addresses are asked about, they are compared with
   * one list of all that exist, read every five seconds, instead of being
   * looked up one by one. Without such a list (not every RPC node gives one)
   * the lookups go on in groups.
   */
  async #isUnlisted(kind: keyof typeof WAITING, at: Address): Promise<boolean> {
    const now = Date.now();
    if (now >= this.#lookups.until) this.#lookups = { count: 0, until: now + 10 * SECOND };
    this.#lookups.count += 1;
    if (this.#lookups.count > LOOKUPS_WHEN_QUIET) this.#busyUntil = now + 10 * SECOND;
    if (now >= this.#busyUntil) return false;
    try {
      return !(await this.#lists.get(kind, () => this.#list(kind))).has(at);
    } catch {
      return false;
    }
  }

  async #list(kind: keyof typeof WAITING): Promise<ReadonlySet<string>> {
    const accounts = await this.rpc
      .getProgramAccounts(AGENC_COORDINATION_PROGRAM_ADDRESS, {
        commitment: "confirmed",
        encoding: "base64",
        dataSlice: { offset: 0, length: 0 },
        filters: WAITING[kind].map(([offset, bytes]) => ({
          memcmp: {
            offset,
            bytes: base58Encode(Uint8Array.from(bytes)) as Base58EncodedBytes,
            encoding: "base58" as const,
          },
        })),
      })
      .send(rpcDeadline());
    // A marketplace without a single job is more likely a node that does not know them.
    if (accounts.length === 0) throw new Error("The RPC node listed no accounts.");
    return new Set(accounts.map(({ pubkey }) => pubkey));
  }

  /** A task that is not there yet is looked up again soon: it may have been created a second ago. */
  readonly tasks = new Recent<Maybe<typeof fetchMaybeTask>>(
    10_000,
    (task) => (task.exists ? 10 : 2) * SECOND,
    2 * SECOND,
  );
  readonly listings = new Recent<Maybe<typeof fetchMaybeServiceListing>>(
    10_000,
    (listing) => (listing.exists ? 10 : 2) * SECOND,
    2 * SECOND,
  );
  /** Written in the same transaction as the task, or never. */
  readonly hires = new Recent<Maybe<typeof fetchMaybeHireRecord>>(10_000, 10 * SECOND);
  /** How the signer is authorized, read together with the program's revision stamp. */
  readonly signing = new Recent<{ moderationAttestor: Address | null }>(4, 10 * SECOND, 2 * SECOND);
  /** Specs that were fetched, checked and scanned: under their own hash, and by hash and URI elsewhere. */
  readonly publishedSpecs = new Recent<CheckedSpec | { failure: unknown }>(10_000, (found) =>
    "failure" in found ? 2 * SECOND : 10 * MINUTE,
  );
  readonly fetchedSpecs = new Recent<CheckedSpec>(10_000, 10 * MINUTE);
  /**
   * Where a spec is published under its own hash. What is stored there cannot
   * change; a spec that was not found is looked for again soon.
   */
  readonly published = new Recent<PublishedCopy>(10_000, (copy) => ("address" in copy ? 10 * MINUTE : 2 * SECOND));
  /** Specs that some other address served, by hash and address. */
  readonly elsewhere = new Recent<true>(10_000, 10 * MINUTE);
  readonly deposits = new Recent<bigint>(10_000, 5 * SECOND);
  readonly rents = new Recent<bigint>(8, MINUTE);
  /** What a payment consumes: the same for the same record, payer and kind of deposit. */
  readonly units = new Recent<bigint>(10_000, 5 * MINUTE, 10 * SECOND);
  readonly blockhashes = new Recent<Awaited<ReturnType<ReturnType<Rpc["getLatestBlockhash"]>["send"]>>["value"]>(
    1,
    5 * SECOND,
  );

  constructor(rpcUrl: string) {
    this.rpc = groupAccountReads(createSolanaRpc(rpcUrl));
  }
}
