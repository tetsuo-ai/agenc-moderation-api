import { MAX_LISTING_SECONDS } from "./listingPolicy.js";
/**
 * Attestation core: fail-closed moderation signer.
 *
 * Ported from the agenc.ag first-party signer
 * (`agenc-ag/apps/web/lib/server/moderation-signer.ts`) and generalized for a
 * standalone public service:
 *
 *  - the on-chain spec hash (ServiceListing.spec_hash / TaskJobSpec
 *    .job_spec_hash / the caller-declared pre-pin hash) is re-derived from the
 *    actual payload and MUST equal it, else we reject WITHOUT signing (a hash
 *    mismatch means the moderation PDA seed would not match what the
 *    publish/hire gate checks);
 *  - remote specs are fetched only through the SSRF-guarded pinned-address
 *    fetcher (`ssrf-fetch.ts`);
 *  - only CLEAN (status 0) is ever recorded; blocked/suspicious verdicts are
 *    HELD (returned without a signature);
 *  - EVERY ATTESTATION IMPLIES RETRIEVABLE CONTENT: before signing, a
 *    retrievable copy of the exact spec is verified (registry GET → caller's
 *    https URI → service-side registry pin) or the request is refused with
 *    SPEC_NOT_RETRIEVABLE (`retrievability.ts`);
 *  - signing is kit-native (`@solana/kit` + the marketplace SDK facade);
 *  - the signer may be the global `moderation_authority` OR a registered
 *    roster `ModerationAttestor` — when the loaded key differs from the
 *    on-chain global authority the roster PDA is attached automatically; a
 *    roster entry with a PENDING EXIT is rejected before signing (the P1.2
 *    program rejects its records from the moment of `request_attestor_exit`);
 *  - records are written to the P1.2 v2 moderator-keyed seeds
 *    (`[..., task/listing, job_spec_hash, moderator]`) — consumers present
 *    THIS service's moderator pubkey at the consumption gates.
 *
 * WHO PAYS. Every new approval record holds a deposit (its rent). A caller
 * that names a `payer` gets the approval back as a transaction signed by this
 * service, with the payer as fee payer; the payer signs and sends it, and this
 * service spends nothing (see {@link RequesterPayment}).
 *
 *  - Task approvals (revision 9): the payer must be the task's creator. It is
 *    the record's `rent_payer`, so the program takes the deposit from it
 *    directly and the record remembers who paid: when the task is closed, the
 *    deposit goes back to the creator. The transaction holds that one
 *    instruction and no transfer.
 *  - Listing approvals: unchanged. The payer first hands this service's signer
 *    the deposit, then the program takes it from the signer. That deposit is
 *    not returned.
 *
 * Without a `payer` this service signs and pays for the approval on the
 * cluster RPC_URL points at (its signer is then the rent payer and gets a task
 * record's deposit back at close), unless the deployment requires a payer
 * (`requesterPays`), in which case the request is refused. The router's
 * limits bound the rest (rate-limit.ts).
 *
 * REFUSALS BEFORE SIGNING (revision 9 program rules, checked here so a caller
 * gets a clear answer instead of a failed transaction): a task whose creator
 * is this service's signer (program error 6432), a listing whose provider
 * wallet is this service's signer (6434), a task payer that is not the task's
 * creator (6433), and any program stamp other than revision 9
 * (`revision.ts`).
 */

import { readSpec } from "./spec-document.js";
import {
  AccountRole,
  address,
  appendTransactionMessageInstructions,
  createKeyPairSignerFromBytes,
  createNoopSigner,
  createSolanaRpc,
  createTransactionMessage,
  getBase64EncodedWireTransaction,
  partiallySignTransactionMessageWithSigners,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  signature as solanaSignature,
  type Address,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import {
  AGENC_COORDINATION_PROGRAM_ADDRESS,
  COMPUTE_BUDGET_PROGRAM_ADDRESS,
  facade,
  fetchMaybeHireRecord,
  fetchMaybeTaskJobSpec,
  fetchMaybeModerationConfig,
  fetchMaybeModerationAttestor,
  findHireRecordPda,
  findTaskJobSpecPda,
  findModerationConfigPda,
  findModerationAttestorPda,
  findListingModerationPda,
  findTaskModerationPda,
  getListingModerationSize,
  getServiceListingDiscriminatorBytes,
  getTaskDiscriminatorBytes,
  getTaskModerationSize,
  ListingState,
  TaskStatus,
  values,
} from "@tetsuo-ai/marketplace-sdk";
import { base58Decode, base58Encode } from "./base58.js";
import { fetchJobSpecBody, parseSpecUri } from "./ssrf-fetch.js";
import { judgeSpec, withListingFields, type SpecJudgement } from "./judgement.js";
import {
  MODERATION_STATUS,
  type ModerationReason,
  type Verdict,
} from "./scan.js";
import {
  ModerationRejectError,
  ModerationSignerUnavailableError,
  SpecNotRetrievableError,
  PendingPaymentError,
} from "./errors.js";
import {
  DEFAULT_JOB_SPEC_REGISTRY_URL,
  ensureSpecRetrievable,
  publishedAddresses,
  readPublished,
  type SpecRetrievability,
} from "./retrievability.js";
import { budgetInstructions, measuredUnits, requesterBudget } from "./compute-budget.js";
import { requireSigningRevision } from "./revision.js";
import { RecentReads, rpcDeadline, timedRpc } from "./recent.js";

/** Machine-readable codes of the revision 9 refusals made before signing. */
export const REFUSAL_CODES = {
  /** Program error 6432 `ModeratorIsTaskCreator`. */
  moderatorIsTaskCreator: "MODERATOR_IS_TASK_CREATOR",
  /** Program error 6434 `ModeratorIsListingProvider`. */
  moderatorIsListingProvider: "MODERATOR_IS_LISTING_PROVIDER",
  /** Program error 6433 `InvalidModerationRentPayer`. */
  payerNotTaskCreator: "PAYER_NOT_TASK_CREATOR",
  /** The program takes a job spec only while the task is open and untaken. */
  taskNotWaiting: "TASK_NOT_WAITING",
  /** A retired listing can never be hired again. */
  listingRetired: "LISTING_RETIRED",
} as const;

/* ================================ errors ================================= */

// Defined in errors.ts (shared with the retrievability gate); re-exported here
// to keep the public API surface unchanged.
export { ModerationRejectError, ModerationSignerUnavailableError, SpecNotRetrievableError };

/* ============================== signer key =============================== */

/**
 * Parse the signer secret. Accepts either a base58 string (64-byte secret key)
 * OR a JSON `[n,...]` 64-byte array (the Solana keypair-file format). NEVER
 * logs the key or its parse error detail.
 */
function decodeSecretKeyBytes(raw: string): Uint8Array {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new ModerationSignerUnavailableError(
        "MODERATION_SIGNER_SECRET is a malformed JSON byte array.",
      );
    }
    if (
      !Array.isArray(parsed) ||
      parsed.length !== 64 ||
      !parsed.every((n) => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 255)
    ) {
      throw new ModerationSignerUnavailableError(
        "MODERATION_SIGNER_SECRET JSON array must be exactly 64 byte values (0-255).",
      );
    }
    return Uint8Array.from(parsed as number[]);
  }
  let bytes: Uint8Array;
  try {
    bytes = base58Decode(trimmed);
  } catch {
    throw new ModerationSignerUnavailableError(
      "MODERATION_SIGNER_SECRET is not valid base58 or a 64-byte JSON array.",
    );
  }
  if (bytes.length !== 64) {
    throw new ModerationSignerUnavailableError(
      "MODERATION_SIGNER_SECRET base58 must decode to a 64-byte secret key.",
    );
  }
  return bytes;
}

/**
 * Load the moderation signer from `MODERATION_SIGNER_SECRET` (compatibility
 * fallback: `MODERATION_AUTHORITY_SECRET`, the agenc.ag env name). Throws
 * {@link ModerationSignerUnavailableError} (→ 503) when unset/invalid. NEVER
 * logs the key.
 */
export async function loadModeratorSigner(): Promise<TransactionSigner> {
  const raw =
    process.env.MODERATION_SIGNER_SECRET ?? process.env.MODERATION_AUTHORITY_SECRET;
  if (!raw || !raw.trim()) {
    throw new ModerationSignerUnavailableError(
      "MODERATION_SIGNER_SECRET is not configured; the moderation signer is unavailable.",
    );
  }
  if (loaded?.raw === raw) return loaded.signer;
  const secretBytes = decodeSecretKeyBytes(raw);
  const signer = createKeyPairSignerFromBytes(secretBytes).catch(() => {
    if (loaded?.signer === signer) loaded = null;
    throw new ModerationSignerUnavailableError(
      "MODERATION_SIGNER_SECRET could not be loaded as a Solana keypair.",
    );
  });
  loaded = { raw, signer };
  return signer;
}

/** Concurrent requests share the same key import. */
let loaded: { raw: string; signer: Promise<TransactionSigner> } | null = null;

/**
 * Verdict-only seam: `null` when NO key is configured at all (the service
 * scans and reports but records nothing — disclosed at /v1/info). A key that
 * is PRESENT but malformed still throws (a deployment that intended to sign
 * must fail loudly, not silently degrade).
 */
export async function tryLoadModeratorSigner(): Promise<TransactionSigner | null> {
  const raw =
    process.env.MODERATION_SIGNER_SECRET ?? process.env.MODERATION_AUTHORITY_SECRET;
  if (!raw || !raw.trim()) return null;
  return loadModeratorSigner();
}

/* ====================== roster-attestor auto-detection =================== */

interface SignerMode {
  /** The roster PDA to attach, or null when signing as the global authority. */
  moderationAttestor: Address | null;
}

/**
 * Decide how the loaded signer is authorized: as the on-chain global
 * `moderation_authority` (no extra account) or as a roster `ModerationAttestor`
 * (attach its non-revoked assignment PDA). Fail-closed: a signer that is
 * NEITHER is rejected before any scan work, with a message telling the
 * self-hoster exactly what registration they need.
 */
async function resolveSignerMode(
  rpc: ReturnType<typeof createSolanaRpc>,
  moderator: TransactionSigner,
): Promise<SignerMode> {
  const [configPda] = await findModerationConfigPda();
  const config = await fetchMaybeModerationConfig(rpc, configPda);
  if (!config.exists) {
    throw new ModerationRejectError(
      503,
      "ModerationConfig is not initialized on this cluster; nothing can consume attestations here.",
    );
  }
  if (config.data.moderationAuthority === moderator.address) {
    return { moderationAttestor: null };
  }
  const [attestorPda] = await findModerationAttestorPda({ attestor: moderator.address });
  // Revocation (deputized entries) and FINALIZED exits close the roster PDA, so
  // existence == registered. A REQUESTED-but-unfinalized exit still exists on
  // chain, but the program rejects its records (`AttestorExiting`) from the
  // moment of the request — mirror that fail-closed here instead of burning a
  // transaction fee on a doomed record.
  const attestor = await fetchMaybeModerationAttestor(rpc, attestorPda);
  if (attestor.exists) {
    if (attestor.data.exitAt !== 0n) {
      throw new ModerationRejectError(
        503,
        "The configured signer has a pending roster exit (request_attestor_exit); the program rejects its attestations from the moment of the request. Finalize the exit and re-register, or configure a different key.",
      );
    }
    return { moderationAttestor: attestorPda };
  }
  throw new ModerationRejectError(
    503,
    "The configured signer is neither the global moderation authority nor a registered roster ModerationAttestor on this cluster. Self-register it permissionlessly (register_moderation_attestor, refundable bond) or have the moderation authority deputize it (assign_moderation_attestor), or configure the correct key.",
  );
}

/* ============================ spec resolution ============================ */

/** Lowercase hex of a 32-byte array. */
function toHex(bytes: Uint8Array | ReadonlyArray<number>): string {
  return values.bytesToHex(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
}

export interface ResolvedSpec {
  /** Canonical payload digest, also for legacy bindings to original file bytes. */
  canonical: string;
  /** The spec hash the gate will be seeded with, hex. */
  specHashHex: string;
  /** The same hash as 32 raw bytes (the `jobSpecHash` instruction arg). */
  specHashBytes: Uint8Array;
  /** The parsed payload that was scanned. */
  payload: Record<string, unknown>;
  /**
   * Set when the payload was fetched (and hash-verified) from this https URI —
   * retrievability is then proven by construction.
   */
  retrievedFromUri?: string;
}

function requireHttps(specUri: string): void {
  try {
    parseSpecUri(specUri.trim());
  } catch {
    throw new ModerationRejectError(422, "Use a public HTTPS spec URL on port 443 without credentials.");
  }
}

/**
 * Fetch a remote spec body, mapping errors to a typed reject: behind the SSRF
 * guard, or straight from the registry or a store the operator chose when it is
 * the address of this very hash there (`published`).
 */
async function fetchSpecBody(specUri: string, published: boolean, fetchImpl?: typeof fetch): Promise<string> {
  if (!published) requireHttps(specUri);
  try {
    return published ? await readPublished(specUri, fetchImpl) : (await fetchJobSpecBody(specUri.trim())).text;
  } catch {
    throw new ModerationRejectError(503, "Could not read the hosted spec.", { retryable: true });
  }
}

/**
 * Resolve a spec against a REQUIRED target hash from an inline payload or a
 * remote URI. Fail-closed: the canonical `json-stable-v1` payload hash (or,
 * legacy, the raw served bytes' sha-256 for URI specs) MUST equal the target
 * hash or we refuse to attest — the moderation PDA the gate derives is seeded
 * by that hash, so attesting a non-matching payload would bless content the
 * gate never checks.
 */
export async function resolveSpecAgainstHash(params: {
  targetHashHex: string;
  spec?: Record<string, unknown> | undefined;
  specUri?: string | undefined;
  /**
   * The exact raw text the payload was parsed from, when the caller submitted
   * text (compat endpoint). Supports the legacy content-addressed binding:
   * sha256(raw bytes) == target, mirroring the URI path's raw-byte acceptance.
   */
  rawText?: string | undefined;
  /** `specUri` is where the registry or a known store keeps this very hash. */
  published?: boolean;
  fetchImpl?: typeof fetch;
  /** What to call the mismatch in errors ("listing spec" / "task spec"). */
  what: string;
}): Promise<ResolvedSpec> {
  const target = params.targetHashHex.toLowerCase();
  const inline = params.rawText ?? params.spec;
  const uri = inline === undefined ? params.specUri?.trim() : undefined;
  if (inline === undefined && !uri) {
    throw new ModerationRejectError(400, "Provide the spec inline or by URI.");
  }
  const doc = await readSpec(
    inline ?? await fetchSpecBody(uri!, params.published === true, params.fetchImpl),
  );
  return bindSpec(doc, target, uri);
}

function bindSpec(
  { payload, canonical, rawHash }: Awaited<ReturnType<typeof readSpec>>,
  target: string,
  uri?: string,
): ResolvedSpec {
  if (canonical !== target && rawHash !== target) {
    throw new ModerationRejectError(422, "The spec does not match the requested hash.");
  }
  return {
    canonical, specHashHex: target, specHashBytes: values.hexToBytes(target), payload,
    ...(uri && { retrievedFromUri: uri }),
  };
}

/* ============================== attest core ============================== */

/** The response shape (SDK `ListingModerationResult` / `TaskModerationResult`). */
export interface ModerationResult {
  verdict: Verdict;
  riskScore: number;
  reasons: ModerationReason[];
  /** Canonical spec hash (hex) — equals the on-chain spec_hash. */
  specHash: string;
  /**
   * The signer whose on-chain record a consumption gate must name as its
   * P1.2 `moderator` argument. Null in verdict-only mode (no signer).
   */
  moderator: string | null;
  /**
   * Present only on a CLEAN verdict that this service signed + sent itself;
   * null when held, and null when the caller pays (see `payment`).
   */
  attestation: { signature: string; recordedAt: string; expiresAt: string | null } | null;
  /** sha256 of the moderation policy document (hex) the attestation commits to. */
  policyHash: string;
  /**
   * Present only on attested results: a retrievable copy of the exact spec
   * content was verified (or pinned) BEFORE the attestation was recorded.
   */
  retrievable?: true;
  /** Present only on attested results: this service published the spec itself. */
  pinned?: boolean;
  /** Present only on attested results: https URL where the spec is retrievable. */
  specRegistryUri?: string;
  /**
   * Present on a CLEAN verdict when the caller named a `payer`. The approval is
   * NOT recorded yet: the payer signs and sends the transaction in here, and
   * the approval exists once that lands. `attestation` is null in this case;
   * the retrievability fields are present as on an attested result.
   */
  payment?: RequesterPayment;
}

/**
 * A CLEAN approval the requester pays for.
 *
 * One transaction, signed by this service, with the payer as fee payer.
 *
 *  - Task (revision 9): one `record_task_moderation` instruction in which the
 *    payer, the task's creator, is the record's rent payer (its last account).
 *    The program takes the deposit from the payer and returns it to the
 *    creator when the task is closed.
 *  - Listing: a transfer of the deposit from the payer to this service's
 *    signer, then `record_listing_moderation` (the program takes that same
 *    deposit from the signer). The transfer is left out when nothing is due.
 *
 * Either way both happen or neither does, so this service is never out of
 * pocket and a payer never pays for an approval it does not get. Nothing is
 * sent from here.
 */
export interface RequesterPayment {
  /** Base64 wire transaction signed by this service. The payer signs and sends it. */
  transaction: string;
  /** The wallet that pays: the fee payer and the source of the deposit. */
  payer: string;
  /**
   * Lamports the new approval record's deposit takes from the payer: for a
   * task, taken by the program from the payer as the record's rent payer; for
   * a listing, the transfer to this service's signer. "0" when the record
   * already exists and is only being renewed (for a listing the transfer is
   * then left out).
   */
  depositLamports: string;
  /** The transaction can land until the chain passes this block height. */
  lastValidBlockHeight: string;
  /** When the approval itself runs out; null when this deployment disables expiry. */
  expiresAt: string | null;
}

const SYSTEM_PROGRAM_ADDRESS = address("11111111111111111111111111111111");
const PAYER_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/** A System Program transfer, built by hand so no extra package is needed. */
function systemTransfer(from: TransactionSigner, to: Address, lamports: bigint): Instruction {
  const data = new Uint8Array(12);
  const view = new DataView(data.buffer);
  view.setUint32(0, 2, true); // SystemInstruction::Transfer
  view.setBigUint64(4, lamports, true);
  return {
    programAddress: SYSTEM_PROGRAM_ADDRESS,
    accounts: [
      { address: from.address, role: AccountRole.WRITABLE_SIGNER, signer: from } as never,
      { address: to, role: AccountRole.WRITABLE },
    ],
    data,
  };
}

/**
 * Vet the caller-named payer, and refuse a request that names none when this
 * deployment does not pay for approvals. Runs before any chain read, scan or
 * registry write is spent on the request. A deployment with no signer records
 * nothing, so there is nothing to pay for and no payer is asked of it.
 */
function paymentTerms(
  deps: AttestDeps,
  moderator: TransactionSigner | null,
  subject: string,
  params: { payer?: string; computeBudget?: unknown },
) {
  const raw = params.payer;
  if (moderator && deps.requesterPays && raw === undefined) {
    throw new ModerationRejectError(
      402,
      "This service does not pay for approvals. Supply a payer wallet to sign and send the returned transaction.",
    );
  }
  const computeBudget = requesterBudget(params.computeBudget, raw);
  if (!moderator && (raw !== undefined || deps.requesterPays === false)) {
    throw new ModerationSignerUnavailableError("The approval signer is unavailable.");
  }
  if (raw === undefined) return { payer: null, computeBudget };
  const trimmed = raw.trim();
  let payer: Address | null = null;
  if (PAYER_RE.test(trimmed)) {
    try {
      payer = address(trimmed);
    } catch {
      payer = null;
    }
  }
  if (payer === null) {
    throw new ModerationRejectError(
      400,
      "payer must be the base58 address of the wallet that will pay for the approval.",
    );
  }
  if (moderator !== null && payer === moderator.address) {
    throw new ModerationRejectError(400, "payer cannot be this service's own signer.");
  }
  if (payer === subject || payer === SYSTEM_PROGRAM_ADDRESS ||
      payer === AGENC_COORDINATION_PROGRAM_ADDRESS || payer === COMPUTE_BUDGET_PROGRAM_ADDRESS) {
    throw new ModerationRejectError(400, "Choose a separate paying wallet.");
  }
  return { payer, computeBudget };
}

/**
 * What recording into `record` will take from the recording signer.
 *
 * A record that does not exist costs the full deposit. A record this program
 * already owns is reused at no cost. An address somebody sent lamports to
 * first is topped up to the full deposit by the program, so only the shortfall
 * is due. Those lamports cannot leave the address again, so the cost at
 * send time is never above what is computed here.
 */
async function recordDepositLamports(
  { rpc, rents }: RecentReads,
  record: Address,
  recordSpace: number,
): Promise<bigint> {
  const [{ value: account }, rent] = await Promise.all([
    rpc.getAccountInfo(record, { commitment: "confirmed", encoding: "base64" }).send(),
    rents.get(String(recordSpace), async () =>
      rpc
        .getMinimumBalanceForRentExemption(BigInt(recordSpace), { commitment: "confirmed" })
        .send(rpcDeadline()),
    ),
  ]);
  const full = BigInt(rent);
  if (account === null) return full;
  if (account.owner !== SYSTEM_PROGRAM_ADDRESS) return 0n;
  const held = BigInt(account.lamports);
  return held >= full ? 0n : full - held;
}

/**
 * Build the requester-paid transaction for a CLEAN approval and sign this
 * service's half of it. Nothing is sent and no SOL leaves this service.
 */
async function prepareRequesterPayment(params: {
  computeBudget?: ReturnType<typeof requesterBudget>;
  recent: RecentReads;
  instruction: Instruction;
  moderator: TransactionSigner;
  /**
   * The payer, only named: it signs later, on its own machine. The same
   * object a task's instruction names as its rent payer.
   */
  payer: TransactionSigner;
  /** The approval record the instruction writes. */
  record: Address;
  recordSpace: number;
  /**
   * How the payer covers the deposit. "rent-payer": the payer is the record's
   * rent payer inside `instruction` (a task approval, revision 9), so the
   * program charges it directly and nothing is added. "transfer": the payer
   * first hands the deposit to this service's signer, which the program then
   * charges (a listing approval).
   */
  deposit: "rent-payer" | "transfer";
  expiresAtIso: string | null;
}): Promise<RequesterPayment> {
  const { recent, payer } = params;
  // Only the final rent payer slot of a task approval can name the requesting wallet.
  const accounts = params.instruction.accounts ?? [];
  const reserved = params.deposit === "rent-payer" ? accounts.slice(0, -1) : accounts;
  if (reserved.some(account => account.address === payer.address)) {
    throw new ModerationRejectError(400, "Choose a separate paying wallet.");
  }
  // Group the payer and record reads in the same RPC batch when both are cold.
  const executable = recent.executable.get(payer.address, async () => {
    const { value } = await recent.rpc.getAccountInfo(payer.address, {
      commitment: "confirmed", encoding: "base64",
    }).send(rpcDeadline());
    return value !== null && value.executable;
  });
  const [isProgram, deposit] = await Promise.all([
    executable,
    recent.deposits.get(params.record, () => recordDepositLamports(recent, params.record, params.recordSpace)),
  ]);
  if (isProgram) throw new ModerationRejectError(400, "Choose a paying wallet instead of a program.");
  const instructions =
    params.deposit === "transfer" && deposit > 0n
      ? [systemTransfer(payer, params.moderator.address, deposit), params.instruction]
      : [params.instruction];
  const build = (prefix: readonly Instruction[]) => pipe(
    createTransactionMessage({ version: 0 }),
    (m) => setTransactionMessageFeePayerSigner(payer, m),
    (m) => appendTransactionMessageInstructions([...prefix, ...instructions], m),
  );
  // What a payment consumes does not depend on the caller's price or cap.
  const prefix = params.computeBudget
    ? budgetInstructions(
        await recent.units.get(`${params.record} ${payer.address} ${deposit > 0n}`, () =>
          measuredUnits(recent.rpc, build),
        ),
        params.computeBudget,
      )
    : [];
  const latestBlockhash = await recent.blockhashes.get("latest", async () =>
    (await recent.rpc.getLatestBlockhash({ commitment: "confirmed" }).send(rpcDeadline())).value,
  );
  const message = setTransactionMessageLifetimeUsingBlockhash(latestBlockhash, build(prefix));
  const partial = await partiallySignTransactionMessageWithSigners(message);
  if (!(partial.signatures[params.moderator.address] instanceof Uint8Array)) {
    throw new Error("Moderation attestation transaction was not signed.");
  }
  return {
    transaction: getBase64EncodedWireTransaction(partial),
    payer: payer.address,
    depositLamports: deposit.toString(),
    lastValidBlockHeight: latestBlockhash.lastValidBlockHeight.toString(),
    expiresAt: params.expiresAtIso,
  };
}

function firstTransactionSignatureBase58(signed: {
  signatures: Readonly<Record<string, Uint8Array | null>>;
}): string {
  const sig = Object.values(signed.signatures).find(
    (value): value is Uint8Array => value instanceof Uint8Array,
  );
  if (!sig) throw new Error("Moderation attestation transaction was not signed.");
  return base58Encode(sig);
}

/**
 * Build + sign + send one transaction holding `instruction`. The moderator is
 * the fee payer + the only signer. Returns the confirmed signature. Used for
 * service-paid attestations and for the liveness heartbeat (`heartbeat.ts`);
 * `what` names the transaction in errors.
 */
export async function signAndSend(
  rpcUrl: string,
  instruction: Instruction,
  moderator: TransactionSigner,
  what = "Moderation attestation",
): Promise<string> {
  const rpc = timedRpc(rpcUrl);
  const { value: latestBlockhash } = await rpc
    .getLatestBlockhash({ commitment: "confirmed" })
    .send();
  const message = pipe(
    createTransactionMessage({ version: 0 }),
    (m) => setTransactionMessageFeePayerSigner(moderator, m),
    (m) => setTransactionMessageLifetimeUsingBlockhash(latestBlockhash, m),
    (m) => appendTransactionMessageInstructions([instruction], m),
  );
  const signed = await signTransactionMessageWithSigners(message);
  const sig = firstTransactionSignatureBase58(signed);
  const rpcSignature = solanaSignature(sig);
  const wire = getBase64EncodedWireTransaction(signed);
  await rpc
    .sendTransaction(wire, { encoding: "base64", preflightCommitment: "confirmed" })
    .send()
    .catch(() => { throw new PendingPaymentError(sig); });

  const deadline = Date.now() + 15_000;
  for (let poll = 0; poll < 10 && Date.now() < deadline; poll++) {
    const { value } = await rpc.getSignatureStatuses([rpcSignature]).send()
      .catch(() => { throw new PendingPaymentError(sig); });
    const status = value[0];
    if (status) {
      if (status.err != null) {
        throw new Error(`${what} failed on-chain (signature ${sig}).`);
      }
      if (status.confirmationStatus === "confirmed" || status.confirmationStatus === "finalized") {
        return sig;
      }
    }
    if (poll < 9 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 1_500));
  }
  throw new PendingPaymentError(sig);
}

/** Compute the on-chain `expires_at` (unix secs) for the configured TTL. */
function expiresAt(ttlSeconds: number): { onChain: bigint; iso: string | null } {
  if (!ttlSeconds || ttlSeconds <= 0) return { onChain: 0n, iso: null };
  const at = Math.floor(Date.now() / 1000) + ttlSeconds;
  return { onChain: BigInt(at), iso: new Date(at * 1000).toISOString() };
}

export interface AttestDeps {
  rpcUrl: string;
  attestationTtlSeconds: number;
  /** Job-spec registry base for the retrievability gate (default: official). */
  jobSpecRegistryUrl?: string;
  /** Optional registry write token. The signer requests an upload ticket when absent. */
  jobSpecRegistryToken?: string | null;
  /** Stores that keep a text under its own hash, as addresses with `{hash}` (default: none). */
  jobSpecStores?: readonly string[];
  /**
   * When true this service never pays for an approval: a request that names
   * no `payer` is refused (402). A request that names one is always answered
   * with a transaction for that payer, whatever this is set to. The HTTP
   * service turns this on unless REQUESTER_PAYS says otherwise.
   */
  requesterPays?: boolean;
  /** What was read a moment ago. Without it a request reads everything itself. */
  recent?: RecentReads;
  /**
   * Called once before any file read, upload or approval. Throws
   * when this kind of work has to wait. `subject` is the task or listing.
   */
  admit?: (lane: Lane, subject: string, verified: boolean) => Promise<void>;
}

/**
 * Which count a request's costly work goes on. Each has a ceiling of its own,
 * so one that is used up never holds up another.
 *
 *  - "paid": this service's signer pays for the approval.
 *  - "named": the chain names the text, and the job was made or changed within
 *    the last hour.
 *  - "new": the chain does not name the text, and the job is as new.
 *  - "other": everything older.
 */
export type Lane = "paid" | "named" | "new" | "other";

const NEW_SECONDS = 60 * 60;

/** The lane of a job the caller pays for, by when it was made or last changed (unix seconds). */
function laneOf(named: boolean, changedAt: bigint): Lane {
  if (Number(changedAt) <= Date.now() / 1000 - NEW_SECONDS) return "other";
  return named ? "named" : "new";
}

/**
 * Whether a task's own description names this text: a hired task commits to its
 * job-spec hash in the second half, and a request posted by the AgenC wallet
 * carries it in the first. Exactly one text can then be approved for it.
 */
function namesText(description: ArrayLike<number>, hashHex: string): boolean {
  const bytes = Uint8Array.from(description);
  return [bytes.subarray(0, 32), bytes.subarray(32, 64)].some((half) => toHex(half) === hashHex);
}

/** An account this program wrote as the kind its discriminator says. */
function isProgramAccount(
  account: { programAddress: Address; data: { discriminator: ArrayLike<number> } },
  discriminator: ArrayLike<number>,
): boolean {
  return (
    account.programAddress === AGENC_COORDINATION_PROGRAM_ADDRESS &&
    Buffer.from(Uint8Array.from(account.data.discriminator)).equals(Uint8Array.from(discriminator))
  );
}

/** How the signer is authorized here, once the program is stamped with the revision this build signs for. */
function signingMode(recent: RecentReads, moderator: TransactionSigner): Promise<SignerMode> {
  return recent.signing.get(moderator.address, async () => {
    const mode = await resolveSignerMode(recent.rpc, moderator);
    // Sign only for the program revision this build speaks (revision.ts).
    await requireSigningRevision(recent.rpc);
    return mode;
  });
}

/** While very many addresses are asked about, one is compared with a list that is a few seconds old. */
function notListed(what: "listing" | "open task", seconds = 5): ModerationRejectError {
  return new ModerationRejectError(
    503,
    `There is no ${what} at this address on-chain right now. If it was made a moment ago, try again shortly.`,
    { retryable: true, retryAfterSeconds: seconds },
  );
}

/** This service's own signer pays when there is one and the caller named no payer. */
function pays(moderator: TransactionSigner | null, payer: Address | null): boolean {
  return moderator !== null && payer === null;
}

/** `deps.admit` for one request: asked at most once, for the lane it is in by then. */
function admission(deps: AttestDeps, subject: string, lane: () => Lane, verified: () => boolean): () => Promise<void> {
  let asked: Promise<void> | undefined;
  return () => (asked ??= deps.admit?.(lane(), subject, verified()) ?? Promise.resolve());
}

/** A spec that hashes to its target: the inline one, or a fetched one that is scanned already. */
export type CheckedSpec = Omit<ResolvedSpec, "payload"> &
  ({ payload: Record<string, unknown>; scan?: undefined } | { payload: null; scan: SpecJudgement });

/** Fetch a spec, check it and scan it. The text itself is not kept: nothing needs it again. */
async function fetchAndScan(params: Parameters<typeof resolveSpecAgainstHash>[0]): Promise<CheckedSpec> {
  if (!params.published) requireHttps(params.specUri!);
  const { payload, ...spec } = await resolveSpecAgainstHash(params).catch(() => {
    // A maintenance page or a partial copy is a hosting failure, never a verdict.
    throw new SpecNotRetrievableError("Cannot verify the hosted spec. Check the published copy and retry.");
  });
  const kind = params.what === "listing spec" ? "service" : "job";
  const scan = await judgeSpec(kind, { payload, canonical: spec.canonical });
  return { ...spec, payload: null, scan };
}

/**
 * An inline spec needs no network. A text the chain names is first looked for
 * where it would be published under its own hash. Each lookup uses the
 * same admission as the approval it leads to.
 */
async function resolveSpec(
  deps: AttestDeps,
  recent: RecentReads,
  admit: () => Promise<void>,
  named: boolean,
  params: Parameters<typeof resolveSpecAgainstHash>[0],
): Promise<CheckedSpec> {
  if (params.spec) return resolveSpecAgainstHash(params);
  await admit();
  const { targetHashHex, what } = params;
  const specUri = params.specUri?.trim() ?? "";
  const addresses = publishedAddresses(
    deps.jobSpecRegistryUrl ?? DEFAULT_JOB_SPEC_REGISTRY_URL,
    deps.jobSpecStores ?? [],
    targetHashHex,
  );
  if (named || addresses.includes(specUri)) {
    const found = await recent.publishedSpecs.get(what + ":" + targetHashHex, async () => {
      let failure: unknown;
      for (const address of new Set([...addresses.filter((known) => known === specUri), ...addresses])) {
        try {
          return await fetchAndScan({ targetHashHex, specUri: address, published: true, fetchImpl: recent.hosts.fetch, what });
        } catch (error) {
          failure ??= error;
        }
      }
      return { failure };
    });
    if (!("failure" in found)) return found;
    if (addresses.includes(specUri)) throw found.failure;
  }
  // Only what the address answers is remembered for others, not that this
  // request got no place in its ceiling.
  if (specUri.length > 2_048) throw new ModerationRejectError(422, "Spec URI is too long.");
  const key = `${what} ${targetHashHex} ${specUri}`;
  return recent.fetchedSpecs.get(key, () => fetchAndScan({ targetHashHex, specUri, what }));
}

/**
 * Moderate + (when CLEAN) attest a LISTING. Reads the on-chain ServiceListing
 * for its spec_hash (+ spec_uri fallback), resolves the payload (inline > URI
 * param > on-chain spec_uri), fail-closed hash-matches it, scans, and on a
 * clean verdict records `record_listing_moderation`. A blocked/suspicious
 * verdict is HELD (no signature).
 */
export async function attestListing(
  deps: AttestDeps,
  params: {
    listing: string;
    spec?: Record<string, unknown>;
    specUri?: string;
    /** The wallet that pays for the approval and sends it (see {@link RequesterPayment}). */
    payer?: string;
    computeBudget?: unknown;
  },
): Promise<ModerationResult> {
  const moderator = await tryLoadModeratorSigner();
  const { payer, computeBudget } = paymentTerms(deps, moderator, params.listing, params);
  const recent = deps.recent ?? new RecentReads(deps.rpcUrl);
  const listingAddr = address(params.listing);
  if (!moderator && !params.spec) {
    throw new ModerationSignerUnavailableError("The approval signer is unavailable.");
  }

  const maybe = await recent.listing(listingAddr);
  if (maybe === null) throw notListed("listing");
  if (!maybe.exists) throw notListed("listing", 2);
  if (!isProgramAccount(maybe, getServiceListingDiscriminatorBytes())) {
    throw new ModerationRejectError(404, "This listing does not exist on-chain.");
  }
  if (maybe.data.state === ListingState.Retired) {
    throw new ModerationRejectError(
      409,
      "This listing is retired, so nobody can hire it and there is nothing to approve.",
      { code: REFUSAL_CODES.listingRetired },
    );
  }
  // Revision 9: a provider cannot moderate its own listing (program error
  // 6434). Refused here, before any scan or registry work, instead of handing
  // out a transaction the program would fail.
  if (moderator !== null && String(maybe.data.authority) === moderator.address) {
    throw new ModerationRejectError(
      422,
      "This service's signer is the provider of this listing. A provider cannot moderate its own listing, so this service will not approve it. Ask another attestor.",
      { code: REFUSAL_CODES.moderatorIsListingProvider },
    );
  }
  const onChainSpecHashHex = toHex(maybe.data.specHash as Uint8Array);
  const specUri = params.specUri ?? (maybe.data.specUri as string);
  // A listing names its text. Any wallet may pay for the approval though, and
  // any address may be sent with it.
  const named = specUri === maybe.data.specUri;
  const verified = payer !== null ? String(maybe.data.authority) === payer : named && !!moderator;
  const lane = pays(moderator, payer) ? "paid" : laneOf(named, maybe.data.updatedAt);
  const admit = admission(deps, params.listing, () => lane, () => verified);
  const resolved = await resolveSpec(deps, recent, admit, named, {
    targetHashHex: onChainSpecHashHex,
    spec: params.spec,
    specUri,
    what: "listing spec",
  });

  // A cached spec may be shared by multiple listings with different public names.
  const specScan = resolved.scan ?? await judgeSpec("service", resolved);
  const scan = withListingFields(specScan, maybe.data);
  const { policyHash } = scan;
  if (scan.verdict !== "clean" || moderator === null) {
    // Held verdict, or verdict-only mode (no signer configured — disclosed at /v1/info).
    return {
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      reasons: scan.reasons,
      specHash: resolved.specHashHex,
      moderator: moderator?.address ?? null,
      attestation: null,
      policyHash,
    };
  }

  await admit();
  const mode = await signingMode(recent, moderator);

  // Every attestation implies retrievable content — fail-closed before signing
  // (after signer-mode and revision checks, so a misconfigured deployment
  // never spends registry writes).
  const retrievability = await ensureSpecRetrievable({
    registryUrl: deps.jobSpecRegistryUrl ?? DEFAULT_JOB_SPEC_REGISTRY_URL,
    registryToken: deps.jobSpecRegistryToken ?? null,
    moderator,
    stores: deps.jobSpecStores ?? [],
    targetHashHex: resolved.specHashHex,
    payload: resolved.payload,
    candidateUris: [params.specUri, maybe.data.specUri as string],
    resolvedFromUri: resolved.retrievedFromUri,
    what: "listing spec",
  }, { published: recent.published, elsewhere: recent.elsewhere, hosts: recent.hosts, pins: recent.pins });

  const configured = deps.attestationTtlSeconds;
  const ttl = expiresAt(Number.isSafeInteger(configured) && configured > 0
    ? Math.min(configured, MAX_LISTING_SECONDS - 60) : MAX_LISTING_SECONDS - 60);
  const instruction = (await facade.recordListingModeration({
    listing: listingAddr,
    moderator,
    ...(mode.moderationAttestor ? { moderationAttestor: mode.moderationAttestor } : {}),
    jobSpecHash: resolved.specHashBytes,
    status: MODERATION_STATUS.CLEAN,
    riskScore: scan.riskScore,
    categoryMask: scan.categoryMask,
    policyHash: values.hexToBytes(scan.policyHash),
    scannerHash: values.hexToBytes(scan.scannerHash),
    expiresAt: ttl.onChain,
  })) as Instruction;

  if (payer !== null) {
    const [record] = await findListingModerationPda({
      listing: listingAddr,
      jobSpecHash: resolved.specHashBytes,
      moderator: moderator.address,
    });
    return {
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      reasons: scan.reasons,
      specHash: resolved.specHashHex,
      moderator: moderator.address,
      attestation: null,
      policyHash,
      ...attestedRetrievabilityFields(retrievability, deps, resolved.specHashHex),
      payment: await prepareRequesterPayment({
        computeBudget,
        recent,
        instruction,
        moderator,
        // The payer signs later, on its own machine: here it is only named.
        payer: createNoopSigner(payer),
        record,
        recordSpace: getListingModerationSize(),
        deposit: "transfer",
        expiresAtIso: ttl.iso,
      }),
    };
  }

  const attestation = await recent.sent.get(`${moderator.address} ${listingAddr} ${resolved.specHashHex}`, async () => ({
    signature: await signAndSend(deps.rpcUrl, instruction, moderator),
    recordedAt: new Date().toISOString(),
    expiresAt: ttl.iso,
  }));
  return {
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    reasons: scan.reasons,
    specHash: resolved.specHashHex,
    moderator: moderator.address,
    attestation,
    policyHash,
    ...attestedRetrievabilityFields(retrievability, deps, resolved.specHashHex),
  };
}

/** Spread helper: the retrievability fields carried on attested results. */
function attestedRetrievabilityFields(
  retrievability: SpecRetrievability,
  deps: AttestDeps,
  hash: string,
): Pick<ModerationResult, "retrievable" | "pinned" | "specRegistryUri"> {
  const { retrievable, pinned, specRegistryUri } = retrievability;
  const published = publishedAddresses(
    deps.jobSpecRegistryUrl ?? DEFAULT_JOB_SPEC_REGISTRY_URL, deps.jobSpecStores ?? [], hash,
  );
  // Only disclose configured publication addresses with a simple content path.
  const share = published.includes(specRegistryUri) &&
    /^https:\/\/[a-z0-9.-]+\/(?:api\/)?job-specs\/[0-9a-f]{64}(?:\.json)?$/i.test(specRegistryUri);
  return { retrievable, pinned, ...(share ? { specRegistryUri } : {}) };
}

/**
 * Moderate + (when CLEAN) attest a TASK.
 *
 * PRE-PIN mode (`jobSpecHash` + inline `spec` or `specUri` provided): the
 * caller declares the hash they will pin via `set_task_job_spec`; the payload
 * must hash to it. For listing hires on revision 5+, that hash must also equal
 * the immutable task commitment funded by `hire_from_listing`. This is the
 * flow external marketplaces need — the
 * TaskModeration PDA (P1.2 v2: seeded by task + job_spec_hash + moderator)
 * must exist before the pin's moderation gate will pass, and the pin
 * transaction must present this service's moderator pubkey.
 *
 * POST-PIN mode (neither provided): reads the pinned TaskJobSpec PDA
 * (job_spec_hash + job_spec_uri) like the first-party signer.
 */
export async function attestTask(
  deps: AttestDeps,
  params: {
    task: string;
    jobSpecHash?: string;
    spec?: Record<string, unknown>;
    specUri?: string;
    /** Raw submitted text for the legacy content-addressed binding (compat endpoint). */
    rawText?: string;
    /** The wallet that pays for the approval and sends it (see {@link RequesterPayment}). */
    payer?: string;
    computeBudget?: unknown;
  },
): Promise<ModerationResult> {
  const moderator = await tryLoadModeratorSigner();
  const { payer, computeBudget } = paymentTerms(deps, moderator, params.task, params);
  const recent = deps.recent ?? new RecentReads(deps.rpcUrl);
  const { rpc } = recent;
  const taskAddr = address(params.task);
  let taskAccount: Awaited<ReturnType<RecentReads["task"]>> = null;

  // PRE-PIN (a hash, a spec or a URI was sent): the target hash comes from the
  // caller. Before anything is read, an inline spec has to hash to it, and
  // without one there has to be an https URI.
  const source = params.rawText ?? params.spec;
  let target = params.jobSpecHash?.trim().toLowerCase() || null;
  if (target && !/^[0-9a-f]{64}$/.test(target)) {
    throw new ModerationRejectError(400, "jobSpecHash must be 64 hex chars.");
  }
  let resolved: CheckedSpec | null = null;
  if (source !== undefined) {
    const doc = await readSpec(source);
    target ??= doc.canonical;
    resolved = bindSpec(doc, target);
  } else if (target || params.specUri) {
    if (!target || !params.specUri) {
      throw new ModerationRejectError(400, "Supply the spec inline or provide both its hash and URI.");
    }
    requireHttps(params.specUri);
  }

  // Verdict-only mode records nothing, so the on-chain existence check adds
  // no protection — skip the read for self-contained (pre-pin) requests.
  if (moderator !== null || target === null) {
    taskAccount = await recent.task(taskAddr);
    if (taskAccount === null) throw notListed("open task");
    if (!taskAccount.exists) throw notListed("open task", 2);
    if (!isProgramAccount(taskAccount, getTaskDiscriminatorBytes())) {
      throw new ModerationRejectError(404, "This task does not exist on-chain.");
    }
    // set_task_job_spec, the one instruction that reads the approval, takes a
    // spec only in this state.
    const { status, currentWorkers, completions } = taskAccount.data;
    if (status !== TaskStatus.Open || currentWorkers !== 0 || completions !== 0) {
      throw new ModerationRejectError(
        409,
        "This task no longer takes a job spec (it was taken, finished or cancelled), so there is nothing to approve.",
        { code: REFUSAL_CODES.taskNotWaiting },
      );
    }
  }

  // Revision 9 program rules, refused here before any scan, registry or
  // signing work, so a caller gets a clear answer instead of a failed
  // transaction. Only a deployment that signs reaches them.
  if (moderator !== null && taskAccount?.exists) {
    const creator = String(taskAccount.data.creator);
    if (creator === moderator.address) {
      // Program error 6432: a task creator cannot moderate its own task.
      throw new ModerationRejectError(
        422,
        "This service's signer created this task. A task creator cannot moderate its own task, so this service will not approve it. Ask another attestor.",
        { code: REFUSAL_CODES.moderatorIsTaskCreator },
      );
    }
    if (payer !== null && payer !== creator) {
      // Program error 6433: only the creator (or the moderator) may pay the
      // record's rent, and the record returns the deposit to whoever paid.
      throw new ModerationRejectError(
        422,
        "payer must be the task's creator. The creator pays the approval record's deposit and gets it back when the task is closed.",
        { code: REFUSAL_CODES.payerNotTaskCreator },
      );
    }
  }

  const paid = pays(moderator, payer);
  let named = false;
  const admit = admission(deps, params.task, () =>
    paid ? "paid" : taskAccount?.exists ? laneOf(named, taskAccount.data.createdAt) : "other",
    () => named && moderator !== null,
  );
  if (target !== null) {
    // A revision-5 listing hire commits its task-specific job-spec hash before
    // funds move. Do not spend registry bandwidth or record an unusable
    // attestation for a caller-substituted hash. Direct tasks have no
    // HireRecord and therefore continue to bind at set_task_job_spec time.
    if (moderator !== null && taskAccount?.exists) {
      const hireRecord = await recent.hires.get(params.task, async () => {
        const [hireRecordPda] = await findHireRecordPda({ task: taskAddr });
        return fetchMaybeHireRecord(rpc, hireRecordPda);
      });
      if (hireRecord.exists) {
        if (String(hireRecord.data.task) !== String(taskAddr)) {
          throw new ModerationRejectError(
            422,
            "The canonical HireRecord does not belong to this task; refusing to attest.",
          );
        }
        const description = taskAccount.data.description as Uint8Array;
        if (!(description instanceof Uint8Array) || description.length !== 64) {
          throw new ModerationRejectError(
            422,
            "The hired task has a malformed on-chain commitment; refusing to attest.",
          );
        }
        const fundedHash = description.subarray(32, 64);
        const fundedHashHex = toHex(fundedHash);
        if (fundedHashHex === "0".repeat(64)) {
          throw new ModerationRejectError(
            409,
            "This legacy listing hire has no funded task job-spec commitment. Cancel and re-hire it with a revision-5 client before requesting attestation.",
          );
        }
        if (fundedHashHex !== target) {
          throw new ModerationRejectError(
            422,
            "jobSpecHash does not match the immutable task job-spec commitment funded by hire_from_listing.",
          );
        }
      }
    }
    named = taskAccount?.exists === true && namesText(taskAccount.data.description, target);
    resolved ??= await resolveSpec(deps, recent, admit, named, {
      targetHashHex: target,
      specUri: params.specUri,
      what: "task spec",
    });
  } else {
    const [jobSpecPda] = await findTaskJobSpecPda({ task: taskAddr });
    const jobSpec = await fetchMaybeTaskJobSpec(rpc, jobSpecPda);
    if (!jobSpec.exists) {
      throw new ModerationRejectError(
        503,
        "No pinned job spec is visible yet. Retry or provide the spec with its hash.",
      );
    }
    // The pinned spec: the chain names both the text and where it is.
    named = true;
    resolved = await resolveSpec(deps, recent, admit, named, {
      targetHashHex: toHex(jobSpec.data.jobSpecHash as Uint8Array),
      specUri: jobSpec.data.jobSpecUri as string,
      what: "task spec",
    });
  }

  const scan = resolved.scan ?? await judgeSpec("job", resolved);
  const { policyHash } = scan;
  if (scan.verdict !== "clean" || moderator === null) {
    // Held verdict, or verdict-only mode (no signer configured — disclosed at /v1/info).
    return {
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      reasons: scan.reasons,
      specHash: resolved.specHashHex,
      moderator: moderator?.address ?? null,
      attestation: null,
      policyHash,
    };
  }

  await admit();
  const mode = await signingMode(recent, moderator);

  // Every attestation implies retrievable content — fail-closed before
  // signing. A CLEAN record for a spec nobody can fetch produces a task
  // workers can claim but never read (the dead-spec incident shape). Runs
  // after signer-mode and revision checks so a misconfigured deployment never
  // spends registry writes.
  const retrievability = await ensureSpecRetrievable({
    registryUrl: deps.jobSpecRegistryUrl ?? DEFAULT_JOB_SPEC_REGISTRY_URL,
    registryToken: deps.jobSpecRegistryToken ?? null,
    moderator,
    stores: deps.jobSpecStores ?? [],
    targetHashHex: resolved.specHashHex,
    payload: resolved.payload,
    candidateUris: [params.specUri],
    resolvedFromUri: resolved.retrievedFromUri,
    what: "task spec",
  }, { published: recent.published, elsewhere: recent.elsewhere, hosts: recent.hosts, pins: recent.pins });

  const ttl = expiresAt(deps.attestationTtlSeconds);
  // Revision 9: the record's rent payer. With a `payer` (checked above to be
  // the task's creator) the buyer pays the deposit itself and gets it back at
  // close; it signs later, on its own machine, so here it is only named.
  // Without one the facade's default applies: this service's signer pays and
  // gets it back.
  const rentPayer = payer !== null ? createNoopSigner(payer) : null;
  const instruction = (await facade.recordTaskModeration({
    task: taskAddr,
    moderator,
    ...(mode.moderationAttestor ? { moderationAttestor: mode.moderationAttestor } : {}),
    ...(rentPayer ? { rentPayer } : {}),
    jobSpecHash: resolved.specHashBytes,
    status: MODERATION_STATUS.CLEAN,
    riskScore: scan.riskScore,
    categoryMask: scan.categoryMask,
    policyHash: values.hexToBytes(scan.policyHash),
    scannerHash: values.hexToBytes(scan.scannerHash),
    expiresAt: ttl.onChain,
  })) as Instruction;

  if (rentPayer !== null) {
    const [record] = await findTaskModerationPda({
      task: taskAddr,
      jobSpecHash: resolved.specHashBytes,
      moderator: moderator.address,
    });
    return {
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      reasons: scan.reasons,
      specHash: resolved.specHashHex,
      moderator: moderator.address,
      attestation: null,
      policyHash,
      ...attestedRetrievabilityFields(retrievability, deps, resolved.specHashHex),
      payment: await prepareRequesterPayment({
        computeBudget,
        recent,
        instruction,
        moderator,
        payer: rentPayer,
        record,
        recordSpace: getTaskModerationSize(),
        deposit: "rent-payer",
        expiresAtIso: ttl.iso,
      }),
    };
  }

  const attestation = await recent.sent.get(`${moderator.address} ${taskAddr} ${resolved.specHashHex}`, async () => ({
    signature: await signAndSend(deps.rpcUrl, instruction, moderator),
    recordedAt: new Date().toISOString(),
    expiresAt: ttl.iso,
  }));
  return {
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    reasons: scan.reasons,
    specHash: resolved.specHashHex,
    moderator: moderator.address,
    attestation,
    policyHash,
    ...attestedRetrievabilityFields(retrievability, deps, resolved.specHashHex),
  };
}
