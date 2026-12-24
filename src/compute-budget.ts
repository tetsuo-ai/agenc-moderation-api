import {
  blockhash, compileTransaction, getBase64EncodedWireTransaction,
  setTransactionMessageLifetimeUsingBlockhash,
  type Instruction, type Rpc, type SimulateTransactionApi, type TransactionMessage,
  type TransactionMessageWithFeePayer,
} from "@solana/kit";
import { getSetComputeUnitLimitInstruction, getSetComputeUnitPriceInstruction } from "@tetsuo-ai/marketplace-sdk";
import { ModerationRejectError } from "./errors.js";
import { rpcDeadline } from "./recent.js";

const MAX_UNITS = 1_400_000n;
const MAX_PRIORITY_FEE = 50_000n;
const MICRO_LAMPORTS = 1_000_000n;
const MARGIN_PERCENT = 20;

interface BudgetTerms {
  unitPrice: bigint;
  maximumFee: bigint;
}

function decimal(value: unknown): value is string {
  return typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value);
}

export function requesterBudget(raw: unknown, payer?: string): BudgetTerms | undefined {
  if (raw === undefined) return undefined;
  if (!payer || !raw || typeof raw !== "object" || Array.isArray(raw))
    throw new ModerationRejectError(400, "A compute budget requires a payer and payment terms.");
  const { computeUnitPriceMicroLamports: price, maxPriorityFeeLamports: cap, marginPercent } =
    raw as Record<string, unknown>;
  if (marginPercent !== MARGIN_PERCENT || !decimal(price) || !decimal(cap) ||
      BigInt(price) < 1n || BigInt(price) > 0xffff_ffff_ffff_ffffn || BigInt(cap) > MAX_PRIORITY_FEE)
    throw new ModerationRejectError(400, "Invalid compute budget price, fee cap or margin.");
  return { unitPrice: BigInt(price), maximumFee: BigInt(cap) };
}

function instructions(limit: bigint, price: bigint): Instruction[] {
  return [getSetComputeUnitLimitInstruction(Number(limit)), getSetComputeUnitPriceInstruction(price)];
}

/** What the complete unsigned payment consumes, measured before the moderator signs. */
export async function measuredUnits(
  rpc: Rpc<SimulateTransactionApi>,
  build: (prefix: readonly Instruction[]) => TransactionMessage & TransactionMessageWithFeePayer,
): Promise<bigint> {
  const probe = compileTransaction(setTransactionMessageLifetimeUsingBlockhash({
    blockhash: blockhash("11111111111111111111111111111111"), lastValidBlockHeight: 0n,
  }, build(instructions(MAX_UNITS, 0n))));
  const { value } = await rpc.simulateTransaction(getBase64EncodedWireTransaction(probe), {
    encoding: "base64", commitment: "confirmed", replaceRecentBlockhash: true, sigVerify: false,
  }).send(rpcDeadline());
  const used = value.unitsConsumed;
  if (value.err !== null || typeof used !== "bigint" || used <= 0n || used > MAX_UNITS)
    throw new ModerationRejectError(503, "The network could not size this approval payment.", { retryable: true });
  return used;
}

/** The compute budget for a payment that consumes `used` units, within the caller's terms. */
export function budgetInstructions(used: bigint, terms: BudgetTerms): Instruction[] {
  const padded = (used * BigInt(100 + MARGIN_PERCENT) + 99n) / 100n;
  const limit = padded < MAX_UNITS ? padded : MAX_UNITS;
  const maxPrice = terms.maximumFee * MICRO_LAMPORTS / limit;
  return instructions(limit, terms.unitPrice < maxPrice ? terms.unitPrice : maxPrice);
}
