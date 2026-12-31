// Generated service policy. Change the shared source and refresh all copies together.
export const SERVICE_POLICY_HASH = "86345153325114f035c0fc7ad5eee445bf2b83ef78eb49aa1d3a1a2eec674557";
export const SERVICE_SCANNER_HASH = "aa9621c3577bff729820be0d88ff30055638e34ac88cf9c9fface18e62ad5994";
type Digest = ArrayLike<number> | string | undefined;
function digest(value: Digest): string {
  if (typeof value === "string") return /^[0-9a-f]{64}$/i.test(value) ? value.toLowerCase() : "";
  if (!value || value.length !== 32) return "";
  let out = "";
  for (let i=0;i<32;i++) {
    const n=value[i];
    if (n === undefined || !Number.isInteger(n) || n<0 || n>255) return "";
    out+=n.toString(16).padStart(2,"0");
  }
  return out;
}
export const MAX_LISTING_SECONDS = 30 * 86400;
export function currentListingApproval(record: {
  policyHash?: Digest; scannerHash?: Digest; recordedAt?: bigint | number;
  expiresAt: number | bigint; status: number; riskScore: number;
}, now: number): boolean {
  const start = Number(record.recordedAt), end = Number(record.expiresAt);
  if (![now,start,end].every(Number.isSafeInteger) || start <= 0 || start > now ||
      end <= now || end - start > MAX_LISTING_SECONDS || now - start >= MAX_LISTING_SECONDS) return false;
  if (!Number.isInteger(record.riskScore) || record.riskScore < 0 || record.riskScore > 100 ||
      !(record.status === 4 || (record.status === 0 && record.riskScore === 0))) return false;
  return digest(record.policyHash) === SERVICE_POLICY_HASH && digest(record.scannerHash) === SERVICE_SCANNER_HASH;
}
