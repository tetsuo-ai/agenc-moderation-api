// Generated service policy. Change the shared source and refresh all copies together.
export const SERVICE_POLICY_HASH = "d28e98062bad1400c93a659bf9d9591a5762dd50eaeb103852e22f93d31963b4";
export const SERVICE_SCANNER_HASH = "7d4278cbdb598a59221c41d1b995c5f09fe1ea11ac2632f87f2b0dd9366df33f";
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
