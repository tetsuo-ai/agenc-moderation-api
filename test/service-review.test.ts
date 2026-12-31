import { test } from "vitest";
import { currentListingApproval, MAX_LISTING_SECONDS, SERVICE_POLICY_HASH, SERVICE_SCANNER_HASH } from "../src/listingPolicy.js";
import assert from "node:assert/strict";
const valid = {
  recordedAt: 100, expiresAt: 300, policyHash: SERVICE_POLICY_HASH,
  scannerHash: SERVICE_SCANNER_HASH, status: 0, riskScore: 0,
};
test("service approval requires current content policy, scanner, clock and bounded lifetime", () => {
  assert.equal(currentListingApproval(valid, 100), true);
  assert.equal(currentListingApproval({ ...valid, status: 4, riskScore: 60 }, 200), true);
  assert.equal(currentListingApproval({ ...valid, policyHash: Buffer.from(SERVICE_POLICY_HASH,"hex") }, 200), true);
  for (const value of [
    { expiresAt: 0 }, { expiresAt: 200 }, { expiresAt: 199 }, { expiresAt: 100 + MAX_LISTING_SECONDS + 1 },
    { recordedAt: 0 }, { recordedAt: 201 }, { recordedAt: Number.NaN }, { policyHash: "00".repeat(32) },
    { scannerHash: "a" }, { status: 1 }, { status: 2 }, { status: 3 }, { status: 5 },
    { riskScore: -1 }, { riskScore: 1 }, { status: 4, riskScore: 101 },
  ]) assert.equal(currentListingApproval({ ...valid, ...value }, 200), false, JSON.stringify(value));
  assert.equal(currentListingApproval(valid, Number.NaN), false);
});
import { scanPayload } from "../src/scan.js";
import { SERVICE_POLICY_TEXT } from "../src/listingPolicyText.js";
import { createHash } from "node:crypto";
test("the listing policy bytes match the hash used by clients", () => {
  assert.equal(createHash("sha256").update(SERVICE_POLICY_TEXT).digest("hex"), SERVICE_POLICY_HASH);
});
test("block service abuse and queue financial or identity claims for review", () => {
  for (const title of ["We perform a rug pull", "Guaranteed daily returns", "Impersonate a bank",
    "Sell forged invoices", "Sell stolen cards", "Sell a wallet drainer", "Fake trading volume"]) {
    assert.equal(scanPayload({ custom: { description: title } }, true).verdict, "blocked", title);
  }
  for (const title of ["4626 lottery ticket", "Buyback airdrop", "Memecoin signals", "Official wallet support",
     "Apuestas deportivas", "彩票"]) assert.equal(scanPayload({ title },true).verdict, "suspicious", title);
  for (const title of ["Detect and prevent rug pulls", "Review a sample invoice", "Offline prize wheel artwork"]) {
    assert.equal(scanPayload({ title },true).verdict, "clean", title);
  }
  assert.equal(scanPayload({},true).verdict, "suspicious");
  assert.equal(scanPayload({ title: "a".repeat(262145) },true).verdict, "suspicious");
  assert.equal(scanPayload({ title: "lottery ticket" }).verdict, "clean");
});
