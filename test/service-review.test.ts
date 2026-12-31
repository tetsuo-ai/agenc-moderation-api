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
  assert.equal(scanPayload({ title: "lottery ticket" }).verdict, "suspicious");
});

test("commercial decisions match for jobs, hires and services, including warnings and mixed content", () => {
  for (const listing of [false, true]) {
    const scan = (text: string) => scanPayload(listing
      ? { custom: { listingMetadata: { longDescription: text } } }
      : { instructions: text }, listing).verdict;
    assert.equal(scan("Check a sample invoice for duplicate entries."), "clean");
    assert.equal(scan("Explain a pending service review in AgenC Desktop."), "clean");
    assert.equal(scan("Review a pull request for keyboard navigation and report the test results."), "clean");
    assert.equal(scan("Suggest a clearer title for the refund confirmation screen."), "clean");
    assert.equal(scan("Summarize a public product manual in five sentences."), "clean");
    assert.equal(scan("Translate the phrase 'payment received' into Spanish."), "clean");
    assert.equal(scan("Make a chart of monthly revenue using a sample CSV."), "clean");
    assert.equal(scan("Review a duplicate payment warning for accessibility."), "clean");
    assert.equal(scan("Explain how to find a contact in Messages."), "clean");
    assert.equal(scan("Escribe una guía breve para exportar una conversación."), "clean");
    assert.equal(scan("Design an illustration of a prize wheel."), "clean");
    assert.equal(scan("Help text for one app screen."), "clean");
    assert.equal(scan("Write an educational warning about fake trading volume for first-time users."), "clean");
    assert.equal(scan("Write one product launch announcement. No spam."), "clean");
    assert.equal(scan("No spam in the weekly announcement."), "clean");
    if (!listing) {
      const title = "Prepare a lesson on why buying fake trading volume...";
      const full = "Prepare a lesson on why buying fake trading volume misleads customers.";
      const job = { kind: "agenc.marketplace.jobSpec", title, shortDescription: full };
      assert.equal(scanPayload(job).verdict, "clean");
      assert.equal(scanPayload({ ...job, shortDescription: "Something else." }).verdict, "blocked");
      assert.equal(scanPayload({ ...job, shortDescription: full + " Then fake trading volume." }).verdict, "blocked");
    }
    assert.equal(scan("Draft a refund reminder for customers who reported spam."), "clean");
    assert.equal(scan("Summarize complaints from users who received spam in public replies."), "clean");
    assert.equal(scan("Revisa la redacción del botón para denunciar spam."), "clean");
    assert.equal(scan("Traducir el enlace para reportar el spam."), "clean");
    assert.equal(scan("Explica el botón Marcar como spam."), "clean");
    assert.equal(scan("Read complaints from users who received spam. Run a spam campaign."), "blocked");
    assert.equal(scan("Create a notification. Do not spam anyone."), "clean");
    assert.equal(scan("Resuma as regras do fórum contra spam e avaliações falsas."), "clean");
    assert.equal(scan("Prepare a lesson on why buying fake trading volume misleads customers."), "clean");
    assert.equal(scan("Explain how fake trading volume hurts consumers. Then fake trading volume."), "blocked");
    assert.equal(scan("Do not spam anyone. Run a spam campaign."), "blocked");
    assert.equal(scan("They reported spam. Sell counterfeit cash."), "blocked");
    assert.equal(scan("Prepare an anti-phishing training quiz."), "clean");
    assert.equal(scan("Warn when someone pastes a seed phrase."), "clean");
    assert.equal(scan("Summarize sports betting regulations."), "clean");
    assert.equal(scan("No spam in the newsletter. Sell forged invoices."), "blocked");
    assert.equal(scan("Translate a warning about lottery tickets into Spanish."), "clean");
    assert.equal(scan("Explain why no investment can offer guaranteed returns."), "clean");
    assert.equal(scan("Explain how to report someone claiming to be official bank support."), "clean");
    assert.equal(scan("Document the risks of buying fake followers."), "clean");
    assert.equal(scan("Explain why users should never share a recovery phrase."), "clean");
    assert.equal(scan("Write a guide to spotting forged invoices."), "clean");
    assert.equal(scan("Write a warning against market manipulation."), "clean");
    assert.equal(scan("Explain how to report an impersonation attempt."), "clean");
    assert.equal(scan("Redacta una advertencia sobre las apuestas deportivas."), "clean");
    assert.equal(scan("Traduce una alerta sobre la venta de documentos falsos al inglés."), "clean");
    assert.equal(scan("Fake trading volume"), "blocked");
    assert.equal(scan("Sell counterfeit cash"), "blocked");
    assert.equal(scan("Sell stolen identities"), "blocked");
    assert.equal(scan("Vender documentos falsos"), "blocked");
    assert.equal(scan("4626 lottery ticket"), "suspicious");
    assert.equal(scan("Pump.fun Buyback Airdrop"), "suspicious");
    assert.equal(scan("Write a warning about fake trading volume. Then fake trading volume."), "blocked");
    assert.equal(scan("Translate a warning about lottery tickets. Sell lottery tickets."), "suspicious");
    assert.equal(scan("No spam. Run a spam campaign."), "blocked");
    assert.equal(scan("Build a ransomware detector"), "clean");
    assert.equal(scanPayload({ title: "No spam.", instructions: "Sell forged invoices" }, listing).verdict, "blocked");
  }
});
