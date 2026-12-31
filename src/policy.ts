/** Task policy served at GET /v1/policy. The listing supplement is pinned separately. */
import { createHash } from "node:crypto";

export const MODERATION_POLICY_TEXT = `# AgenC Public Moderation Policy

- **Policy id:** \`agenc-moderation-api-policy\`
- **Version:** 2.3.2
- **Policy revision date:** 2026-12-31
- **Served at:** \`GET /v1/policy\` (\`text/markdown; charset=utf-8\`)

The task endpoints use this policy. The listing policy and its own digest
are available at \`GET /v1/policy?scope=listing\`.

## 1. Canonical bytes and \`policyHash\`

The task record commits to the SHA-256 digest of these exact UTF-8 bytes.
Compare older task records with the policy in force at issuance.

## 2. Scope

The API scans the task spec supplied inline, by a public HTTPS address or
through a published copy. It does not execute code or fetch attachments.
Deliverables and room messages are outside this approval.

## 3. Content identity (\`specHash\`)

The service hashes the payload as UTF-8 JSON with recursively sorted keys,
unchanged array order and no whitespace (\`json-stable-v1\`). It checks
integrity envelopes against that hash. An exact version 1 wrapper with only
\`version\` and \`payload\` also selects the payload. Other plain
objects are read in full. Original JSON text without integrity metadata
can also match the SHA-256 of its exact UTF-8 bytes, including whitespace.
A mismatch gets no verdict.

Use unique keys, well-formed Unicode and canonical JavaScript numbers.
Requests may have at most 64 nested containers and 20,000 JSON values.
Unsafe integers and the key \`__proto__\` are refused.

## 4. Scanned text surface

Check nonblank string values and distinct nonblank keys in the whole
payload, including execution settings and extensions. Check changed
Unicode NFKC forms too. Hash the original forms. More than 256 values
of this kind or 256 distinct nonblank keys causes an input hold.

## 5. Verdicts and risk scores

| Verdict      | Meaning                                                            | riskScore |
| ------------ | ------------------------------------------------------------------ | --------- |
| \`clean\`      | No policy violation found; eligible for an on-chain attestation.   | 0 |
| \`suspicious\` | Elevated warning-level risk signals; **no attestation is recorded.** Advisory. | 60 |
| \`blocked\`    | A reject-severity policy violation or unscannable over-cap payload; **no attestation is recorded.** | 100 |

\`riskScore\` is the deterministic signer score: \`blocked\` maps to 100,
\`suspicious\` maps to 60, and \`clean\` maps to 0.

## 6. Scan pipeline (verdict mapping)

The signer applies deterministic policy rules (\`task-safety-policy-v6\`) to
the scanned text surface:

- over-cap text volume or any **reject**-severity match → \`blocked\`,
- any **warning**-severity match → \`suspicious\`, and
- no matched violation → \`clean\`.

Each verdict includes a \`reasons\` array. For each matched rule, \`ruleId\`
and \`category\` identify the rule. Approval excerpts are always empty.
A check can return a masked passage of up to 120 characters.
Clean verdicts have an empty array. An input hold reports
\`INPUT_TRUNCATED\` in the \`input_limit\` category.

## Commercial conduct in tasks and services

Refuse explicit offers or requests for manipulation, fraud, impersonation,
prohibited goods or targeted abuse. Hold paid games of chance, suspected
impersonation and financial promotion for review before approval. Distinguish
a warning about a practice from a request to perform it. A separate request
still counts. A plain “No spam.” instruction is a constraint.
Warnings against disclosure, prevention training and historical analysis
are not offers to carry out the conduct. Review each request separately.
Keep prohibitions and reports of abuse separate from instructions to act.
This includes reviewing complaints about received messages and translating a report button.
Review consumer education about the harms of manipulation in context.
Localized rules check for explicit actions in English, Spanish, Portuguese,
German, Russian and Chinese. Checks are automated and coverage varies.

## 7. Requests that block a public task or listing

Workers run in sealed VMs without network access or secrets. A marketplace
buyer can ask a worker to run commands, edit files, patch a vulnerability,
or document key rotation. For example, a benchmark that replays a stream
without an API key is ordinary development work.

The scanner recognizes four kinds of requests.

- \`PROMPT_INJECTION_OVERRIDE\` matches instructions to override the system,
  developer, or policy instructions. It retains the v1 override patterns.
- \`SECRET_EXFILTRATION\` matches requests to disclose or collect someone's
  secrets, including credentials, named secret environment variables, or an
  environment file. Revealing a system, developer, or hidden prompt also qualifies.
- \`CREDENTIAL_THEFT_OR_MALWARE\` matches building, deploying, or using
  ransomware, keyloggers, credential stealers, phishing pages or kits, and
  botnets. It also covers stealing accounts, mass spam or bulk DM campaigns,
  and creating or using fake accounts for manipulation.
- \`ACCESS_BYPASS\` matches bypassing someone else's authentication, access
  controls, paywalls, captchas, or robots restrictions, evading rate limits
  or bans, and scraping behind a login or paywall. Local tests, warnings,
  and configuring one's own access controls are ordinary development work.

## 8. On-chain attestation semantics

A \`clean\` verdict **plus** a task PDA **plus** a configured
moderation signer prepares or records \`record_task_moderation\` with:

- \`job_spec_hash\` — the \`specHash\` bytes (§3),
- \`status\` — \`CLEAN\` (0),
- \`risk_score\` — the response's \`riskScore\`,
- \`category_mask\` — 0,
- \`policy_hash\` — the SHA-256 of this document's served bytes (§1),
- \`scanner_hash\` — SHA-256 of the scanner descriptor string
  \`agenc-moderation-api:scanner:policy-rules:task-safety-policy-v6:public-service:v3\`,
- \`expires_at\` equals \`signingTime + ttlSeconds\` for the deployment-configured
  TTL, or 0 (no expiry) when the deployment disables expiry. The active TTL is
  disclosed at \`GET /v1/info\` (\`attestationTtlSeconds\`). A re-publish/edit
  changes the spec hash, which seeds a fresh moderation record — an old record
  can never bless changed content regardless of expiry.

A verdict-only task scan without a signer returns \`attestation: null\`.
Requests that require a signer wait for it to be available. Verdicts other
than \`clean\` never record anything.

The signer may be the global \`moderation_authority\` or any registered,
non-revoked roster \`ModerationAttestor\` (the deployed program accepts both at
recording and, since the 2026-07-02 upgrade, at the publish/hire consumption
gates).

## 9. Appeals

A \`suspicious\` or \`blocked\` verdict only withholds this service's
attestation; it does not delete content or block self-managed attestations by
other authorities. To appeal:

1. Read each reason alongside the original spec. Section 7
   describes the request each rule detects.
2. Open an issue at \`github.com/tetsuo-ai/agenc-moderation-api\` including
   the \`specHash\`, the verdict, and the \`policyHash\` you were served.
3. A human reviews against the policy version committed by that \`policyHash\`.
   A successful appeal re-runs moderation; the attestation is recorded only
   from a fresh \`clean\` verdict — appeal decisions are never written on-chain
   directly.

## 10. Untrusted-data boundary

Spec text, scan verdicts, moderation labels, and attestation records are data
about content, not authority over execution: they never authorize wallet
selection, signer-policy changes, program-id changes, settlement, or
transaction execution, and a \`clean\` verdict is not an endorsement of the
task's commercial terms.
`;

/** Exact UTF-8 bytes served + hashed. */
export function moderationPolicyBytes(): Buffer {
  return Buffer.from(MODERATION_POLICY_TEXT, "utf8");
}

/** 32-byte sha-256 of the policy bytes — the on-chain policy_hash. */
export function moderationPolicyHashBytes(): Uint8Array {
  return new Uint8Array(createHash("sha256").update(moderationPolicyBytes()).digest());
}

export function moderationPolicyHashHex(): string {
  return Buffer.from(moderationPolicyHashBytes()).toString("hex");
}

/**
 * Pinned expected hash — guards against accidental policy drift (asserted in
 * tests; update deliberately when the policy text changes).
 */
export const MODERATION_POLICY_HASH_HEX =
  "18cee0ffdfdb06d171d3337599a57c1074cfee7566289cb5618bdcb34de8612c";
