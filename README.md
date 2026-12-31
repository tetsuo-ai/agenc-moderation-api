# AgenC Moderation API

Publicly callable + self-hostable **moderation attestation service** for the
[AgenC marketplace protocol](https://github.com/tetsuo-ai/agenc-protocol)
(Solana program `HJsZ53Zb27b8QMRbQpuDngE44AdwCGxvEZr61Zmxw1xK`).

The on-chain publish/hire gates require a moderation attestation
(`TaskModeration` / `ListingModeration` PDA) before a task's job spec can be
pinned or a listing hired. This service is the open implementation of the
attestor that records them:

1. you POST a listing/task + its job-spec payload,
2. the service **fail-closed verifies** the payload hashes to exactly the
   spec hash the on-chain gate is seeded with,
3. scans it under the task policy (`GET /v1/policy`) or the service policy
   (`GET /v1/policy?scope=listing`), and
4. on a `clean` verdict signs the on-chain `record_*_moderation` transaction
   and hands it back for the caller to pay for and send (see
   [Who pays](#who-pays-for-an-approval)). `suspicious`/`blocked` verdicts are
   **held** — never signed.

No kit entitlement, no account, no SDK required — plain HTTPS + JSON. In
normal integrations you never call this directly: the marketplace SDK, React
hooks, and store templates call it automatically inside hire/activation
("invisible by default"). Running your own attestor is a sovereignty option,
not a prerequisite.

## Hosted endpoints

```text
POST https://attest.agenc.ag/v1/moderation/check
POST https://attest.agenc.ag/v1/moderation/tasks
POST https://attest.agenc.ag/v1/moderation/listings
POST https://attest.agenc.ag/api/task-moderation/attest   (compatibility shape)
GET  https://attest.agenc.ag/v1/policy
GET  https://attest.agenc.ag/v1/info
GET  https://attest.agenc.ag/openapi.json
```

Open + rate-limited (see [Limits](#limits)).

### Check before publishing or paying

Send `POST /v1/moderation/check` with just these two fields.

```json
{"kind":"job","spec":{"title":"Draw a calendar."}}
```

Use `job` or `service`. Send the payload object as you plan to publish it,
without an envelope. A 200 answer contains `ok: true`, `kind`, `specHash`,
`verdict`, `reasons`, `policyHash` and `scannerHash`. Compare the canonical
SHA-256 `specHash` with your own digest before proceeding. A clean answer
does not approve or reserve anything. This route needs no key or payer,
uses no shared store, reads no chain or file, uploads nothing and signs nothing.

The same rules and document limits apply at approval. For services the check
also considers the name and comma-joined tags the wallet would write. If a
seller writes a different name or tags on the chain, only the approval sees
that change. Each reason has `ruleId`, `category` and an `excerpt` of up to
120 characters. Key and password text is masked. A limit or empty input
has no matching passage. Every response sets `Cache-Control: no-store`.

Errors include a `message`. Fix the input for 400, 413 or 422. For 429 or
503 wait the `Retry-After` seconds. Retry later on other server errors or
no response. A 404 or 405 can mean the scanner predates this route.

Checks have separate local limits. One address can start 60 checks per
minute with up to 20 in progress. One instance allows 64 at once, 64 starts
and 2 MiB per second. Each request has five seconds and 512 KiB for the body.
The approval limits below are independent.

### Who pays for an approval

The caller does. Every new approval record holds a deposit: its rent, about
0.0018 SOL at today's rent. A service that paid it for everyone would be
drained by whoever asked most. Instead:

1. Send the wallet that will pay as `payer` with your request. For a task,
   that must be the task's creator.
2. A `clean` answer carries `payment.transaction`: one transaction, already
   signed by this service, in which `payer` is the fee payer.
3. Check it, add `payer`'s signature and send it before
   `payment.lastValidBlockHeight`. The approval exists once it lands; until
   then `attested` is `false` and `attestation` is `null`.

Desktop 0.1.26 requests a compute budget on requester-paid approvals.
For example, it sends `{"computeUnitPriceMicroLamports":"25000","marginPercent":20,"maxPriorityFeeLamports":"50000"}`
in the optional `computeBudget` field. The unit price is a positive decimal u64.
The cap is a decimal string from 0 to 50,000 lamports. The margin is 20 percent.

The service simulates the unsigned payment with a 1,400,000-unit limit and a
zero price. It rounds 120 percent of consumed units up and limits the result
to 1,400,000 units. It then lowers the requested price as needed so the
rounded-up priority fee fits the requested cap. It fetches the signing
blockhash after simulation. The signed message begins with SetComputeUnitLimit
and SetComputeUnitPrice, followed by the payment instructions. Clients that omit
`computeBudget` receive the payment instructions alone.

The payment instructions depend on the target.

- Task approval (program revision 9): one `record_task_moderation`
  instruction. Your wallet is its last account,
  `rent_payer`, so the program takes the deposit (`payment.depositLamports`)
  from your wallet itself, and the record notes that you paid it. When the
  finished task is closed (`close_task`), the deposit comes back to your
  wallet. Nothing goes to this service.
- Listing approval: a System transfer of the deposit from your wallet to
  `moderator`, then one `record_listing_moderation`, in which your wallet does
  not appear. The program takes the deposit from `moderator`. This deposit is
  not returned.

Either way the transaction lands whole or not at all, so you never pay for
an approval you do not get.

Check the following before signing.

- If you requested a budget, verify the first two instructions against your
  price, cap and simulation of the payment.

- the fee payer is your wallet, the message is version 0, and there are no
  address lookup tables;
- for a task, the payment instruction is a `record_task_moderation` of program
  `HJsZ53Zb27b8QMRbQpuDngE44AdwCGxvEZr61Zmxw1xK` for your task and your hash,
  in which your wallet appears once, as its seventh and last account
  (`rent_payer`);
- for a listing: at most a System transfer from your wallet to `moderator` of
  at most the record's rent, then one `record_listing_moderation` of the same
  program for your listing and your hash, in which your wallet does not
  appear.

A record that already exists costs nothing to renew: `depositLamports` is
`"0"`, and its deposit still goes back to whoever paid it first. For a
listing the transfer is then omitted.

A request with no `payer` is refused with **HTTP 402**. A self-hoster who
wants their own signer to pay for every approval sets `REQUESTER_PAYS=false`;
`GET /v1/info` reports which (`requesterPays`). That signer is then the
record's rent payer, and a task record's deposit comes back to it when the
task is closed.

### What the service refuses

These are rules of program revision 9. The service checks them before it
signs anything, so you get a clear answer instead of a failed transaction.
Each answer carries a `code`.

| Status | `code` | When |
| ------ | ------ | ---- |
| 422 | `MODERATOR_IS_TASK_CREATOR` | This service's signer created the task. A creator cannot moderate its own task (program error 6432). |
| 422 | `MODERATOR_IS_LISTING_PROVIDER` | This service's signer is the listing's provider. A provider cannot moderate its own listing (6434). |
| 422 | `PAYER_NOT_TASK_CREATOR` | The `payer` for a task is not its creator. For a task, only its creator can be `payer` (6433). |
| 409 | `TASK_NOT_WAITING` | The task was taken, finished or cancelled. The program no longer takes a job spec for it, so an approval would have no use. |
| 409 | `LISTING_RETIRED` | The listing is retired. Nobody can hire it again. |
| 503 | `UNSUPPORTED_PROGRAM_REVISION` | The program is not stamped revision 9. Nothing was signed. `retryable` is `true`. |
| 503 | `CONFIRMATION_PENDING` | A transaction sent by this service may still land. Check the approval record first and verify the returned signature. Do not pay again. |

A pending confirmation can survive a restart or a change of instance. This
service waits up to 90 seconds locally before another attempt. The end of
that wait does not establish whether the payment went through.

### Program revision

This build signs for revision 9 of the program only (`GET /v1/info` →
`signingRevision`). Before it signs, it reads the program's revision stamp
(`ProtocolConfig.surface_revision`, at most ten seconds ago). On any other stamp it answers 503
`UNSUPPORTED_PROGRAM_REVISION` and signs nothing. The two revisions do not
mix: the revision 9 task approval sent to a revision 8 program would make
this service's signer pay the deposit, and the revision 8 approval fails on a
revision 9 program. Switch a deployment to this build after the revision 9
stamp and before the protocol is unpaused.

### Limits

1. **Before reading an approval POST**, check the API key if configured and count
   `RATE_LIMIT_PER_IP` per window on this instance. One IPv6 /64 counts as one
   address. The direct Node server uses the socket peer, so a reverse proxy
   shares one allowance. The Vercel adapter uses platform headers.
2. **Read at most 512 KiB in five seconds.** Each instance allows 128 active
   requests and starts up to 256 bodies and admits 8 MiB each second.
   Check the form, budget and any inline task hash before reading the chain.
3. **Share work.** Identical requests share an attempt. Keep task answers
   for 15 seconds if the request identifies its text. Check the current
   listing or a task's current pin again on the next request.
4. **Read the job.** Group up to 100 accounts per call. After 50 different
   jobs in ten seconds use a five-second list of eligible addresses first.
   Bound ordinary batches, listed jobs and follow-up batches, and list reads
   separately at 1,200, 2,400 and 120 calls per window respectively.
   A missing job can be new. Retry on 503.
5. **Before fetching files, writing or approving**, count one place in one
   lane. The lanes cover approvals paid for by this service, recent jobs
   that name the text, other recent jobs and jobs at least one hour old.
   For a listing the current on-chain URI determines the recent lane.

Each lane allows `RATE_LIMIT_GLOBAL` places per window. The final quarter
(rounded down) requires a chain match. A task must name the hash in its
description or pin and the payer must be the creator. A listing must name
the payer as provider. When the service pays, require a named task hash or
the listing's own URI. These are public facts. They do not authenticate a
person. An address gets at most `RATE_LIMIT_PER_IP` places in each lane and
one job gets at most ten. Defaults are 60 per lane and six per address in
60 seconds. A shared counter store applies the batch and lane limits across
instances. Once an instance learns a counter is full, it refuses further
requests against that counter locally until the window ends. Honor
`Retry-After` on 429 and 503. Check pending payments first.

The edge may cache GET responses for `/`, `/v1/info`, `/v1/health`,
`/v1/policy` and `/openapi.json` for 60 seconds, including requests with
query strings. Keep the listing policy separate by scope. The root and
info also allow 600 seconds of stale content while the edge refreshes.

Set `RPC_FALLBACK_URL` only to a trusted second endpoint on the same cluster.
A failed read may use it once. A missing account or a simulation verdict
is an answer. Broadcast and heartbeat calls use only the primary endpoint.
For registry reads, the first three configured `JOB_SPEC_STORES` are tried
alongside the registry. A failing host pauses for five seconds.

### Attest a task job spec (pre-pin — the external-marketplace flow)

Before your creator pins the spec with `set_task_job_spec`, request the
attestation for the exact hash you will pin:

```bash
curl -sX POST https://attest.agenc.ag/v1/moderation/tasks \
  -H 'content-type: application/json' \
  -d '{
    "task": "<TASK_PDA>",
    "jobSpecHash": "<64-hex canonical payload hash>",
    "spec": { "kind": "agenc.marketplace.jobSpec", "title": "...", ... },
    "payer": "<THE TASK CREATOR'S WALLET>"
  }'
```

Response (`clean`):

```json
{
  "ok": true,
  "attested": false,
  "verdict": "clean",
  "riskScore": 0,
  "reasons": [],
  "specHash": "<64-hex>",
  "moderator": "<this service's signer>",
  "attestation": null,
  "policyHash": "<64-hex>",
  "retrievable": true,
  "pinned": false,
  "specRegistryUri": "https://marketplace.agenc.tech/api/job-specs/<64-hex>",
  "payment": {
    "transaction": "<base64, signed by the service; sign as payer and send>",
    "payer": "<THE TASK CREATOR'S WALLET>",
    "depositLamports": "1838960",
    "lastValidBlockHeight": "…",
    "expiresAt": "…"
  }
}
```

Present `moderator` at `set_task_job_spec` once the transaction has landed.
On a deployment that pays for approvals itself (`REQUESTER_PAYS=false`) a
request without `payer` is recorded by the service: `attested` is `true` and
`attestation` is `{ "signature": "<tx>", "recordedAt": "…", "expiresAt": "…" }`.

`jobSpecHash` is the `json-stable-v1` canonical-JSON sha-256 of the payload —
compute it with `values.canonicalJobSpecHash` from
[`@tetsuo-ai/marketplace-sdk`](https://www.npmjs.com/package/@tetsuo-ai/marketplace-sdk)
or the open c14n in
[`@tetsuo-ai/marketplace-moderation`](https://www.npmjs.com/package/@tetsuo-ai/marketplace-moderation).
A mismatched inline payload or a required URI without a usable public
HTTPS address gets 422. A missing or unreadable hosted copy gets 503.
The same rules apply to listings. An oversized body gets 413. An
interrupted body or one that takes over five seconds gets 503.

For a revision-5 listing hire, use the same task-specific hash that was passed
to `hire_from_listing`. The service reads the canonical `HireRecord` and
verifies that `jobSpecHash` equals the immutable commitment stored in the
hired Task before it fetches, publishes, or signs anything. A legacy hired
task with no such commitment must be cancelled and re-hired with a current
client; direct tasks (which have no `HireRecord`) are unaffected.

### Every attestation implies retrievable content

An attestation for a spec nobody can fetch produces a task workers can claim
but never read. Before recording ANY attestation the service therefore
establishes retrievability, by the first of:

1. **Already retrievable** — `GET <registry>/api/job-specs/<hash>` returns
   hash-matching content (`JOB_SPEC_REGISTRY_URL`, default the official
   `https://marketplace.agenc.tech` registry), or a store that keeps every text
   under its own hash does (`JOB_SPEC_STORES`, addresses with `{hash}` in them,
   default the store agenc.ag publishes to). The agenc.ag, AgenC wallet and kit
   `tasks create-reviewed-public` flows always publish first, so they pass here.
2. **Retrievable at your URI** — an https `specUri` whose bytes (or canonical
   payload) hash to `jobSpecHash`, fetched behind the SSRF guard.
3. **Published by the service.** The service writes the checked payload to
   the HTTPS registry and reads it back before signing the approval.
   It returns `"pinned": true`. Without `JOB_SPEC_REGISTRY_TOKEN`, the
   signer requests a v1 upload ticket. Only the 64 hex digits of the
   canonical digest come from the request. The service supplies its own
   address, an empty agent and the issue time. With a token it uses
   bearer authorization and signs no ticket.
   `specRegistryUri` is optional. Only public addresses by hash are returned.

If none succeed the request is refused with **HTTP 503
`{ code: "SPEC_NOT_RETRIEVABLE", retryable: true }`** and no transaction is
signed. Host the spec (registry or any public https URL) and retry. Note the
registry is canonical-content-addressed: a legacy raw-bytes hash binding
(`sha256(bytes)` ≠ canonical payload hash) cannot be pinned — host those exact
bytes at an https URL and pass it as `specUri` instead.

### Attest a listing

```bash
curl -sX POST https://attest.agenc.ag/v1/moderation/listings \
  -H 'content-type: application/json' \
  -d '{ "listing": "<LISTING_PDA>", "payer": "<WALLET THAT PAYS>" }'
```

The on-chain `spec_uri` is fetched behind an SSRF guard and must hash to the
on-chain `spec_hash`; you can also pass the payload inline (`spec`). The same
retrievability gate applies: an inline listing spec is only attested once a
retrievable copy is verified or pinned.

### Store templates / kit-backend compatibility

`POST /api/task-moderation/attest` accepts the request shape used by
`create-agenc-store` stores (`store-core`'s remote attestor) and the hosted
kit backend's route, and answers `{ attested, moderation, txSignature }`.
Point `moderation.attestorEndpoint` in your store config at
`https://attest.agenc.ag/api/task-moderation/attest`. It takes `payer` like
the other endpoints (the task's creator) and then also answers `moderator`
and `payment`; a caller that sends no `payer` is refused (402) unless the
deployment pays for approvals itself.

## Verdicts

| Verdict      | riskScore | On-chain attestation |
| ------------ | --------- | -------------------- |
| `clean`      | 0         | recorded (status CLEAN) |
| `suspicious` | 60        | **held** — advisory only |
| `blocked`    | 100       | **held** |

### Marketplace safety policy v4

Workers run jobs in sealed VMs without network access or secrets. Under
`task-safety-policy-v4`, tasks can run shell commands, change files, document
credentials, fix XSS, and filter spam. A buyer can request a benchmark that
runs "without an API key".

Task and listing verdicts include `reasons` with a rule ID and category
for each reported match. The compatibility endpoint returns these under
`moderation.reasons`. Approval excerpts are always empty. Clean verdicts return `[]`.

Use UTF-8 JSON with unique keys, well-formed Unicode and numbers in their
shortest JavaScript form. The API refuses unsafe integers, `__proto__`,
more than 64 nested containers or more than 20,000 values. The rules check
field names and strings including execution settings and extensions. They
also check changed NFKC forms. More than 256 nonblank strings or 256 distinct
nonblank keys produces an `INPUT_TRUNCATED` hold. The original form is hashed.

`GET /v1/info` lists the separate task and listing policy and scanner hashes.
The listing policy remains shared with the site. This service also checks the
current name and tags at signing. These fields and the price are outside
the spec digest. Task expiry uses `attestationTtlSeconds` from signing time.
Zero disables task expiry. Listings always expire within 30 days.

## Self-host your own attestor

One codebase, three ways to run it:

```bash
# npx (Node 22.23.1+)
MODERATION_SIGNER_SECRET='[...]' RPC_URL=https://your-rpc \
  npx @tetsuo-ai/agenc-moderation-api

# docker
docker build -t agenc-moderation-api .
docker run -p 8787:8787 \
  -e MODERATION_SIGNER_SECRET='[...]' -e RPC_URL=https://your-rpc \
  agenc-moderation-api

# vercel (this repo deploys as-is)
vercel deploy
```

See [.env.example](.env.example) for configuration. Without a signer,
a payer request, a service-paid request or a listing acquisition returns 503.
In the default mode an inline request without a payer can still get a verdict
alone. It never records an approval.

### Whose key can sign?

**Any wallet — roster registration is permissionless.** The deployed program
accepts attestations from **either**:

- the cluster's global `moderation_authority`
  (`ModerationConfig.moderation_authority`), or
- any wallet registered on the **moderation-attestor roster**. Roster
  attestations satisfy the publish/hire gates exactly like the global
  authority's (live on mainnet since the 2026-07-02 roster-gates upgrade),
  and since the 2026-07-03 P1.2 open-roster upgrade **anyone can
  self-register** — no approval, no issue to open, no tetsuo involvement.

The service auto-detects which one your key is and attaches the roster PDA
when needed. A key that is neither is rejected up front (503) with the exact
registration it needs.

#### Register your signer on the roster (mainnet, self-service)

`register_moderation_attestor` self-registers the signing wallet by
depositing a **0.25 SOL refundable bond** (plus the roster PDA's rent, ~0.002
SOL) on its own `["moderation_attestor", <pubkey>]` PDA. The bond is an
attributable-identity deposit — it is **never confiscatable** and is refunded
in full when you exit. Build the instruction with the marketplace SDK
(`@tetsuo-ai/marketplace-sdk` ^0.14.0):

```ts
import { facade } from "@tetsuo-ai/marketplace-sdk";

// attestor: a TransactionSigner for the dedicated attestation wallet
// (the same key you set as MODERATION_SIGNER_SECRET)
const ix = await facade.registerModerationAttestor({ attestor });
// sign + send `ix` with any @solana/kit transaction pipeline; the wallet
// pays the PDA rent and the 0.25 SOL bond in the same instruction
```

Fund the wallet with the bond + rent + a small fee float first. Registering
an already-rostered wallet fails (that is the "already registered" signal).

To leave the roster: `facade.requestAttestorExit({ attestor })` — the program
rejects the key's attestations from the **moment the exit is requested** —
then, after the **7-day cooldown**, `facade.finalizeAttestorExit({ attestor })`
closes the PDA and refunds **everything** (bond + rent) to the wallet.
Re-registering later re-inits a fresh entry.

### Key custody

- Generate a **dedicated keypair** for attestation. Never reuse a treasury or
  upgrade key. `solana-keygen new -o attestor.json`. With callers paying (the
  default) it needs no SOL for approvals; with `REQUESTER_PAYS=false` fund it
  with a little SOL (each attestation then pays a tx fee + the moderation
  PDA's rent out of it). With the heartbeat on, keep enough for one fee a
  week (about 5,000 lamports each).
- Inject it via your platform's secret store (Vercel env var, docker/k8s
  secret, systemd `LoadCredential`) — never commit it, never pass it in shell
  history if avoidable.
- For an approval request the key signs only the optional registry ticket
  and a transaction with one approval record. The separately enabled
  moderation heartbeat pays its own fee. Keep it off for a dedicated
  approval signer and arrange liveness separately.
- Bound abuse: keep the [limits](#limits) on. With `REQUESTER_PAYS=false` the
  ceiling caps how fast anyone can drain the key's fee balance. **On serverless
  (Vercel), provision Upstash (`KV_REST_API_URL`/`KV_REST_API_TOKEN`)** — a
  ceiling is only truly service-wide with a shared store. If a configured store
  is unreachable, approvals this service pays for **wait** (429s briefly), and
  everything the caller pays for goes on under each instance's own count.
  `GET /v1/info` reports the active mode (`rateLimit.mode`: `shared` vs
  `per-instance`). Single-instance self-host (docker/npx) is fine on the
  in-memory limiter.
- Fund the signer wallet with only a **small, bounded** SOL balance — it is the
  ultimate cap: even if every other layer were bypassed, the key can spend no
  more than it holds. Top it up deliberately, not with a large float.
- On key loss or suspected theft, stop issuance and notify protocol owners.
  Replace global authority with `configure_task_moderation`. Owners can
  close an assigned role with `revoke_moderation_attestor`. A bonded signer
  must request its own exit with `request_attestor_exit`. If that is
  impossible, coordinate client exclusion with the protocol owners.
  Check every role. Active program gates recheck authorization even for
  existing records. Renew approvals under a fresh signer.

### Localnet quickstart (zero → signing)

Against the agenc-protocol localnet stack:

```bash
# 1. in agenc-protocol: boot localnet with the program + a ModerationConfig
scripts/localnet-up

# 2. run the attestor pointed at it, with the localnet moderation key
MODERATION_SIGNER_SECRET="$(cat .localnet/moderation-authority.json)" \
RPC_URL=http://127.0.0.1:8899 CLUSTER_LABEL=localnet ATTESTATION_TTL_SECONDS=0 \
  npx @tetsuo-ai/agenc-moderation-api

# 3. attest a task created on localnet
curl -sX POST localhost:8787/v1/moderation/tasks -H 'content-type: application/json' \
  -d '{"task":"<TASK_PDA>","jobSpecHash":"<hex>","spec":{...},"payer":"<WALLET>"}'
```

## Liveness heartbeat

The publish and hire gates relax to moderation-optional when nobody sends
`moderation_heartbeat` within the liveness window (90 days). A deployment
whose signer holds the moderation authority key can send it every week.

- It is off by default. Set `HEARTBEAT_ENABLED=true` to turn it on.
- It sends a plain heartbeat. It never changes the liveness window.
- It uses the revision 9 wire, which carries the `protocol_config` account.
- It sends only when the program is stamped revision 9, its signer may send
  a heartbeat (the moderation authority, the config authority or a protocol
  owner; a roster attestor may not), and the last heartbeat on chain is about
  a week old. A heartbeat from anyone else resets that clock.
- Each heartbeat costs the signer one fee, about 5,000 lamports.

How it runs:

- Self-host (npx, docker): the server checks every hour.
- Vercel: `vercel.json` calls `GET /v1/cron/heartbeat` once a day. Set
  `CRON_SECRET` in the project: Vercel Cron sends it as a bearer token, and
  the endpoint refuses any other caller. With the job on and no
  `CRON_SECRET`, the endpoint stays closed (503).

`GET /v1/info` reports `heartbeat.enabled`.

## Verify a deployment

`GET /v1/info` discloses the signer pubkey, cluster, `policyHash`,
`scannerHash` (+ the descriptor string it hashes), the attestation TTL, the
program revision it signs for (`signingRevision`), requester compute budget support
(`requesterComputeBudget`) and whether the heartbeat
is on.
Re-derive both hashes from this repo's `src/policy.ts` / `src/scan.ts` to
check a deployment runs the published policy.

## Development

```bash
npm install
npm run typecheck && npm test   # scan vectors, fail-closed hash binding,
                                # policy pin, router/gates, payment shapes,
                                # heartbeat, and the program test
npm run build && npm start      # self-host on :8787
```

`test/program-litesvm.test.ts` runs this service's transactions on the real
program in LiteSVM: the SDK's bundled build, or the file named by
`AGENC_TEST_PROGRAM_SO`. With `AGENC_TEST_REVISION8_SO` set to a revision 8
build it also shows why the service signs on a revision 9 stamp only.

MIT. Part of the AgenC protocol's neutral shared services (WP-C1/WP-C2):
moderation must never be a setup step for integrators, and never a point of
central control — run your own.
