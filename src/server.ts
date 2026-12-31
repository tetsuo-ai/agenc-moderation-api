/**
 * Self-host entrypoint: a plain Node HTTP server around the same fetch handler
 * the hosted deployment runs. `npx @tetsuo-ai/agenc-moderation-api` or
 * `docker run` (see README) boots this.
 */
import { createServer, type Server } from "node:http";
import { nodeRequestToWeb, writeWebResponse } from "./node-adapter.js";
import { createModerationApi } from "./router.js";
import { loadConfig } from "./config.js";
import { loadModeratorSigner } from "./signer.js";
import { moderationPolicyHashHex } from "./policy.js";
import { scannerHashHex } from "./scan.js";
import { SERVICE_NAME, SERVICE_VERSION } from "./version.js";
import { startHeartbeatTimer } from "./heartbeat.js";
import { SIGNING_SURFACE_REVISION } from "./revision.js";
import { publicCluster } from "./redact.js";

export async function startServer(port = Number(process.env.PORT ?? 8787), host?: string): Promise<Server> {
  const handler = createModerationApi();
  const config = loadConfig();

  let signerLine = "signer: not configured (verdict-only mode)";
  try {
    const signer = await loadModeratorSigner();
    signerLine = `signer: ${signer.address}`;
  } catch {
    /* verdict-only */
  }

  const server = createServer({
    headersTimeout: 5_000,
    requestTimeout: 10_000,
    connectionsCheckingInterval: 1_000,
    keepAliveTimeout: 3_000,
  }, async (req, res) => {
    try {
      const response = await handler(nodeRequestToWeb(req));
      if (!req.complete) res.setHeader("connection", "close");
      await writeWebResponse(res, response);
    } catch {
      // Also a request that is no valid URL (its Host header): answered, never thrown.
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("cache-control", "no-store");
      }
      res.end('{"ok":false,"error":"internal error"}');
    }
  });

  server.maxConnections = 256;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(110_000);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen({ port, host }, () => {
      server.off("error", reject);
      resolve();
    });
  });
  console.log(`[${SERVICE_NAME}] v${SERVICE_VERSION} listening on :${port}`);
  console.log(`[${SERVICE_NAME}] cluster: ${publicCluster(config.cluster)}`);
  console.log(`[${SERVICE_NAME}] ${signerLine}`);
  console.log(`[${SERVICE_NAME}] policyHash: ${moderationPolicyHashHex()}`);
  console.log(`[${SERVICE_NAME}] scannerHash: ${scannerHashHex()}`);
  console.log(
    `[${SERVICE_NAME}] ttl: ${config.attestationTtlSeconds}s; rate: ${config.rateLimitPerIp}/ip + ${config.rateLimitGlobal} global per ${config.rateLimitWindowMs}ms${config.upstashUrl ? " (shared)" : " (per-instance)"}`,
  );
  console.log(`[${SERVICE_NAME}] signs for program revision ${SIGNING_SURFACE_REVISION} only`);
  // The weekly liveness heartbeat: off unless HEARTBEAT_ENABLED turns it on.
  if (config.heartbeatEnabled) {
    startHeartbeatTimer(config);
    console.log(`[${SERVICE_NAME}] heartbeat: on (checked hourly, sent weekly)`);
  } else {
    console.log(`[${SERVICE_NAME}] heartbeat: off`);
  }
  return server;
}
