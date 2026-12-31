/**
 * Vercel function entry (@vercel/node). Every endpoint is routed here
 * (vercel.json lists them, and the edge answers 404 for any other path); the
 * router dispatches on the real pathname. Uses the Node req/res signature
 * (via the shared node-adapter) for unambiguous @vercel/node compatibility.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { createModerationApi } from "../src/router.js";
import { nodeRequestToWeb, writeWebResponse } from "../src/node-adapter.js";

const handler = createModerationApi();

export default async function vercelHandler(
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  try {
    const response = await handler(nodeRequestToWeb(req, undefined, true));
    await writeWebResponse(res, response);
  } catch {
    res.statusCode = 500;
    res.setHeader("cache-control", "no-store");
    res.setHeader("content-type", "application/json; charset=utf-8");
    res.end('{"ok":false,"error":"internal error"}');
  }
}
