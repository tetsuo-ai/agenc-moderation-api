/**
 * Bridge Node's `IncomingMessage`/`ServerResponse` to the WinterCG
 * `Request`/`Response` the router speaks. Shared by the self-host server
 * (`server.ts`) and the Vercel function entry (`api/index.ts`) so both run the
 * exact same handler.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { MAX_BODY_BYTES } from "./limits.js";

/** Start reading only after the router has admitted the request. */
function cappedBody(req: IncomingMessage, maxBytes: number): ReadableStream<Uint8Array> {
  const chunks = req.iterator({ destroyOnReturn: false });
  let bytes = 0;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const { value, done } = await chunks.next();
      if (done) return controller.close();
      const chunk = Buffer.from(value);
      bytes += chunk.length;
      if (bytes > maxBytes) throw new RangeError("Request body too large.");
      controller.enqueue(chunk);
    },
    cancel() {
      void chunks.return?.().catch(() => {});
    },
  }, { highWaterMark: 0 });
}

export function nodeRequestToWeb(
  req: IncomingMessage, maxBytes = MAX_BODY_BYTES, behindPlatform = false,
): Request {
  const host = req.headers.host ?? "localhost";
  const proto =
    (req.headers["x-forwarded-proto"] as string | undefined)?.split(",")[0]?.trim() ?? "http";
  const url = `${proto}://${host}${req.url ?? "/"}`;
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === "string") headers.set(key, value);
    else if (Array.isArray(value)) headers.set(key, value.join(", "));
  }
  // Without a proxy in front, the connection itself says who is asking.
  if (!behindPlatform) {
    headers.delete("x-vercel-forwarded-for");
    headers.delete("x-forwarded-for");
    headers.set("x-real-ip", req.socket?.remoteAddress ?? "unknown");
  }
  const method = req.method ?? "GET";
  const init: RequestInit & { duplex?: "half" } = { method, headers };
  if (method !== "GET" && method !== "HEAD") {
    init.body = cappedBody(req, maxBytes);
    init.duplex = "half";
  }
  return new Request(url, init);
}

export async function writeWebResponse(
  res: ServerResponse,
  response: Response,
): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((value, key) => res.setHeader(key, value));
  const buffer = Buffer.from(await response.arrayBuffer());
  res.end(buffer);
}
