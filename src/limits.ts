import { decodeUtf8 } from "./spec-document.js";
import { LimitReachedError, ModerationRejectError } from "./errors.js";

export const MAX_BODY_BYTES = 512 * 1024;
const BODY_TIMEOUT_MS = 5_000;

/** Local admission before a shared counter, chain read or body parse. */
export class PostCapacity {
  constructor(private readonly ceiling = { active: 128, starts: 256, bytes: 8 * 1024 * 1024 }) {}

  #active = 0;
  #second = 0;
  #starts = 0;
  #bytes = 0;

  async run<T>(request: Request, work: (raw: string) => Promise<T>, enter?: () => () => void): Promise<T> {
    const second = Math.floor(Date.now() / 1000);
    if (second !== this.#second) {
      this.#second = second;
      this.#starts = this.#bytes = 0;
    }
    const declared = Number(request.headers.get("content-length"));
    if (declared > MAX_BODY_BYTES) throw new ModerationRejectError(413, "Request body too large.");
    if (this.#active >= this.ceiling.active || this.#starts >= this.ceiling.starts) {
      throw new LimitReachedError("Too many requests. Retry shortly.", 1);
    }
    const leave = enter?.();
    this.#starts++;
    this.#active++;
    try {
      const raw = await readBody(request, Math.max(0, declared || 0), (bytes) => {
        if (this.#bytes + bytes > this.ceiling.bytes) {
          throw new LimitReachedError("Too many request bytes. Retry shortly.", 1);
        }
        this.#bytes += bytes;
      });
      return await work(raw);
    } finally {
      this.#active--;
      leave?.();
    }
  }
}

/** The check has its own body readers and CPU budget. Nothing here goes to the store. */
export class CheckCapacity {
  readonly #capacity = new PostCapacity({ active: 64, starts: 64, bytes: 2 * 1024 * 1024 });
  readonly #active = new Map<string, number>();
  readonly #starts = new Map<string, number>();
  #minute = -1;

  async run<T>(ip: string, request: Request, work: (raw: string) => Promise<T>): Promise<T> {
    const now = Date.now();
    const minute = Math.floor(now / 60_000);
    if (minute !== this.#minute) {
      this.#minute = minute;
      this.#starts.clear();
    }
    const starts = this.#starts.get(ip) ?? 0;
    const active = this.#active.get(ip) ?? 0;
    if (starts >= 60 || active >= 20) {
      throw new LimitReachedError("Too many checks from this address.",
        starts >= 60 ? 60 - Math.floor(now / 1000) % 60 : 1);
    }
    return this.#capacity.run(request, work, () => {
      // Only admitted starts allocate entries, at most 64 per second.
      this.#starts.set(ip, starts + 1);
      this.#active.set(ip, active + 1);
      return () => {
        const left = this.#active.get(ip)! - 1;
        if (left) this.#active.set(ip, left);
        else this.#active.delete(ip);
      };
    });
  }
}

async function readBody(request: Request, reserved: number, charge: (bytes: number) => void): Promise<string> {
  charge(reserved);
  if (!request.body) return "";
  const reader = request.body.getReader();
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    void reader.cancel().catch(() => {});
  }, BODY_TIMEOUT_MS);
  try {
    let length = 0;
    const chunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (expired) throw new ModerationRejectError(503, "Request body timed out.");
      if (done) {
        try {
          return decodeUtf8(Buffer.concat(chunks));
        } catch {
          throw new ModerationRejectError(400, "Use UTF-8 for the request.");
        }
      }
      length += value.byteLength;
      if (length > MAX_BODY_BYTES) throw new RangeError();
      if (length > reserved) {
        charge(length - reserved);
        reserved = length;
      }
      chunks.push(value);
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    if (error instanceof ModerationRejectError) throw error;
    if (error instanceof RangeError) throw new ModerationRejectError(413, "Request body too large.");
    throw new ModerationRejectError(503, "Request body interrupted.");
  } finally {
    clearTimeout(timer);
    reader.releaseLock();
  }
}
