import { createHash } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { decodeUtf8 } from './spec-document.js';

/** Caller URLs use a single checked HTTPS connection. Only identity encoding is accepted. */
export const JOB_SPEC_MAX_BYTES = 256 * 1024;
export const JOB_SPEC_TIMEOUT_MS = 5_000;
const MAX_URI_LENGTH = 2_048;
const MAX_CONCURRENT_CHECKS = 4;

export type JobSpecCheckResult = {
  /** sha-256 of the exact response bytes, hex (64 chars). */
  sha256: string;
  /** Response size in bytes. */
  bytes: number;
  /** Content-Type response header, or null when absent. */
  contentType: string | null;
};

/** Client-fault failure (bad URI / blocked target / oversized / upstream). */
export class JobSpecCheckError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JobSpecCheckError';
  }
}

/* ----------------------------- IP vetting ----------------------------- */

// The URL parser canonicalizes IP literals. DNS results must also be valid literals.
const reserved = new BlockList();
for (const [base, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) reserved.addSubnet(base, bits, "ipv4");
reserved.addAddress("168.63.129.16", "ipv4"); // Azure platform services

// Only native global unicast. Exclude special assignments, documentation and transition ranges.
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
reserved.addSubnet("2001::", 23, "ipv6");
reserved.addSubnet("2001:db8::", 32, "ipv6");
reserved.addSubnet("2002::", 16, "ipv6");
reserved.addSubnet("3fff::", 20, "ipv6");

export function isPublicAddress(ip: string, family: number): boolean {
  if (ip.includes("%") || isIP(ip) !== family) return false;
  if (family === 4) return !reserved.check(ip, "ipv4");
  return family === 6 && globalV6.check(ip, "ipv6") && !reserved.check(ip, "ipv6");
}

let inFlightChecks = 0;

/** These checks need no network. Invalid input stays distinct from a failed lookup. */
export function parseSpecUri(rawUri: string): URL {
  if (!rawUri || rawUri.length > MAX_URI_LENGTH) {
    throw new JobSpecCheckError('uri is required and must be at most 2048 characters');
  }
  let url: URL;
  try {
    url = new URL(rawUri);
  } catch {
    throw new JobSpecCheckError('uri is not a valid URL');
  }
  if (!/^https:\/\/[^/\\\s]/i.test(rawUri) || /[\s\\]/u.test(rawUri) || url.protocol !== 'https:') {
    throw new JobSpecCheckError('Only https:// job-spec URIs are allowed');
  }
  if (url.port && url.port !== '443') {
    throw new JobSpecCheckError('Only the default https port (443) is allowed');
  }
  if (url.username || url.password) {
    throw new JobSpecCheckError('Credentials in the URI are not allowed');
  }

  const host = url.hostname.replace(/^\[|\]$/g, '');
  const family = isIP(host);
  if (family) {
    if (!isPublicAddress(host, family)) throw new JobSpecCheckError('Use a public HTTPS address.');
  } else {
    const name = host.replace(/\.$/, '');
    if (name.length > 253 || !name.includes('.') || /(?:^|\.)(?:localhost|local|internal)$/i.test(name)
        || name.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
      throw new JobSpecCheckError('Use a public HTTPS address.');
    }
  }
  return url;
}

/** Resolve every answer and pin the connection to one vetted address. */
async function vetJobSpecUri(rawUri: string) {
  const url = parseSpecUri(rawUri);
  const bareHost = url.hostname.replace(/^\[|\]$/g, '');
  const family = isIP(bareHost);
  if (family) return { url, pinned: { address: bareHost, family } };
  let resolved: Array<{ address: string; family: number }>;
  try {
    resolved = await lookup(bareHost, { all: true, verbatim: true });
  } catch {
    throw new JobSpecCheckError('Job-spec host could not be resolved');
  }
  if (!resolved.length) {
    throw new JobSpecCheckError('Job-spec host could not be resolved');
  }
  for (const candidate of resolved) {
    if (!isPublicAddress(candidate.address, candidate.family)) {
      throw new JobSpecCheckError('Job-spec host resolves to a non-public address');
    }
  }
  return { url, pinned: resolved[0] };
}

export async function checkJobSpec(rawUri: string): Promise<JobSpecCheckResult> {
  const { sha256, bytes, contentType } = await fetchJobSpecBody(rawUri);
  return { sha256, bytes, contentType };
}

export type JobSpecBody = JobSpecCheckResult & {
  /** The exact fetched bytes (≤ JOB_SPEC_MAX_BYTES). */
  bytesBuffer: Buffer;
  /** UTF-8 decode of the bytes. */
  text: string;
};

/** Admission and the deadline cover lookup, connection and the complete read. */
export async function fetchJobSpecBody(rawUri: string): Promise<JobSpecBody> {
  if (inFlightChecks >= MAX_CONCURRENT_CHECKS) {
    throw new JobSpecCheckError('Too many concurrent job-spec checks. Retry shortly.');
  }
  inFlightChecks += 1;
  const start = performance.now();
  let deadline: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      deadline = setTimeout(() => reject(new JobSpecCheckError('Job-spec fetch timed out')), 1_000);
    });
    const { url, pinned } = await Promise.race([vetJobSpecUri(rawUri), timeout]);
    clearTimeout(deadline);
    const remaining = JOB_SPEC_TIMEOUT_MS - (performance.now() - start);
    if (remaining <= 0) throw new JobSpecCheckError('Job-spec fetch timed out');
    return await fetchPinnedBody(url, pinned, remaining);
  } finally {
    clearTimeout(deadline);
    inFlightChecks -= 1;
  }
}

function fetchPinnedBody(
  url: URL,
  pinned: { address: string; family: number },
  remaining: number,
): Promise<JobSpecBody> {
  return new Promise<JobSpecBody>((resolve, reject) => {
    let settled = false;
    const finish = (action: () => void) => {
      if (!settled) {
        settled = true;
        clearTimeout(deadline);
        action();
      }
    };

    const req = request(
      url,
      {
        method: 'GET',
        agent: false,
        // Pin to the pre-vetted address (close the DNS-rebinding window).
        lookup: (_hostname, options, callback) => {
          if (options && (options as { all?: boolean }).all) {
            (callback as unknown as (err: null, addresses: Array<{ address: string; family: number }>) => void)(
              null,
              [pinned],
            );
          } else {
            callback(null, pinned.address, pinned.family);
          }
        },
        headers: { accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': 'agenc-ag-moderation/spec-fetch' },
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          response.destroy();
          finish(() => reject(new JobSpecCheckError('Redirects are not followed for job-spec URIs; link the final https URL directly')));
          return;
        }
        if (status !== 200) {
          response.destroy();
          finish(() => reject(new JobSpecCheckError(`Upstream responded with status ${status}`)));
          return;
        }
        const encoding = response.headers['content-encoding'];
        if (encoding && encoding.trim().toLowerCase() !== 'identity') {
          response.destroy();
          finish(() => reject(new JobSpecCheckError('Serve the spec without compression.')));
          return;
        }
        const declared = Number(response.headers['content-length'] ?? 0);
        if (declared > JOB_SPEC_MAX_BYTES) {
          response.destroy();
          finish(() => reject(new JobSpecCheckError('Job spec exceeds the 256 KiB limit')));
          return;
        }
        const chunks: Buffer[] = [];
        let bytes = 0;
        response.on('data', (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes > JOB_SPEC_MAX_BYTES) {
            response.destroy();
            req.destroy();
            finish(() => reject(new JobSpecCheckError('Job spec exceeds the 256 KiB limit')));
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => {
          const bytesBuffer = Buffer.concat(chunks);
          const contentTypeHeader = response.headers['content-type'];
          let text: string;
          try {
            text = decodeUtf8(bytesBuffer);
          } catch {
            finish(() => reject(new JobSpecCheckError('Use UTF-8 for the spec.')));
            return;
          }
          finish(() =>
            resolve({
              sha256: createHash('sha256').update(bytesBuffer).digest('hex'),
              bytes: bytesBuffer.length,
              contentType: typeof contentTypeHeader === 'string' ? contentTypeHeader : null,
              bytesBuffer,
              text,
            }),
          );
        });
        response.on('error', () => {
          finish(() => reject(new JobSpecCheckError('Connection failed while reading the job spec')));
        });
      },
    );

    const deadline = setTimeout(() => {
      req.destroy();
      finish(() => reject(new JobSpecCheckError('Job-spec fetch timed out (5s limit)')));
    }, remaining);

    req.on('error', () => {
      finish(() => reject(new JobSpecCheckError('Connection to the job-spec host failed')));
    });
    req.end();
  });
}
