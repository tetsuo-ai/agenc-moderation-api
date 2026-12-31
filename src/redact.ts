/** Diagnostics are secondary to static public errors. Do not log request or transport details. */
const SETTING = /\b[A-Z][A-Z0-9]*_[A-Z0-9_]+["']?\s*[:=]/i;
const BEARER = /\bBearer\s+[^\s<>]+/i;

export function publicCluster(label: string): string {
  return ["mainnet", "mainnet-beta", "localnet", "testnet", "devnet"].includes(label) ? label : "custom";
}

const KEYED_QUERY = /([?&](?:api[-_]?key|apikey|key|token|access[-_]?token|auth|secret)=)[^&\s"'<>]+/gi;
const URL_USERINFO = /(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/@"'<>]+@/gi;

/** The text with key-like query values and URL user:password parts replaced by `<redacted>`. */
export function redactSecrets(text: string): string {
  // Discard the whole diagnostic, including multiline assignments and arrays.
  if (SETTING.test(text) || BEARER.test(text)) return "<redacted>";
  return text.replace(KEYED_QUERY, "$1<redacted>").replace(URL_USERINFO, "$1<redacted>@");
}

/** Only the scheme, host and port of a URL, for logs. */
export function urlOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "<invalid url>";
  }
}
