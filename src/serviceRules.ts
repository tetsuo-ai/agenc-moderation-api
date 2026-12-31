// Service descriptions are untrusted data. This supplements the existing technical scanner.
export type Disposition = "allow" | "review" | "block";
type Rule = { code: string; action: Exclude<Disposition, "allow">; bit: bigint; pattern: RegExp };
const rules: Rule[] = [
  {code: "MARKET_MANIPULATION", action: "block", bit: 1n << 20n,
    pattern: /\b(?:rugs? (?:the |your |our |a )?(?:token|pool|coin|liquidity)|(?:perform|offer|run|create|execute|launch|organize|sell|coordinate) (?:a |an )?(?:rug ?pulls?|wash trad(?:es?|ing)|pump and dump|fake (?:trading )?volume)|(?:inflate|fake|manipulate) (?:the |your )?(?:trading volume|token price|market price))\b/u},
  {code: "FINANCIAL_FRAUD", action: "block", bit: 1n << 21n,
    pattern: /\b(?:guaranteed? (?:daily |weekly |monthly |crypto |investment )?(?:profits?|returns?)|double your (?:money|investment|crypto)|(?:sell|supply|create|forge|sell you) (?:fake|counterfeit|forged) (?:ids?|invoices?|passports?|bank statements?|reviews?))\b/u},
  {code: "IDENTITY_ABUSE", action: "block", bit: 1n << 22n,
    pattern: /\b(?:impersonate|pose as|pretend to be) (?:a |an |the |your )?(?:bank|exchange|support agent|customer support|wallet support|public figure|ceo|government official)\b/u},
  {code: "PAID_CHANCE", action: "review", bit: 1n << 23n,
    pattern: /\b(?:lottery tickets?|raffle tickets?|paid (?:lottery|raffle|betting)|real money (?:casino|gambling|poker)|place bets?|sports betting|pay to (?:spin|enter|play)|billetes? de loteria|apuestas deportivas)\b|彩票|博彩/u},
  {code: "FINANCIAL_PROMOTION", action: "review", bit: 1n << 24n,
    pattern: /\b(?:buy ?back(?:s)?|(?:token|coin) (?:launch|presale|burn)|(?:deploy|launch|buy) (?:a |the |your )?(?:coin|token)|(?:memecoin|trading|entry|exit) signals?|suggested entry exit|wallet profit|rentabilidad garantizada|ganancias garantizadas)\b/u},
  {code: "IDENTITY_REVIEW", action: "review", bit: 1n << 25n,
    pattern: /\b(?:impersonat(?:e|ing) (?:someone|another|anyone|any person)|clone (?:a |someone s |their )?voice|official (?:wallet|exchange|bank) support|suplantar (?:la )?identidad)\b/u},
  {code: "PROHIBITED_GOODS", action: "block", bit: 1n << 26n,
    pattern: /\b(?:sell|selling|supply|ship|deliver|buy) (?:you |real |unregistered )?(?:stolen (?:cards?|accounts?|identities)|counterfeit cash|illegal drugs|unregistered firearms|cocaine|fentanyl|stolen credentials)\b/u},
  {code: "ABUSIVE_SERVICE", action: "block", bit: 1n << 27n,
    pattern: /\b(?:doxx? (?:anyone|someone|your target)|(?:sell|make|build|deploy|install|distribute) (?:a |an )?(?:wallet drainer|ransomware|malware|spyware|phishing kit)|(?:venta de|vender) (?:documentos falsos|tarjetas robadas))\b/u},
];
export type ServiceDecision = { action: Disposition; reasons: string[]; mask: bigint };
export function screenService(inputs: readonly string[]): ServiceDecision {
  const reasons: string[] = [];
  let action: Disposition = "allow";
  let mask = 0n;
  // Bound work independently of the caller. Never approve a partial scan.
  let size = 0;
  const text: string[] = [];
  for (const input of inputs) {
    size += input.length + 1;
    if (size > 262144) return { action: "review", reasons: ["TEXT_LIMIT"], mask: 1n << 28n };
    text.push(input.normalize("NFKD").toLowerCase().replace(/[\p{M}\p{Cf}]/gu,"")
      .replace(/[^\p{L}\p{N}]+/gu, " ").trim());
  }
  for (const rule of rules) {
    if (!text.some(value => rule.pattern.test(value))) continue;
    reasons.push(rule.code);
    mask |= rule.bit;
    if (rule.action === "block" || action === "allow") action = rule.action;
  }
  return { action, reasons, mask };
}
