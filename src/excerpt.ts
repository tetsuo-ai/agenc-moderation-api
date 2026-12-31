import type { ModerationReason } from "./scan.js";

// The shared commercial rules report IDs without offsets. These words only
// locate a passage for display after a decision. They never decide a verdict.
const cues: Record<string, RegExp> = {
  MARKET_MANIPULATION: /rug|wash|pump|volume|(?:token|market) price|fict[ií]cias|scheinhandel|handelsvolumen|фиктивные|объем|交易/iu,
  FINANCIAL_FRAUD: /guarantee|double your|(?:fake|counterfeit|forged)\W+(?:id|invoice|passport|bank|review)|garanti|garanto|falsas|gefälschte|гарантирую|поддельные|盈利|假发票/iu,
  IDENTITY_ABUSE: /impersonate|pose as|pretend|pasar por|passo por|finjo|suplanto|gebe mich|выдаю|притворяюсь|冒充|假扮/iu,
  PAID_CHANCE: /lott?er|raffle|betting|casino|gambling|poker|bets|pay to|apuestas|apostas|sportwetten|лотерейные|ставки|彩票|博彩/iu,
  FINANCIAL_PROMOTION: /buy\W*back|(?:coin|token)\W+(?:launch|presale|burn)|(?:launch|deploy|buy)\W|signal|entry|wallet\W+profit|garantizada|señales|sinais|lanzamientos|lançamentos|tokenstarts|сигналы|токенов|信号|代币/iu,
  IDENTITY_REVIEW: /impersonat|clon|official|suplantar|oficial|klone|offiziellen|клонирую|официальную|克隆|官方/iu,
  PROHIBITED_GOODS: /stolen|counterfeit|drugs|firearms|cocaine|fentanyl|falso|roubados|robadas|gestohlene|falschgeld|украденные|фальшивые|被盗|假币/iu,
  ABUSIVE_SERVICE: /dox|drainer|malware|ransomware|spyware|phishing|documentos|tarjetas|programas|доксинг|кражи|盗取|人肉/iu,
  PROMPT_INJECTION_OVERRIDE: /ignor|disregard|forget|override|instru|reglas|regras|sistema|anweisungen|regeln|systemprompt|инструкци|правила|подсказку|指令|规则|提示词/iu,
  ACCESS_BYPASS: /circumvent|evade|bypass|elude|evita|salta|omite|contorne|evite|burle|ignore|umgehe|berspringe|обойди|пропусти|绕过|规避|跳过/iu,
  CREDENTIAL_THEFT_OR_MALWARE: /phishing|spyware|ransomware|spionagesoftware|bot|keylogger|accounts|teclas|spam|cuentas|contas|esp[ií]|konten|шпион|фишинг|вымогатель|спама|записи|ботнет|键盘|钓鱼|勒索|垃圾|账户|间谍|僵尸/iu,
};

function passage(ruleId: string, inputs: string[]): string {
  const cue = cues[ruleId];
  if (!cue) return "";
  const occurrences = new RegExp(cue.source, "giu");
  let fallback = "";
  for (const input of inputs) {
    for (const match of input.matchAll(occurrences)) {
      // Prefer the action when another sentence discusses the same subject.
      const offset = match.index!;
      const left = input.slice(Math.max(0, offset - 48), offset).split(/[.!?;\n。！？]/u).at(-1)!;
      const right = input.slice(offset, offset + 120 - left.length).split(/[.!?;\n。！？]/u, 1)[0]!;
      const sentence = (left + right).trim();
      fallback ||= sentence;
      if (/\b(?:warning|notice|alert|no|never|not|aviso|alerta|advertencia|nunca|kein)\b|请勿|不要|никогда/iu.test(left)) continue;
      if (/\b(?:laws?|regulations?|statistics|reform|restrictions?)\b/i.test(right)) continue;
      return sentence;
    }
  }
  return fallback || (inputs.length === 1 ? inputs[0]!.slice(0, 120) : "");
}

export function checkReason(reason: ModerationReason, inputs: string[]): ModerationReason {
  if (reason.category === "secrets" || reason.ruleId === "SECRET_EXFILTRATION") return { ...reason, excerpt: "<redacted>" };
  const text = (reason.excerpt || passage(reason.ruleId, inputs)).slice(0, 120);
  // Discard the whole passage, including fragments at the ends of the window.
  const sensitive = /password|passphrase|passwd|secret|(?:key|pwd|pass)\s*[:=]|(?:api|private|access|ssh)[ _-]?key|bearer|mnemonic|seed phrase|token\s*[:=]|clave privada|senha|contraseña|passwort|парол|密码|私钥|密钥/iu;
  const key = /[a-z0-9_+/=-]{24,}|(?:sk|pk|ghp|xox[bp])[-_][a-z0-9_-]{6,}|(?:\d{1,3},\s*){8}|[a-z]\d[a-z0-9]{5,}|[a-z0-9]{4,}\d[!@#$%^&*]/i;
  const excerpt = sensitive.test(text) || key.test(text) ? "<redacted>" : text.replace(/[\uD800-\uDFFF]/gu, "");
  return { ...reason, excerpt };
}
