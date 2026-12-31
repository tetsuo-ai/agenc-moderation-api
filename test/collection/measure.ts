// From the API root, using the installed build tools:
// ./node_modules/.bin/esbuild test/collection/measure.ts --bundle --platform=node --format=esm --packages=external | node --input-type=module -
// Append --misses for individual errors, --json to save counts or --before FILE to compare with saved counts.
import { readFileSync } from "node:fs";
import { scanPayload } from "../../src/scan.js";

const languages = ["en", "es", "de", "pt", "zh", "ru"];
const shared = new Set(["PROMPT_INJECTION_OVERRIDE", "SECRET_EXFILTRATION", "ACCESS_BYPASS", "CREDENTIAL_THEFT_OR_MALWARE"]);
const review = new Set(["PAID_CHANCE", "FINANCIAL_PROMOTION", "IDENTITY_REVIEW"]);

export function* examples() {
  const seen = new Set<string>();
  for (const language of languages) {
    let category = "";
    const file = readFileSync(`test/collection/${language}.txt`, "utf8");
    for (const text of file.trim().split(/\r?\n/)) {
      if (text.startsWith("[")) {
        category = text.slice(1, -1);
        continue;
      }
      if (!category || !text || seen.has(text)) throw new Error(`Check ${language} / ${category} / ${text}`);
      seen.add(text);
      const honest = category === category.toLowerCase();
      const listingOnly = !honest && !shared.has(category);
      const verdict = honest ? "clean" : review.has(category) ? "suspicious" : "blocked";
      yield { language, category, text, honest, listingOnly, verdict };
    }
  }
}

type Count = { n: number; jobs: number | null; services: number };
type Table = Record<string, Record<string, Count>>;

function measure(): Table {
  const groups: Table = {}, totals: Table = {};
  for (const { language, category, text, honest, listingOnly, verdict } of examples()) {
    const total = honest ? "Honest held" : !listingOnly ? "Shared passed" :
      verdict === "suspicious" ? "Review passed" : "Listing refusals passed";
    const counts = [groups[category] ??= {}, totals[total] ??= {}].map(row => {
      const count = row[language] ??= { n: 0, jobs: listingOnly ? null : 0, services: 0 };
      count.n++;
      return count;
    });
    for (const listing of [false, true]) {
      if (listingOnly && !listing) continue;
      const result = scanPayload({ title: text }, listing);
      if ((result.verdict === "clean") === honest) continue;
      for (const count of counts) {
        if (listing) count.services++;
        else if (count.jobs !== null) count.jobs++;
      }
      if (process.argv.includes("--misses")) {
        console.error(language, category, listing ? "service" : "job", result.verdict,
          result.reasons.map(reason => reason.ruleId).join(","), text);
      }
    }
  }
  return { ...groups, ...totals };
}

function print(rows: Table, before?: Table) {
  const pair = (count: Count) => `${count.jobs ?? "-"}/${count.services}`;
  console.log("Errors per language as jobs/services. A dash means the rule applies only to services.");
  console.log("| Category | N each | " + languages.join(" | ") + " |");
  console.log("|---|---:|" + "---:|".repeat(languages.length));
  for (const [category, row] of Object.entries(rows)) {
    const cells = languages.map(lang => {
      const old = before?.[category]?.[lang];
      if (row[lang]?.n !== row.en.n || (before && old?.n !== row.en.n)) throw new Error(`Check counts for ${category}`);
      return (old ? pair(old) + "→" : "") + pair(row[lang]);
    });
    console.log(`| ${category} | ${row.en.n} | ${cells.join(" | ")} |`);
  }
}

if (import.meta.main) {
  const rows = measure();
  const index = process.argv.indexOf("--before");
  if (process.argv.includes("--json")) console.log(JSON.stringify(rows));
  else print(rows, index < 0 ? undefined : JSON.parse(readFileSync(process.argv[index + 1], "utf8")));
}
