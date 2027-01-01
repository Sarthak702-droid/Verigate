import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, createHmac } from "node:crypto";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const manifestPath = resolve(rootDir, "packages/tool-manifests/tools.canonical.json");
const outputPath = resolve(rootDir, "packages/tool-manifests/pins.sha256.json");

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

const secret =
  process.env.TOOL_PIN_HMAC_SECRET || "verigate-dev-tool-pin-secret-change-in-prod-32bytes";

const raw = readFileSync(manifestPath, "utf8");
const tools = JSON.parse(raw) as Array<{
  tool_name: string;
  version: string;
  access_mode: string;
}>;

const now = new Date().toISOString();
const pins = tools.map((tool) => {
  const canonical = canonicalizeJson(tool);
  const schema_sha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
  const hmac_pin = createHmac("sha256", secret).update(canonical, "utf8").digest("hex");
  return {
    tool_name: tool.tool_name,
    version: tool.version,
    access_mode: tool.access_mode,
    schema_sha256,
    hmac_pin,
    pinned_at: now,
  };
});

writeFileSync(outputPath, JSON.stringify({ generated_at: now, algorithm: "RFC8785+SHA256+HMAC-SHA256", pins }, null, 2) + "\n");
console.log(`Generated ${pins.length} cryptographic tool pins -> ${outputPath}`);
