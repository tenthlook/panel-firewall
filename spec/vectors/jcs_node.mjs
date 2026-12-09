// Independent (non-Python) implementation of RFC 8785 for cross-checking trace_sha256. Node >= 18, no dependencies.
// usage: node jcs_node.mjs details.json   -> prints one lowercase hex SHA-256 per detail record, one per line
// usage: node jcs_node.mjs --canon values.json -> prints the canonical form of each value in a JSON array, one per line
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

function jcs(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new Error("non-finite"); return Object.is(v, -0) ? "0" : JSON.stringify(v); }  // ECMAScript Number-to-String
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";      // default sort = UTF-16 code units
}
const [, , a, b] = process.argv;
if (a === "--canon") for (const v of JSON.parse(readFileSync(b, "utf8"))) console.log(jcs(v));
else for (const d of JSON.parse(readFileSync(a, "utf8"))) console.log(createHash("sha256").update(jcs(d), "utf8").digest("hex"));
