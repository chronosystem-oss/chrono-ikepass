/*
 * chrono-ikepass
 * report.mjs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

// Prints the scenario x engine table of a run.mjs result directory and exits non-zero when a
// scenario failed or has no result.
//
//   node report.mjs <out-dir> webkit chromium
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { SCENARIOS } from "./run.mjs";

const [outDir, ...engines] = process.argv.slice(2);
const only = (process.env.E2E_ONLY ?? "").split(",").filter(Boolean);
let failed = 0;
const rows = [];
for (const [name, configs] of SCENARIOS) {
  if (only.length && !only.includes(name)) continue;
  const config = configs[0];
  const cells = engines.map((engine) => {
    const file = join(outDir, `${config}-${engine}-${name}.json`);
    if (!existsSync(file)) return (failed++, "MISSING");
    const r = JSON.parse(readFileSync(file, "utf8"));
    if (!r.ok) failed++;
    return r.ok ? `PASS ${(r.ms / 1000).toFixed(1)}s` : `FAIL: ${r.error}`.slice(0, 70);
  });
  rows.push([name, config, ...cells]);
}
const head = ["scenario", "config", ...engines];
const width = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
const line = (r) => `| ${r.map((c, i) => c.padEnd(width[i])).join(" | ")} |`;
console.log(line(head));
console.log(`|${width.map((w) => "-".repeat(w + 2)).join("|")}|`);
for (const r of rows) console.log(line(r));
console.log(failed ? `${failed} failed` : `all ${rows.length * engines.length} passed`);
process.exit(failed ? 1 : 0);
