#!/usr/bin/env node
// mcp-manifest-scan.mjs: CLI for MCP tool-manifest poisoning, shadowing, and
// SHA-256 schema rug-pull scanning with OASIS SARIF 2.1.0 output.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  createManifestPinSet,
  scanManifestPathsToSarif,
} from "../src/toolManifestScanner.js";

const EXIT = { ok: 0, findingsOrUsage: 1, error: 2 };

export const MANIFEST_CLI_USAGE = [
  "Usage:",
  "  mcp-manifest-scan scan <paths...> [--format sarif|json|text] [--pins lock.json]",
  "                                    [--disallow-unpinned] [--base-dir dir]",
  "                                    [--out file] [--exit-zero]",
  "  mcp-manifest-scan pin <paths...> [--out lock.json]",
  "",
  "Audits MCP tools/list manifests for prompt injection, Unicode smuggling,",
  "exfiltration parameter sinks, cross-server tool shadowing, and schema rug-pulls.",
  "Matched secret or payload strings are never echoed.",
].join("\n");

function parseArgs(argv) {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    return { help: true };
  }
  const sub = argv[0];
  if (sub !== "scan" && sub !== "pin") {
    return { error: `unknown subcommand "${sub}"` };
  }
  const opts = {
    sub,
    targets: [],
    format: "sarif",
    pinsPath: null,
    disallowUnpinned: false,
    baseDir: process.cwd(),
    outPath: null,
    exitZero: false,
  };
  const takesValue = new Set(["--format", "--pins", "--base-dir", "--out"]);

  for (let i = 1; i < argv.length; i += 1) {
    let arg = argv[i];
    let inline;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) {
        inline = arg.slice(eq + 1);
        arg = arg.slice(0, eq);
      }
    }
    if (arg === "--disallow-unpinned" && inline === undefined) {
      opts.disallowUnpinned = true;
    } else if (arg === "--exit-zero" && inline === undefined) {
      opts.exitZero = true;
    } else if (takesValue.has(arg)) {
      const val = inline !== undefined ? inline : argv[++i];
      if (val === undefined || val === "" || (inline === undefined && val.startsWith("--"))) {
        return { error: `${arg} needs a value` };
      }
      if (arg === "--format") opts.format = val;
      else if (arg === "--pins") opts.pinsPath = val;
      else if (arg === "--base-dir") opts.baseDir = val;
      else if (arg === "--out") opts.outPath = val;
    } else if (arg.startsWith("--")) {
      return { error: `unknown option "${arg}"` };
    } else {
      opts.targets.push(arg);
    }
  }

  if (opts.targets.length === 0) {
    return { error: `${sub} requires at least one manifest path` };
  }
  if (sub === "scan" && !["sarif", "json", "text"].includes(opts.format)) {
    return { error: `unsupported --format "${opts.format}" (expected sarif, json, or text)` };
  }
  return opts;
}

export function runCli(argv) {
  const opts = parseArgs(argv);
  if (opts.help) return { code: EXIT.findingsOrUsage, stdout: "", stderr: `${MANIFEST_CLI_USAGE}\n` };
  if (opts.error) return { code: EXIT.findingsOrUsage, stdout: "", stderr: `mcp-manifest-scan: ${opts.error}\n${MANIFEST_CLI_USAGE}\n` };

  for (const t of opts.targets) {
    if (!fs.existsSync(path.resolve(t))) {
      return { code: EXIT.error, stdout: "", stderr: "mcp-manifest-scan: target path does not exist\n" };
    }
  }

  if (opts.sub === "pin") {
    try {
      const mergedPins = {};
      for (const target of opts.targets) {
        const resolved = path.resolve(target);
        const content = fs.readFileSync(resolved, "utf8");
        const fallbackServer = path.basename(resolved, path.extname(resolved));
        const pinSet = createManifestPinSet(content, { defaultServerName: fallbackServer });
        Object.assign(mergedPins, pinSet.pins);
      }
      const doc = JSON.stringify({ version: 1, pins: mergedPins }, null, 2) + "\n";
      if (opts.outPath) {
        fs.writeFileSync(path.resolve(opts.outPath), doc, "utf8");
      }
      return {
        code: EXIT.ok,
        stdout: doc,
        stderr: `mcp-manifest-scan: pinned ${Object.keys(mergedPins).length} tool definition(s)\n`,
      };
    } catch {
      return { code: EXIT.error, stdout: "", stderr: "mcp-manifest-scan: failed to generate manifest pins\n" };
    }
  }

  let baselinePins = null;
  if (opts.pinsPath) {
    try {
      baselinePins = JSON.parse(fs.readFileSync(path.resolve(opts.pinsPath), "utf8"));
    } catch {
      return { code: EXIT.error, stdout: "", stderr: "mcp-manifest-scan: invalid or unreadable --pins file\n" };
    }
  }

  let report;
  try {
    report = scanManifestPathsToSarif(opts.targets, {
      baseDir: opts.baseDir,
      baselinePins,
      allowUnpinnedTools: !opts.disallowUnpinned,
    });
  } catch {
    return { code: EXIT.error, stdout: "", stderr: "mcp-manifest-scan: scan failed\n" };
  }

  let stdout;
  if (opts.format === "sarif") {
    stdout = JSON.stringify(report.sarif, null, 2) + "\n";
  } else if (opts.format === "json") {
    stdout = JSON.stringify({
      scannedFiles: report.scannedFiles,
      toolsScanned: report.toolsScanned,
      findingsCount: report.findingsCount,
      errorCount: report.errorCount,
      warningCount: report.warningCount,
      findings: report.findings,
    }, null, 2) + "\n";
  } else {
    const lines = report.findings.map(
      (f) => `${f.uri}:${f.startLine}:${f.startColumn} [${f.level}] ${f.ruleId}: ${f.message}`,
    );
    lines.push(`scanned ${report.scannedFiles} file(s), ${report.toolsScanned} tool(s): ${report.findingsCount} finding(s)`);
    stdout = lines.join("\n") + "\n";
  }

  if (opts.outPath) {
    try {
      fs.writeFileSync(path.resolve(opts.outPath), stdout, "utf8");
    } catch {
      return { code: EXIT.error, stdout: "", stderr: "mcp-manifest-scan: failed to write --out file\n" };
    }
  }

  const code = opts.exitZero || report.findingsCount === 0 ? EXIT.ok : EXIT.findingsOrUsage;
  return {
    code,
    stdout,
    stderr: `mcp-manifest-scan: scanned ${report.scannedFiles} file(s), ${report.toolsScanned} tool(s), ${report.findingsCount} finding(s)\n`,
  };
}

const isMain = process.argv[1] && fs.existsSync(process.argv[1]) &&
  fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  const res = runCli(process.argv.slice(2));
  process.stdout.write(res.stdout);
  process.stderr.write(res.stderr);
  process.exitCode = res.code;
}
