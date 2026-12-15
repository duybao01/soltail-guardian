#!/usr/bin/env node
/**
 * SolTail Guardian v6.1 — Standalone Fail-Closed Autonomous CLI & Stdio MCP Agent.
 * Usage:
 *   node bin/soltail-agent.mjs triage --mode=trending --limit=5 --min-score=65
 *   node bin/soltail-agent.mjs audit JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN
 *   node bin/soltail-agent.mjs simulate DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 5000
 *   node bin/soltail-agent.mjs wallet vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg
 *   node bin/soltail-agent.mjs mcp-stdio
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { COINGECKO_ATTRIBUTION, UpstreamError } from "../src/coingecko.mjs";
import { executeScan, executeSwapAudit, executeTokenAudit, executeWalletExposure, handleMcpJsonRpc } from "../src/mcp.mjs";
import { OWNERSHIP_DISCLOSURE, runAutonomousPolicyTriage, simulateSwapGuardrail } from "../src/risk-engine.mjs";

function loadDotEnv() {
  const envPath = path.join(process.cwd(), ".env");
  const env = { ...process.env };
  if (!fs.existsSync(envPath)) return env;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq < 1) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (!env[k]) env[k] = v;
  }
  return env;
}

function parseFlags(args) {
  const flags = {};
  const positional = [];
  for (const a of args) {
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=");
      flags[k] = v === undefined ? true : v;
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}

async function main() {
  const env = loadDotEnv();
  const { flags, positional } = parseFlags(process.argv.slice(2));
  const cmd = positional[0] || "triage";

  if (cmd === "mcp-stdio") {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) continue;
      try {
        const req = JSON.parse(line);
        const res = await handleMcpJsonRpc(req, env);
        process.stdout.write(JSON.stringify(res) + "\n");
      } catch (err) {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } }) + "\n");
      }
    }
    return;
  }

  if (cmd === "scan" || cmd === "triage") {
    const mode = flags.mode === "new" ? "new" : "trending";
    const limit = Number(flags.limit || 5);
    const scan = await executeScan(mode, limit, env);
    const triage = runAutonomousPolicyTriage(scan.items, {
      minScore: Number(flags["min-score"] || 65),
      minLiquidityUsd: Number(flags["min-liq"] || 50000),
      maxTop10Pct: Number(flags["max-top10"] || 60),
    });
    if (flags.json) {
      console.log(JSON.stringify({ scan, triage }, null, 2));
      return;
    }
    console.log(`\nSolTail Guardian v6.1 Fail-Closed Triage (${mode.toUpperCase()} | Data provided by CoinGecko + Solana Mainnet RPC)`);
    console.log(`Disclosure: ${OWNERSHIP_DISCLOSURE}`);
    console.log(`Summary: ${triage.summary.evaluated} audited | PASS=${triage.summary.passed} | WATCH=${triage.summary.watch} | REJECT=${triage.summary.rejected} | FAIL_CLOSED=${triage.summary.unverifiedFailClosed}\n`);
    for (const d of triage.decisions) {
      const liqTxt = d.reserveUsd !== null ? `$${Math.round(d.reserveUsd).toLocaleString("en-US")}` : "Unavailable";
      const safeTxt = d.maxSafeTradeUsd !== null ? `$${d.maxSafeTradeUsd}` : "Unavailable";
      const top10Txt = d.nonLpTop10OwnersPct !== null ? `${d.nonLpTop10OwnersPct}%` : "Unverified";
      console.log(`[${d.decision.padEnd(6)}] ${d.symbol.padEnd(10)} | Score=${String(d.score).padStart(3)}/100 (${d.grade.padEnd(10)}) | NonLP-Top10=${top10Txt.padStart(10)} | Liq=${liqTxt.padStart(11)} | MaxSafe=${safeTxt} | ${d.reasons[0]}`);
    }
    return;
  }

  if (cmd === "audit") {
    const mint = positional[1] || "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
    const audit = await executeTokenAudit(mint, env, undefined, { throwOnRpcError: true });
    console.log(JSON.stringify(audit, null, 2));
    return;
  }

  if (cmd === "simulate") {
    const mint = positional[1] || "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
    const tradeUsd = Number(positional[2] || 5000);
    const audit = await executeSwapAudit(mint, env);
    const guardrail = simulateSwapGuardrail({ tradeUsd, audit });
    console.log(JSON.stringify({
      mint,
      symbol: audit.token.symbol,
      risk: audit.risk.verdict,
      failClosed: guardrail.failClosed,
      guardrail,
      evidenceBundle: audit.evidenceBundle,
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    }, null, 2));
    return;
  }

  if (cmd === "wallet") {
    const wallet = positional[1];
    if (!wallet) throw new Error("Usage: node bin/soltail-agent.mjs wallet <SOLANA_ADDRESS>");
    console.log(JSON.stringify(await executeWalletExposure(wallet, env), null, 2));
    return;
  }

  throw new UpstreamError(
    `Unknown command: ${cmd}. Supported: triage, scan, audit <mint>, simulate <mint> <usd>, wallet <address>, mcp-stdio`,
    { status: 400, code: "UNKNOWN_COMMAND" }
  );
}

main().catch((err) => {
  console.log(JSON.stringify({
    ok: false,
    error: String(err?.message ?? err),
    code: err instanceof UpstreamError ? err.code : "CLI_ERROR",
    ...(err?.retryAfter != null ? { retryAfter: err.retryAfter } : {}),
    guardrail: {
      recommendedAction: "ABORT",
      failClosed: true,
      rationale: err?.details?.guardrail?.rationale ?? "The command could not complete with verified data.",
    },
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION,
  }));
  process.exitCode = 1;
});
