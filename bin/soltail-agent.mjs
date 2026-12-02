#!/usr/bin/env node
/**
 * SolTail Guardian — Standalone Autonomous CLI & Stdio MCP Agent.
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
import { executeScan, executeTokenAudit, executeWalletExposure, handleMcpJsonRpc } from "../src/mcp.mjs";
import { runAutonomousPolicyTriage, simulateSwapGuardrail } from "../src/risk-engine.mjs";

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
    console.log(`\nSolTail Guardian Autonomous Triage (${mode.toUpperCase()} | Data provided by CoinGecko + Solana RPC)`);
    console.log(`Summary: ${triage.summary.evaluated} audited | PASS=${triage.summary.passed} | WATCH=${triage.summary.watch} | REJECT=${triage.summary.rejected}\n`);
    for (const d of triage.decisions) {
      console.log(`[${d.decision.padEnd(6)}] ${d.symbol.padEnd(10)} | Score=${String(d.score).padStart(3)}/100 (${d.grade.padEnd(2)}) | Liq=$${Math.round(d.reserveUsd).toLocaleString("en-US").padStart(10)} | MaxSafe=$${d.maxSafeTradeUsd} | ${d.reasons[0]}`);
    }
    return;
  }

  if (cmd === "audit") {
    const mint = positional[1] || "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
    const audit = await executeTokenAudit(mint, env);
    console.log(JSON.stringify(audit, null, 2));
    return;
  }

  if (cmd === "simulate") {
    const mint = positional[1] || "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
    const tradeUsd = Number(positional[2] || 5000);
    const audit = await executeTokenAudit(mint, env);
    const guardrail = simulateSwapGuardrail({
      tradeUsd,
      reserveUsd: audit.primaryPool?.reserveUsd ?? audit.token?.totalReserveUsd ?? 0,
      riskScore: audit.risk.score,
    });
    console.log(JSON.stringify({ mint, symbol: audit.token.symbol, risk: audit.risk.verdict, guardrail }, null, 2));
    return;
  }

  if (cmd === "wallet") {
    const wallet = positional[1];
    if (!wallet) throw new Error("Usage: node bin/soltail-agent.mjs wallet <SOLANA_ADDRESS>");
    console.log(JSON.stringify(await executeWalletExposure(wallet, env), null, 2));
    return;
  }

  console.error(`Unknown command: ${cmd}. Supported: triage, scan, audit <mint>, simulate <mint> <usd>, wallet <address>, mcp-stdio`);
  process.exit(1);
}

main().catch((err) => {
  console.error("SolTail Agent Error:", err.message);
  process.exit(1);
});
