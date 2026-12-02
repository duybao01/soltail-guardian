import test from "node:test";
import assert from "node:assert/strict";
import { scoreTokenRisk, simulateSwapGuardrail, runAutonomousPolicyTriage } from "../src/risk-engine.mjs";
import {
  isValidSolanaAddress,
  decodeBase58,
  buildUnsignedMemoTransaction,
  buildVerifiedDevnetAttestationTx,
  SPL_MEMO_PROGRAM_V2,
} from "../src/solana.mjs";
import { handleMcpJsonRpc, MCP_TOOLS } from "../src/mcp.mjs";
import { getSolanaBenchmarks, getSolanaLongTailPools } from "../src/coingecko.mjs";

test("scoreTokenRisk flags active mint/freeze/thin-liquidity traps and rewards clean deep pools", () => {
  const safe = scoreTokenRisk({
    pool: { reserveUsd: 2_500_000, fdvUsd: 50_000_000, volumeUsd: { h24: 1_200_000 }, priceChange: { h1: 1.5, h24: 8 }, txns: { h24Buys: 500, h24Sells: 480 } },
    onchain: { found: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true, top10HoldersPct: 22, top1HolderPct: 5, extensions: [] },
  });
  assert.equal(safe.verdict, "SAFE");
  assert.ok(safe.score >= 90);
  assert.equal(safe.maxSafeTradeUsd, 12500);

  const trap = scoreTokenRisk({
    pool: { reserveUsd: 4500, fdvUsd: 5_000_000, volumeUsd: { h24: 5000 }, priceChange: { h1: 80, h24: 350 }, txns: { h24Buys: 40, h24Sells: 0 } },
    onchain: { found: true, mintAuthorityRevoked: false, freezeAuthorityRevoked: false, mintAuthority: "BadMint", freezeAuthority: "BadFreeze", top10HoldersPct: 88, top1HolderPct: 50, extensions: ["permanentDelegate"] },
  });
  assert.equal(trap.verdict, "DANGER");
  assert.ok(trap.score <= 20);
  assert.ok(trap.findings.some((f) => f.code === "ZERO_SELL_HONEYPOT_SIGNAL"));
  assert.ok(trap.findings.some((f) => f.code === "TOKEN2022_PERMANENT_DELEGATE"));
});

test("simulateSwapGuardrail enforces EXECUTE, SPLIT_ORDERS, and ABORT deterministically", () => {
  const exec = simulateSwapGuardrail({ tradeUsd: 500, reserveUsd: 500_000, riskScore: 85, maxAllowedSlippagePct: 2 });
  assert.equal(exec.recommendedAction, "EXECUTE");

  const split = simulateSwapGuardrail({ tradeUsd: 10_000, reserveUsd: 300_000, riskScore: 85, maxAllowedSlippagePct: 2 });
  assert.equal(split.recommendedAction, "SPLIT_ORDERS");
  assert.ok(split.suggestedChunks >= 3);

  const abort = simulateSwapGuardrail({ tradeUsd: 100, reserveUsd: 500_000, riskScore: 30, maxAllowedSlippagePct: 2 });
  assert.equal(abort.recommendedAction, "ABORT");
});

test("runAutonomousPolicyTriage classifies entries cleanly by policy thresholds", () => {
  const res = runAutonomousPolicyTriage([
    {
      pool: { baseSymbol: "SAFE1", baseMint: "Mint1", reserveUsd: 200_000, priceUsd: 1.2, volumeUsd: { h24: 90_000 } },
      onchain: { found: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true, top10HoldersPct: 25 },
      risk: { score: 92, grade: "A+", verdict: "SAFE", maxSafeTradeUsd: 1000 },
    },
    {
      pool: { baseSymbol: "RUG1", baseMint: "Mint2", reserveUsd: 12_000, priceUsd: 0.001, volumeUsd: { h24: 3000 } },
      onchain: { found: true, mintAuthorityRevoked: false, freezeAuthorityRevoked: true, top10HoldersPct: 85 },
      risk: { score: 32, grade: "F", verdict: "DANGER", maxSafeTradeUsd: 60 },
    },
  ]);
  assert.equal(res.summary.passed, 1);
  assert.equal(res.summary.rejected, 1);
});

test("Solana Base58 validation and pure-JS unsigned SPL Memo transaction builder", () => {
  assert.equal(isValidSolanaAddress("JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"), true);
  assert.equal(isValidSolanaAddress("not-a-solana-address"), false);
  assert.equal(decodeBase58(SPL_MEMO_PROGRAM_V2).length, 32);

  const tx = buildUnsignedMemoTransaction({
    feePayerBase58: "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg",
    recentBlockhashBase58: "11111111111111111111111111111111",
    memoText: "SOLTAIL_TEST|score=95",
  });
  assert.ok(tx.transactionBase64.length > 100);
  assert.equal(tx.memoProgram, SPL_MEMO_PROGRAM_V2);
});

test("MCP JSON-RPC 2.0 server responds cleanly to initialize and tools/list", async () => {
  const init = await handleMcpJsonRpc({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(init.result.serverInfo.name, "soltail-guardian-mcp");

  const list = await handleMcpJsonRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(list.result.tools.length, MCP_TOOLS.length);
  assert.equal(list.result.tools.length, 5);
});

test("LIVE integration: CoinGecko Solana API + Solana Devnet SPL Memo simulateTransaction passes with err=null", async () => {
  const [bench, pools, simTx] = await Promise.all([
    getSolanaBenchmarks(),
    getSolanaLongTailPools("trending", 3),
    buildVerifiedDevnetAttestationTx({
      feePayerBase58: "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg",
      memoText: "SOLTAIL_GUARD_V1|smoke-test|src=CoinGecko",
      simulate: true,
    }),
  ]);
  assert.ok(Number(bench.prices?.solana?.usd) > 0, "CoinGecko SOL USD price must be > 0");
  assert.ok(pools.pools.length >= 1, "CoinGecko On-Chain Solana trending pools must be non-empty");
  assert.equal(simTx.simulation?.err, null, `Solana Devnet simulateTransaction must succeed, got: ${JSON.stringify(simTx.simulation)}`);
  assert.ok(simTx.simulation.logs.some((l) => l.includes("SOLTAIL_GUARD_V1")), "Devnet logs must echo our SPL Memo payload");
});
