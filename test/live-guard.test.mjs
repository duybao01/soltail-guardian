import test from "node:test";
import assert from "node:assert/strict";
import { executeTokenAudit, handleMcpJsonRpc } from "../src/mcp.mjs";
import { OWNERSHIP_DISCLOSURE, runAutonomousPolicyTriage, scoreTokenRisk, simulateSwapGuardrail } from "../src/risk-engine.mjs";
import { clearSolanaRpcState, inspectSolanaMintOnChain } from "../src/solana.mjs";
import { clearCoingeckoState } from "../src/coingecko.mjs";
import worker from "../src/worker.mjs";

const BONK_MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
const JUP_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
const WALLET_ADDR = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg";

const liveEnv = {
  COINGECKO_API_KEY: process.env.COINGECKO_API_KEY || "",
  COINGECKO_API_TIER: process.env.COINGECKO_API_KEY ? "pro" : "public",
  HELIUS_MAINNET_RPC: process.env.HELIUS_MAINNET_RPC || "",
  SOLANA_MAINNET_RPC: process.env.SOLANA_MAINNET_RPC || "https://solana-rpc.publicnode.com",
};

test("LIVE 1: BONK deep audit verifies owner-grouped holders, LP vault proofs, CoinGecko Analyst+ telemetry, and evidence SHA-256", async () => {
  clearCoingeckoState();
  clearSolanaRpcState();

  const audit = await executeTokenAudit(BONK_MINT, liveEnv);
  assert.equal(audit.onchain.found, true);
  assert.equal(audit.onchain.isMintAccount, true);
  assert.equal(audit.onchain.holderCheckStatus, "VERIFIED");
  assert.ok(audit.onchain.slot > 300_000_000);
  assert.ok(audit.onchain.ownerGroupedTopHolders.length >= 1);
  assert.equal(typeof audit.onchain.rawTop10AccountsPct, "number");
  assert.equal(typeof audit.onchain.ownerGroupedTop10Pct, "number");
  assert.ok(Number.isFinite(audit.onchain.nonLpTop10OwnersPct));
  assert.ok(Number.isFinite(audit.onchain.maxPossibleNonLpTop10Pct));
  assert.ok(audit.onchain.nonLpTop10OwnersPct >= 0);
  assert.ok(audit.onchain.maxPossibleNonLpTop10Pct >= audit.onchain.nonLpTop10OwnersPct);
  assert.ok(audit.onchain.maxPossibleNonLpTop10Pct <= 100);
  if (audit.onchain.holderSampleTruncated) {
    assert.ok(["UNKNOWN", "DANGER"].includes(audit.risk.verdict));
    assert.equal(audit.risk.failClosed, true);
  }
  assert.ok(
    audit.onchain.nonLpTop10OwnersPct <= audit.onchain.ownerGroupedTop10Pct + 0.01,
    `nonLpTop10OwnersPct (${audit.onchain.nonLpTop10OwnersPct}) must be <= ownerGroupedTop10Pct (${audit.onchain.ownerGroupedTop10Pct})`
  );
  assert.ok(audit.token.priceUsd > 0);
  assert.match(audit.evidenceBundle.evidenceSha256, /^[0-9a-f]{64}$/);
  assert.equal(audit.ownershipDisclosure, OWNERSHIP_DISCLOSURE);

  if (liveEnv.COINGECKO_API_KEY) {
    assert.equal(audit.coingeckoTopHolders.status, "AVAILABLE", "CoinGecko Pro top_holders should succeed with Pro key");
    assert.equal(audit.holdersChart7d.status, "AVAILABLE", "CoinGecko Pro holders_chart should succeed with Pro key");
    assert.ok(audit.holdersChart7d.latestCount > 0);
  }
  console.log(
    `# LIVE BONK slot=${audit.onchain.slot} rawTop10=${audit.onchain.rawTop10AccountsPct}% ownerGroupedTop10=${audit.onchain.ownerGroupedTop10Pct}% nonLpTop10=${audit.onchain.nonLpTop10OwnersPct}% lpVaults=${audit.onchain.lpVaultProofs.length} verdict=${audit.risk.verdict} sha256=${audit.evidenceBundle.evidenceSha256.slice(0, 16)}...`
  );
});

test("LIVE pool forensics MCP returns observed JUP trades and canonical evidence hash", async () => {
  clearCoingeckoState();
  const response = await handleMcpJsonRpc({ jsonrpc: "2.0", id: 901, method: "tools/call", params: { name: "inspect_pool_orderflow_forensics", arguments: { mint: JUP_MINT } } }, liveEnv);
  assert.equal(response.error, undefined, response.error?.message);
  const result = response.result.structuredContent;
  assert.equal(result.tradeStatus, "AVAILABLE");
  assert.ok(result.trades.length > 0, "live pool tape must include observed trades");
  assert.match(result.evidenceSha256, /^[0-9a-f]{64}$/);
  console.log(`# LIVE JUP ORDERFLOW trades=${result.trades.length} pool=${result.poolAddress} sha256=${result.evidenceSha256}`);
});

test("LIVE 2: Fail-closed behavior on live JUP market data when holder RPC is unavailable (never SAFE or PASS)", async () => {
  const liveJup = await executeTokenAudit(JUP_MINT, liveEnv);
  assert.equal(liveJup.onchain.found, true);
  assert.equal(liveJup.onchain.holderCheckStatus, "VERIFIED");

  // Simulate holder RPC failure on live JUP market + mint data -> MUST fail closed!
  const degradedOnchain = {
    ...liveJup.onchain,
    holderCheckStatus: "UNAVAILABLE",
    holderCheckError: "Simulated holder RPC timeout",
    nonLpTop10OwnersPct: null,
    top10HoldersPct: null,
  };
  const degradedRisk = scoreTokenRisk({ pool: liveJup.primaryPool, token: liveJup.token, onchain: degradedOnchain });
  assert.equal(degradedRisk.verdict, "UNKNOWN");
  assert.equal(degradedRisk.grade, "UNVERIFIED");
  assert.equal(degradedRisk.failClosed, true);
  assert.equal(degradedRisk.maxSafeTradeUsd, 0);

  const triage = runAutonomousPolicyTriage([
    { pool: liveJup.primaryPool, onchain: degradedOnchain, risk: degradedRisk, evidenceBundle: liveJup.evidenceBundle },
  ]);
  assert.equal(triage.summary.passed, 0, "Unverified holder concentration MUST NEVER PASS autonomous triage");
  assert.equal(triage.decisions[0].decision, "WATCH");

  const guardrail = simulateSwapGuardrail({
    tradeUsd: 1000,
    audit: { ...liveJup, risk: degradedRisk },
  });
  assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
});

test("LIVE 3: Non-mint Solana account is rejected cleanly by live RPC inspector", async () => {
  const nonMint = await inspectSolanaMintOnChain(WALLET_ADDR, liveEnv);
  assert.equal(nonMint.found, false);
  assert.equal(nonMint.isMintAccount, false);
  assert.equal(nonMint.holderCheckStatus, "UNAVAILABLE");
});

test("LIVE 4: Local MCP dispatcher and Worker Blink simulation call live Solana Mainnet RPC and CoinGecko", async () => {
  const origin = "https://soltail-guardian.tranduybaocloud2026.workers.dev";
  const mcpRes = await handleMcpJsonRpc(
    { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "audit_solana_token", arguments: { mint: JUP_MINT } } },
    liveEnv,
    origin
  );
  assert.equal(mcpRes.result.isError, undefined);
  const bundle = mcpRes.result.structuredContent.evidenceBundle;
  assert.match(bundle.evidenceSha256, /^[0-9a-f]{64}$/);
  assert.equal(bundle.holderCheckStatus, "VERIFIED");
  assert.equal(bundle.ownershipDisclosure, OWNERSHIP_DISCLOSURE);

  const simRes = await worker.fetch(new Request(`${origin}/api/actions/simulate?mint=${JUP_MINT}`), liveEnv);
  assert.equal(simRes.status, 200);
  const sim = await simRes.json();
  assert.equal(sim.ok, true);
  assert.equal(sim.network, "solana-mainnet-beta");
  assert.equal(sim.mainnetTransaction.simulation.err, null);
  assert.ok(
    sim.mainnetTransaction.simulation.logs.some((l) => l.includes("SOLTAIL_GUARD_V2") && l.includes(sim.evidenceSha256)),
    "Solana Mainnet simulation logs must echo SOLTAIL_GUARD_V2 and full 64-hex evidenceSha256"
  );
  console.log(`# LIVE MAINNET BLINK SIM units=${sim.mainnetTransaction.simulation.unitsConsumed} sha256=${sim.evidenceSha256}`);
});
