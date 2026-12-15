import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import {
  OWNERSHIP_DISCLOSURE,
  canonicalizeJson,
  runAutonomousPolicyTriage,
  scoreTokenRisk,
  sha256Hex,
  simulateSwapGuardrail,
} from "../src/risk-engine.mjs";
import {
  SOLANA_MAINNET_CAIP2,
  SOLANA_MAINNET_GENESIS_HASH,
  SOLANA_MAINNET_RPC,
  SOLANA_MAINNET_FALLBACK_RPC,
  SPL_MEMO_PROGRAM_V2,
  SPL_TOKEN_2022_PROGRAM,
  SPL_TOKEN_PROGRAM,
  SYSTEM_PROGRAM,
  aggregateHoldersByOwner,
  assertSolanaMainnet,
  bigIntToUiNumber,
  buildUnsignedMemoTransaction,
  checkObservedMintSlotStaleness,
  clearSolanaRpcState,
  classifyOwnerOnChain,
  decodeBase58,
  getLatestObservedMintSlot,
  inspectSolanaMintOnChain,
  inspectSolanaWalletHoldings,
  isValidSolanaAddress,
  solanaRpc,
} from "../src/solana.mjs";
import { COINGECKO_ATTRIBUTION, clearCoingeckoState, fetchPoolRecentTrades, fetchUpstreamJson, getSolanaTokenDetail, getSolanaTokenPricesBatch, normalizePool, parseRetryAfterSeconds } from "../src/coingecko.mjs";
import { MCP_TOOLS, executePoolOrderflowForensics, executeScan, executeSwapGuardrail, executeTokenAudit, executeWalletExposure, handleMcpJsonRpc, mapWithConcurrency } from "../src/mcp.mjs";
import { clearJupiterState, fetchJupiterSwapQuote, hasValidJupiterRoutePlan, hasValidOtherAmountThreshold, parseJupiterPriceImpact, USDC_MINT } from "../src/jupiter.mjs";
import { analyzePoolOrderflowForensics } from "../src/risk-engine.mjs";

function jupiterQuoteFixture(overrides = {}) {
  const { inAmount = "1000000000", outAmount = "2000000000", slippageBps = 10 } = overrides;
  return {
    inputMint: USDC_MINT,
    outputMint: JUP_MINT,
    inAmount,
    outAmount,
    otherAmountThreshold: /^\d+$/.test(outAmount) && Number.isInteger(slippageBps)
      ? String((BigInt(outAmount) * BigInt(10_000 - slippageBps) + 9_999n) / 10_000n) : undefined,
    priceImpactPct: "0.0005",
    slippageBps,
    swapMode: "ExactIn",
    routePlan: [
      { percent: 100, swapInfo: { ammKey: SAMPLE_PAYER, label: "Orca Whirlpool", inputMint: USDC_MINT, outputMint: SYSTEM_PROGRAM, inAmount, outAmount: "1000" } },
      { percent: 100, swapInfo: { ammKey: RETAIL_OWNER, label: "Meteora DLMM", inputMint: SYSTEM_PROGRAM, outputMint: JUP_MINT, inAmount: "1000", outAmount } },
    ],
    contextSlot: 481500001,
    ...overrides,
  };
}

test("pool orderflow forensics computes deterministic signals and fails closed below sample threshold", () => {
  const trades = Array.from({ length: 12 }, (_, i) => ({ txHash: "1".repeat(64), trader: `${"1".repeat(31)}${"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[i]}`, kind: i % 2 ? "sell" : "buy", volumeUsd: 10, timestamp: new Date(1_700_000_000_000 + i * 1000).toISOString() }));
  const clean = analyzePoolOrderflowForensics({ status: "AVAILABLE", trades });
  assert.equal(clean.verdict, "CLEAN");
  assert.equal(clean.tradeCount, 12);
  assert.equal(clean.uniqueTraders, 12);
  assert.equal(analyzePoolOrderflowForensics({ status: "AVAILABLE", trades: trades.slice(0, 9) }).verdict, "UNVERIFIED");
  assert.equal(analyzePoolOrderflowForensics({ status: "UNAVAILABLE", trades: [] }).verdict, "UNVERIFIED");
  assert.equal(analyzePoolOrderflowForensics({ status: "AVAILABLE", trades: trades.map((t) => ({ ...t, kind: "buy" })) }).findings[0].code, "ONE_SIDED_BUY_TRAP");
  const sellOnly = analyzePoolOrderflowForensics({ status: "AVAILABLE", trades: trades.slice(0, 10).map((t) => ({ ...t, kind: "sell" })) });
  assert.equal(sellOnly.verdict, "MANIPULATION_RISK");
  assert.equal(sellOnly.findings[0].code, "ONE_SIDED_SELL_PRESSURE");
  assert.equal(sellOnly.failClosed, false);
});

test("pool orderflow fails closed when observed volume overflows finite arithmetic", () => {
  const trades = Array.from({ length: 10 }, (_, i) => ({ trader: `trader-${i}`, kind: i % 2 ? "sell" : "buy", volumeUsd: 1e308 }));
  const result = analyzePoolOrderflowForensics({ status: "AVAILABLE", trades });
  assert.equal(result.verdict, "UNVERIFIED");
  assert.equal(result.failClosed, true);
  assert.equal(result.findings[0].code, "ORDERFLOW_NUMERIC_OVERFLOW");
});

test("Jupiter quote validates exact mints, atomic amounts, impact and route plan", async () => {
  clearJupiterState();
  const request = { inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: 1_000_000_000 };
  const quote = jupiterQuoteFixture();
  const result = await fetchJupiterSwapQuote({ ...request, fetchImpl: async (url, init) => {
    const endpoint = new URL(url);
    assert.equal(endpoint.hostname, "api.jup.ag");
    assert.equal(endpoint.pathname, "/swap/v1/quote");
    assert.deepEqual(Object.fromEntries(endpoint.searchParams), {
      inputMint: request.inputMint, outputMint: request.outputMint, amount: quote.inAmount, swapMode: "ExactIn", slippageBps: "50",
    });
    assert.equal(init.redirect, "manual");
    return Response.json(quote);
  } });
  assert.deepEqual(result, quote);

  for (const overrides of [
    { inputMint: SAMPLE_PAYER }, { outputMint: SAMPLE_PAYER }, { inAmount: "1" }, { inAmount: 1_000_000_000 },
    { outAmount: "0" }, { outAmount: "1.2" }, { priceImpactPct: null }, { priceImpactPct: "" },
    { outAmount: "18446744073709551616" }, { outAmount: "01" }, { priceImpactPct: "Infinity" },
    { priceImpactPct: "-0.1" }, { priceImpactPct: "1.01" }, { routePlan: {} }, { routePlan: [] }, { routePlan: [null] }, { swapMode: "ExactOut" },
    { routePlan: [quote.routePlan[0]] },
    { slippageBps: undefined }, { slippageBps: "10" }, { slippageBps: -1 }, { slippageBps: 1.5 }, { slippageBps: 51 },
  ]) {
    await assert.rejects(fetchJupiterSwapQuote({
      ...request, fetchImpl: async () => Response.json(jupiterQuoteFixture(overrides)),
    }), /invalid quote schema/);
  }
  const maxAmount = "18446744073709551615";
  const maxQuote = jupiterQuoteFixture({ inAmount: maxAmount, outAmount: maxAmount });
  assert.deepEqual(await fetchJupiterSwapQuote({
    ...request, amountAtomic: maxAmount, fetchImpl: async () => Response.json(maxQuote),
  }), maxQuote);
  await assert.rejects(fetchJupiterSwapQuote({
    ...request, amountAtomic: "18446744073709551616", fetchImpl: async () => assert.fail("Unexpected Jupiter request"),
  }), /Invalid Jupiter quote parameters/);
});

test("Jupiter rejects out-of-range route percentages and raw JSON impact numbers", async () => {
  clearJupiterState();
  const quote = jupiterQuoteFixture();
  const [first, last] = quote.routePlan;
  for (const [percent, valid] of [[0, false], [101, false], [1.5, false], ["100", false], [1, false], [100, true]]) {
    assert.equal(hasValidJupiterRoutePlan([{ ...first, percent }, { ...last, percent: 100 }], USDC_MINT, JUP_MINT, quote.inAmount, quote.outAmount), valid);
  }

  const body = JSON.stringify(quote).replace('"priceImpactPct":"0.0005"', '"priceImpactPct":1.00000000000000001');
  assert.equal(JSON.parse(body).priceImpactPct, 1);
  await assert.rejects(fetchJupiterSwapQuote({
    inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: quote.inAmount,
    fetchImpl: async () => new Response(body, { headers: { "Content-Type": "application/json" } }),
  }), /invalid quote schema/);
});

test("Jupiter fetch and guardrail require hop percentages totaling 100 per source mint", async () => {
  clearJupiterState();
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 1_000_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const makeQuote = (firstPercent, secondPercent) => jupiterQuoteFixture({
    routePlan: [
      { percent: firstPercent, swapInfo: { ammKey: SAMPLE_PAYER, inputMint: USDC_MINT, outputMint: JUP_MINT, inAmount: "500000000", outAmount: "1000000000" } },
      { percent: secondPercent, swapInfo: { ammKey: RETAIL_OWNER, inputMint: USDC_MINT, outputMint: JUP_MINT, inAmount: "500000000", outAmount: "1000000000" } },
    ],
  });
  const fetchQuote = (quote) => fetchJupiterSwapQuote({
    inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: quote.inAmount,
    fetchImpl: async () => Response.json(quote),
  });
  const simulate = (jupiterQuote) => simulateSwapGuardrail({ tradeUsd: 1000, audit, jupiterQuote });

  for (const [first, second] of [[1, 99], [50, 50]]) {
    const quote = makeQuote(first, second);
    assert.deepEqual(await fetchQuote(quote), quote);
    assert.equal(simulate(quote).recommendedAction, "EXECUTE");
  }
  const missingAllPercents = jupiterQuoteFixture();
  missingAllPercents.routePlan = missingAllPercents.routePlan.map(({ swapInfo }) => ({ swapInfo }));
  for (const quote of [makeQuote(100, 100), makeQuote(40, 40), makeQuote(100, undefined), missingAllPercents]) {
    await assert.rejects(fetchQuote(quote), /invalid quote schema/);
    const guardrail = simulate(quote);
    assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
    assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(guardrail.failClosed, true);
  }
});

test("Jupiter fetch and execution reject unconserved atomic routes and invalid output thresholds", async (t) => {
  clearJupiterState();
  const quote = jupiterQuoteFixture();
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 1_000_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const [first, last] = quote.routePlan;
  const changeHop = (hop, amounts) => ({ swapInfo: { ...hop.swapInfo, ...amounts } });
  for (const [name, overrides] of [
    ["input amount mismatch", { routePlan: [changeHop(first, { inAmount: "1" }), last] }],
    ["output amount mismatch", { routePlan: [first, changeHop(last, { outAmount: "1" })] }],
    ["intermediate amount mismatch", { routePlan: [first, changeHop(last, { inAmount: "999" })] }],
    ["threshold below minimum", { otherAmountThreshold: "1" }],
    ["threshold above output", { otherAmountThreshold: "2000000001" }],
    ["missing threshold", { otherAmountThreshold: undefined }],
    ["missing route with labels", { routePlan: undefined, routeLabels: ["Orca Whirlpool"] }],
  ]) {
    await t.test(name, async () => {
      const malformed = { ...quote, ...overrides };
      await assert.rejects(fetchJupiterSwapQuote({
        inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: quote.inAmount,
        fetchImpl: async () => Response.json(malformed),
      }), /invalid quote schema/);
      const guardrail = simulateSwapGuardrail({ tradeUsd: 1000, audit, jupiterQuote: malformed });
      assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
      assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(guardrail.failClosed, true);
      assert.equal(guardrail.suggestedChunkUsd, 0);
      assert.equal(guardrail.suggestedChunks, 0);
    });
  }
});

const invalidJupiterQuotes = [
  ["threshold above exact ceiling", { outAmount: "100", otherAmountThreshold: "100", slippageBps: 100 }],
  ["zero threshold for one atomic output", { outAmount: "1", otherAmountThreshold: "0", slippageBps: 200 }],
  ["positive threshold below floor", { outAmount: "3", otherAmountThreshold: "1", slippageBps: 200 }],
  ["missing context slot", { contextSlot: undefined }],
  ["null context slot", { contextSlot: null }],
  ["object context slot", { contextSlot: { slot: "no" } }],
  ["string context slot", { contextSlot: "123" }],
  ["zero context slot", { contextSlot: 0 }],
  ["unsafe context slot", { contextSlot: Number.MAX_SAFE_INTEGER + 1 }],
];

test("Jupiter threshold and decimal impact compare exactly at the upper bound", () => {
  assert.equal(hasValidOtherAmountThreshold("17057460", 100, "16886884"), false);
  assert.equal(hasValidOtherAmountThreshold("17057460", 100, "16886885"), true);
  assert.equal(hasValidOtherAmountThreshold("17057460", 100, "16886886"), true);
  assert.equal(hasValidOtherAmountThreshold("17057460", 100, "16886887"), false);
  assert.equal(hasValidOtherAmountThreshold("100", 100, "100"), false);
  assert.equal(hasValidOtherAmountThreshold("100", 100, "99"), true);
  assert.equal(hasValidOtherAmountThreshold("1", 200, "0"), false);
  assert.equal(hasValidOtherAmountThreshold("1", 200, "1"), true);
  assert.equal(hasValidOtherAmountThreshold("100", 10_000, "1"), false);
  assert.equal(hasValidOtherAmountThreshold("100", 10_000, "0"), true);
  assert.equal(parseJupiterPriceImpact("1.0000000000000001"), null);
  assert.equal(parseJupiterPriceImpact("10000000000000001e-16"), null);
  assert.equal(parseJupiterPriceImpact("1"), 1);
  assert.equal(parseJupiterPriceImpact("1.0000"), 1);
  assert.equal(parseJupiterPriceImpact(".1e+1"), 1);
  assert.equal(parseJupiterPriceImpact("0.0005"), 0.0005);
  assert.equal(parseJupiterPriceImpact("1e-5"), 0.00001);
});

test("Jupiter fetch and guardrail enforce exact threshold and numeric context slot", async (t) => {
  clearJupiterState();
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 5_000_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const fetchQuote = (quote, slippageBps = 200) => fetchJupiterSwapQuote({
    inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: "1000000000", slippageBps,
    fetchImpl: async () => Response.json(quote),
  });
  const simulate = (quote) => simulateSwapGuardrail({
    tradeUsd: 1000, maxAllowedSlippagePct: 2, audit, jupiterQuote: quote,
  });

  for (const [name, overrides] of invalidJupiterQuotes) {
    await t.test(name, async () => {
      const quote = jupiterQuoteFixture(overrides);
      await assert.rejects(fetchQuote(quote), /invalid quote schema/);
      const guardrail = simulate(quote);
      assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
      assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(guardrail.failClosed, true);
    });
  }
  for (const contextSlot of [1, 481499850, 481500152, Number.MAX_SAFE_INTEGER]) {
    const quote = jupiterQuoteFixture({ contextSlot });
    assert.deepEqual(await fetchQuote(quote), quote);
    const guardrail = simulate(quote);
    assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
    assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(guardrail.failClosed, true);
  }
  for (const contextSlot of [481499851, 481500001, 481500151]) {
    const quote = jupiterQuoteFixture({ outAmount: "1", otherAmountThreshold: "1", slippageBps: 200, contextSlot });
    assert.deepEqual(await fetchQuote(quote), JSON.parse(JSON.stringify(quote)));
    assert.equal(simulate(quote).recommendedAction, "EXECUTE");
  }
  const missingAuditSlot = simulateSwapGuardrail({
    tradeUsd: 1000,
    audit: { ...audit, onchain: { slot: undefined } },
    jupiterQuote: jupiterQuoteFixture({ contextSlot: 1 }),
  });
  assert.equal(missingAuditSlot.recommendedAction, "REQUIRE_MANUAL_REVIEW");
  assert.equal(missingAuditSlot.failClosed, true);
  assert.equal(missingAuditSlot.jupiterQuote, undefined);
  const fullSlippage = jupiterQuoteFixture({ outAmount: "1", otherAmountThreshold: "0", slippageBps: 10_000 });
  assert.deepEqual(await fetchQuote(fullSlippage, 10_000), fullSlippage);
});

test("Jupiter blocks redirects and malformed quotes on its sole API host", async () => {
  clearJupiterState();
  const request = { inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: "1000000000" };
  const hosts = [];
  let response;
  const fetchImpl = async (url, init) => {
    assert.equal(init.redirect, "manual");
    const { hostname, pathname } = new URL(url);
    assert.equal(pathname, "/swap/v1/quote");
    hosts.push(hostname);
    return response;
  };
  const getQuote = () => fetchJupiterSwapQuote({ ...request, fetchImpl });
  response = new Response(null, { status: 302, headers: { Location: "https://example.invalid/quote" } });
  await assert.rejects(getQuote(), /api\.jup\.ag redirect blocked/);
  assert.deepEqual(hosts.splice(0), ["api.jup.ag"]);
  response = Response.json(jupiterQuoteFixture({ routePlan: [] }));
  await assert.rejects(getQuote(), /api\.jup\.ag invalid quote schema/);
  assert.deepEqual(hosts.splice(0), ["api.jup.ag"]);
  response = Response.json(jupiterQuoteFixture());
  assert.deepEqual(await getQuote(), jupiterQuoteFixture());
  assert.deepEqual(hosts, ["api.jup.ag"]);
});

test("Jupiter honors per-host 429 and 503 Retry-After and resets cooldowns", async (t) => {
  clearJupiterState();
  t.after(clearJupiterState);
  let now = Date.UTC(2026, 11, 15);
  t.mock.method(Date, "now", () => now);
  const request = { inputMint: USDC_MINT, outputMint: JUP_MINT, amountAtomic: "1000000000" };
  const hosts = [];
  let status;
  let retryAfter;
  const fetchImpl = async (url) => {
    const { hostname } = new URL(url);
    hosts.push(hostname);
    if (status === 200) return Response.json(jupiterQuoteFixture());
    return new Response(null, { status, headers: { "Retry-After": retryAfter } });
  };
  const getQuote = () => fetchJupiterSwapQuote({ ...request, fetchImpl });
  for (const [limitedStatus, retrySeconds] of [[429, 20], [503, 10]]) {
    status = limitedStatus;
    retryAfter = status === 429 ? String(retrySeconds) : new Date(now + retrySeconds * 1000).toUTCString();
    await assert.rejects(getQuote(), new RegExp(`api\\.jup\\.ag HTTP ${status}`));
    assert.deepEqual(hosts.splice(0), ["api.jup.ag"]);
    status = 200;
    now += retrySeconds * 1000 - 1;
    await assert.rejects(getQuote(), /api\.jup\.ag cooldown \(1s\)/);
    assert.deepEqual(hosts, []);
    now++;
    assert.deepEqual(await getQuote(), jupiterQuoteFixture());
    assert.deepEqual(hosts.splice(0), ["api.jup.ag"]);
  }
  status = 429;
  retryAfter = "20";
  await assert.rejects(getQuote(), /HTTP 429/);
  assert.deepEqual(hosts.splice(0), ["api.jup.ag"]);
  clearJupiterState();
  status = 200;
  assert.deepEqual(await getQuote(), jupiterQuoteFixture());
  assert.deepEqual(hosts, ["api.jup.ag"]);
});

test("Jupiter and CPMM preserve positive sub-cent split sizes", () => {
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 10_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const jupiter = simulateSwapGuardrail({
    tradeUsd: 0.01,
    maxAllowedSlippagePct: 0.05,
    audit,
    jupiterQuote: jupiterQuoteFixture({ inAmount: "10000", priceImpactPct: "0.0015", slippageBps: 5 }),
  });
  const cpmm = simulateSwapGuardrail({
    tradeUsd: 0.01,
    maxAllowedSlippagePct: 0.00007,
    audit: { ...audit, primaryPool: { ...audit.primaryPool, dexId: "raydium-cpmm" } },
  });
  for (const guardrail of [jupiter, cpmm]) {
    assert.equal(guardrail.recommendedAction, "SPLIT_ORDERS");
    assert.equal(guardrail.suggestedChunks, 3);
    assert.equal(guardrail.suggestedChunkUsd, 0.003333);
  }
});

test("Jupiter quotes and sizes a single chunk within a fractional atomic USDC budget", async (t) => {
  clearJupiterState();
  t.after(clearJupiterState);
  const quote = jupiterQuoteFixture({ inAmount: "1" });
  const fetchMock = t.mock.method(globalThis, "fetch", async (url) => {
    const endpoint = new URL(url);
    assert.equal(endpoint.hostname, "api.jup.ag");
    assert.equal(endpoint.searchParams.get("amount"), "1");
    return Response.json(quote);
  });
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: quote.contextSlot },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 5_000_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const guardrail = await executeSwapGuardrail({ audit, tradeUsd: 0.0000019 });
  assert.equal(fetchMock.mock.callCount(), 1);
  assert.equal(guardrail.recommendedAction, "EXECUTE");
  assert.equal(guardrail.jupiterQuote.inAmount, "1");
  assert.equal(guardrail.suggestedChunks, 1);
  assert.equal(guardrail.suggestedChunkUsd, 0.000001);
  const overBudget = simulateSwapGuardrail({
    audit, tradeUsd: 0.0000019, jupiterQuote: jupiterQuoteFixture({ inAmount: "2" }),
  });
  assert.equal(overBudget.recommendedAction, "REQUIRE_MANUAL_REVIEW");
});

test("Jupiter and CPMM guardrails reject sub-atomic USDC trades and CPMM splits", () => {
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 10_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const jupiterQuote = jupiterQuoteFixture({ inAmount: "1" });
  const cpmmAudit = { ...audit, primaryPool: { ...audit.primaryPool, dexId: "raydium-cpmm" } };
  assert.equal(simulateSwapGuardrail({ tradeUsd: 1e-6, audit, jupiterQuote }).recommendedAction, "EXECUTE");
  const cpmmSplit = simulateSwapGuardrail({ tradeUsd: 1e-6, audit: cpmmAudit, maxAllowedSlippagePct: 1.5e-8 });
  assert.match(cpmmSplit.rationale, /cannot be split into executable >= 1 atomic USDC/);
  for (const result of [
    simulateSwapGuardrail({ tradeUsd: 6e-7, audit, jupiterQuote }),
    simulateSwapGuardrail({ tradeUsd: 6e-7, audit: cpmmAudit }),
    cpmmSplit,
  ]) {
    assert.equal(result.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(result.failClosed, true);
    assert.equal(result.suggestedChunks, 0);
    assert.equal(result.suggestedChunkUsd, 0);
    assert.match(result.rationale, /1 atomic USDC/);
  }
});

test("Jupiter CLMM requires at least one atomic USDC per suggested split", () => {
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 10_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  for (const atomicTrade of [1, 2, 3]) {
    const guardrail = simulateSwapGuardrail({
      tradeUsd: atomicTrade / 1_000_000,
      maxAllowedSlippagePct: 0.5,
      audit,
      jupiterQuote: jupiterQuoteFixture({ inAmount: String(atomicTrade), priceImpactPct: "0.012", slippageBps: 50 }),
    });
    assert.equal(guardrail.slippageModel, "JUPITER_EXECUTABLE_QUOTE");
    if (atomicTrade === 3) {
      assert.equal(guardrail.recommendedAction, "SPLIT_ORDERS");
      assert.equal(guardrail.failClosed, false);
      assert.equal(guardrail.suggestedChunks, 3);
      assert.equal(guardrail.suggestedChunkUsd, 0.000001);
    } else {
      assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(guardrail.failClosed, true);
      assert.equal(guardrail.suggestedChunks, 0);
      assert.equal(guardrail.suggestedChunkUsd, 0);
      assert.match(guardrail.rationale, /cannot be split into executable >= 1 atomic USDC/);
    }
  }
});

test("Jupiter CLMM impact drives slippage actions and preserves fail-closed token risk", () => {
  const audit = {
    token: { mint: JUP_MINT },
    onchain: { slot: 481500001 },
    primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-clmm", reserveUsd: 1_000_000 },
    risk: { verdict: "SAFE", score: 90 },
  };
  const simulate = (jupiterQuote, risk = audit.risk, maxAllowedSlippagePct = 2) =>
    simulateSwapGuardrail({ tradeUsd: 1000, audit: { ...audit, risk }, jupiterQuote, maxAllowedSlippagePct });
  const low = simulate(jupiterQuoteFixture());
  assert.equal(low.recommendedAction, "EXECUTE");
  assert.equal(low.slippageModel, "JUPITER_EXECUTABLE_QUOTE");
  assert.equal(low.failClosed, false);
  assert.equal(low.estimatedPriceImpactPct, 0.05);
  assert.equal(low.priceImpactPct, 0.05);
  assert.equal(low.estimatedSlippagePct, 0.05);
  assert.equal(low.quotedSlippageTolerancePct, 0.1);
  assert.equal(low.quotedSlippageBps, 10);
  assert.match(low.rationale, /price impact 0\.05%.*Jupiter quote max slippage tolerance 10 bps/);
  assert.equal(low.suggestedChunks, 1);
  assert.equal(low.suggestedChunkUsd, 1000);
  assert.deepEqual(low.jupiterQuote, {
    inputMint: USDC_MINT, outputMint: JUP_MINT, inAmount: "1000000000", outAmount: "2000000000",
    priceImpactBps: 5, routeLabels: ["Orca Whirlpool", "Meteora DLMM"], contextSlot: 481500001,
  });
  const high = simulate(jupiterQuoteFixture({ priceImpactPct: "0.05" }));
  assert.equal(high.recommendedAction, "SPLIT_ORDERS");
  assert.equal(high.suggestedChunks, 3);
  assert.equal(high.suggestedChunkUsd, 333.33);
  assert.equal(simulate(jupiterQuoteFixture({ priceImpactPct: "0.05", slippageBps: 1 }), audit.risk, 0.01).suggestedChunks, 20);
  assert.equal(simulate(jupiterQuoteFixture({ priceImpactPct: "0.15" })).recommendedAction, "ABORT");
  for (const risk of [
    { verdict: "UNKNOWN", score: 50 }, { verdict: "SAFE", score: null },
    { verdict: "CAUTION", score: 70, failClosed: true }, { verdict: "DANGER", score: 90 },
  ]) {
    const result = simulate(jupiterQuoteFixture(), risk);
    assert.equal(result.recommendedAction, risk.verdict === "DANGER" ? "ABORT" : "REQUIRE_MANUAL_REVIEW");
    assert.equal(result.failClosed, true);
    assert.equal(result.estimatedPriceImpactPct, 0.05);
    assert.deepEqual(result.jupiterQuote, low.jupiterQuote);
  }
  const labelsOnly = simulate(jupiterQuoteFixture({ routePlan: undefined, routeLabels: ["Orca Whirlpool"] }), audit.risk, 0.1);
  assert.equal(labelsOnly.recommendedAction, "REQUIRE_MANUAL_REVIEW");
  assert.equal(labelsOnly.jupiterQuote, undefined);
  const [firstHop, lastHop] = jupiterQuoteFixture().routePlan;
  const hop = (inputMint, outputMint) => ({ ...firstHop, swapInfo: { ...firstHop.swapInfo, inputMint, outputMint } });
  const direct = { percent: 25, swapInfo: { ...hop(USDC_MINT, JUP_MINT).swapInfo, inAmount: "250000000", outAmount: "500000000" } };
  const directOnly = { ...direct, percent: 100 };
  const splitFirst = { percent: 50, swapInfo: { ...firstHop.swapInfo, inAmount: "500000000" } };
  const splitLast = { ...lastHop, swapInfo: { ...lastHop.swapInfo, outAmount: "1000000000" } };
  assert.equal(simulate(jupiterQuoteFixture({
    routePlan: [splitLast, direct, splitFirst, { ...direct, swapInfo: { ...direct.swapInfo, ammKey: RETAIL_OWNER } }],
  })).recommendedAction, "EXECUTE");
  for (const quote of [
    null,
    ...[
      { inputMint: SAMPLE_PAYER }, { outputMint: SAMPLE_PAYER }, { inAmount: "1" },
      { outAmount: "18446744073709551616" }, { outAmount: "01" }, { routePlan: [null] }, { swapMode: "ExactOut" },
      { routePlan: [], routeLabels: ["Orca Whirlpool"] },
      { routePlan: null, routeLabels: ["Orca Whirlpool"] },
      { routePlan: [directOnly, hop(JUP_MINT, USDC_MINT)], routeLabels: ["Orca Whirlpool"] },
      { routePlan: [directOnly, hop(JUP_MINT, SYSTEM_PROGRAM)] },
      { routePlan: [direct, { ...firstHop, percent: 75 }] },
      { routePlan: [directOnly, hop(RETAIL_OWNER, JUP_MINT)] },
      { routePlan: [firstHop, { ...lastHop, percent: 50 }, { ...hop(SYSTEM_PROGRAM, SYSTEM_PROGRAM), percent: 50 }] },
      { routePlan: [firstHop, { ...lastHop, percent: 50 },
        { ...hop(SYSTEM_PROGRAM, RETAIL_OWNER), percent: 50 },
        { percent: 100, swapInfo: { ...hop(RETAIL_OWNER, SYSTEM_PROGRAM).swapInfo, inAmount: "1000", outAmount: "1000000000" } }] },
      { routePlan: [jupiterQuoteFixture().routePlan[0]], routeLabels: ["Orca Whirlpool"] },
      { priceImpactPct: 0.001 }, { priceImpactPct: -1 }, { priceImpactPct: Infinity },
      { slippageBps: 50 }, { slippageBps: undefined },
      { slippageBps: "10" }, { slippageBps: -1 }, { slippageBps: 1.5 },
    ].map(jupiterQuoteFixture),
  ]) {
    const result = simulate(quote, audit.risk, 0.1);
    assert.equal(result.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(result.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
    assert.equal(result.estimatedPriceImpactPct, null);
    assert.equal(result.failClosed, true);
  }
  assert.equal(simulate(jupiterQuoteFixture({ slippageBps: 0 }), audit.risk, 0.009).slippageModel,
    "CONCENTRATED_LIQUIDITY_UNVERIFIED");
});

test("dashboard script compiles and escapes all five HTML special characters", () => {
  const html = renderDashboardHtml();
  assert.ok(html.includes('<option value="3" selected>Audit 3 pools (fast)</option>'));
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  assert.doesNotThrow(() => new Function(script));
  const escDefinition = script.match(/^const esc = .*$/m)[0];
  assert.equal(runInNewContext(escDefinition + "\nesc(input);", { input: "&<>\"'" }), "&amp;&lt;&gt;&quot;&#39;");
});

test("triage and audit display verified Top-20 bounds alongside the sampled percentage", async () => {
  const html = renderDashboardHtml();
  const triage = html.slice(html.indexOf("async function runTriage() {"), html.indexOf("window.jumpAudit ="));
  const audit = html.slice(html.indexOf("async function runAudit() {"), html.indexOf("async function runBlinkSim()"));
  const pool = { baseMint: JUP_MINT, baseSymbol: "JUP", reserveUsd: 500_000 };
  const onchain = {
    found: true, holderCheckStatus: "VERIFIED", holderSampleTruncated: true, nonLpTop10OwnersPct: 9.09,
    maxPossibleNonLpTop10Pct: 90.91, mintAuthorityRevoked: true, freezeAuthorityRevoked: true,
  };
  const risk = scoreTokenRisk({ pool, onchain });
  const items = [{ pool, onchain, risk }];
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: id === "audit-mint" ? JUP_MINT : "3", innerHTML: "" });
    return elements.get(id);
  };
  const context = {
    $: element, window: {}, esc: (value) => String(value ?? ""), fmtUsd: String, fmtPct: (value) => value + "%",
    fetch: async (path) => ({
      ok: true,
      json: async () => {
        if (path.startsWith("/api/triage?")) return { items, triage: runAutonomousPolicyTriage(items) };
        if (path.startsWith("/api/audit/")) return { token: { name: "Jupiter", symbol: "JUP" }, onchain, risk };
        if (path.startsWith("/api/forensics/")) return { forensics: {} };
        assert.match(path, /^\/api\/simulate\?/);
        return {};
      },
    }),
  };
  await runInNewContext(triage + audit + "\n(async () => { await runTriage(); await runAudit(); })();", context);
  const label = /9\.09%<\/b> · Top-20 RPC verified · fail-closed bounds/;
  assert.match(element("triage-body").innerHTML, label);
  assert.match(element("audit-output").innerHTML, label);
  assert.doesNotMatch(element("triage-body").innerHTML, /holder concentration unverified/);
  assert.equal(risk.failClosed, true);
  assert.equal(context.window.__LAST_TRIAGE__.triage.decisions[0].decision, "WATCH");
});

test("bounded audit mapper preserves input order with at most two audits in flight", async () => {
  const inputs = [1, 2, 3, 4, 5, 6];
  let inFlight = 0;
  let peak = 0;
  const result = await mapWithConcurrency(inputs, 2, async (input) => {
    peak = Math.max(peak, ++inFlight);
    await new Promise((resolve) => setImmediate(resolve));
    inFlight--;
    return input * 10;
  });
  assert.equal(peak, 2);
  assert.deepEqual(result, [10, 20, 30, 40, 50, 60]);
  assert.deepEqual(await mapWithConcurrency([], 2, () => assert.fail("Unexpected audit")), []);
});

test("pool trades reject non-Solana transaction signatures as malformed", async (t) => {
  clearCoingeckoState();
  t.mock.method(globalThis, "fetch", async () => Response.json({ data: [
    { attributes: { tx_hash: "tx0", tx_from_address: SAMPLE_PAYER, kind: "buy", volume_in_usd: "10", block_timestamp: "2024-01-01T00:00:00Z" } },
    { attributes: { tx_hash: "1".repeat(64), tx_from_address: SAMPLE_PAYER, kind: "buy", volume_in_usd: "10", block_timestamp: "2024-01-01T00:00:00Z" } },
  ] }));
  const result = await fetchPoolRecentTrades(SAMPLE_PAYER);
  assert.deepEqual(result.malformedTradeIndexes, [0]);
  assert.equal(result.trades.length, 1);
  assert.equal(result.trades[0].txHash, "1".repeat(64));
});

test("audit UI preserves audit and guardrail when forensics returns an HTTP error", async () => {
  const html = renderDashboardHtml();
  const start = html.indexOf("async function runAudit() {");
  const end = html.indexOf("async function runBlinkSim()", start);
  assert.ok(start >= 0 && end > start, "dashboard must expose the audit handler");
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: id === "audit-mint" ? JUP_MINT : "2500", innerHTML: "", disabled: false });
    return elements.get(id);
  };
  const audit = {
    token: { name: "Jupiter", symbol: "JUP", gtScore: 80, coingeckoCoinId: "jupiter" },
    risk: { verdict: "CAUTION", score: 70, grade: "B", findings: [] },
    holdersChart7d: { status: "UNAVAILABLE", reason: "No chart" },
    coingeckoTopHolders: { status: "UNAVAILABLE" },
    evidenceBundle: { evidenceSha256: "hash" },
    primaryPool: null,
    onchain: { holderCheckStatus: "UNAVAILABLE", lpVaultProofs: [] },
    solanaBlink: { actionUrl: "action", dialToPreview: "preview" },
  };
  const responses = [
    { ok: true, json: async () => audit },
    { ok: true, json: async () => ({ guardrail: {
      recommendedAction: "REQUIRE_MANUAL_REVIEW", rationale: "Review", suggestedChunks: 1, suggestedChunkUsd: 2500,
      slippageModel: "JUPITER_EXECUTABLE_QUOTE", jupiterQuote: { routeLabels: ["Orca Whirlpool", "Meteora DLMM"], priceImpactBps: 5 },
    } }) },
    { ok: false, status: 503, json: async () => ({ error: "upstream unavailable" }) },
  ];
  const context = {
    $: element,
    fetch: async () => responses.shift(),
    esc: (value) => String(value ?? ""),
    fmtUsd: (value) => String(value ?? "Unavailable"),
    fmtPct: (value) => String(value ?? "Unavailable"),
    window: {},
    Number,
    encodeURIComponent,
  };
  runInNewContext(html.slice(start, end) + "\nrunAudit();", context);
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(element("audit-output").innerHTML, /Jupiter \(JUP\)/);
  assert.match(element("audit-output").innerHTML, /REQUIRE_MANUAL_REVIEW/);
  assert.match(element("audit-output").innerHTML, /JUPITER_EXECUTABLE_QUOTE/);
  assert.match(element("audit-output").innerHTML, /Orca Whirlpool → Meteora DLMM · Price impact: 5 bps/);
  assert.match(element("audit-output").innerHTML, /Pool Orderflow Forensics · UNVERIFIED/);
  assert.match(element("audit-output").innerHTML, /Forensics endpoint returned HTTP 503/);
  assert.equal(context.window.__LAST_AUDIT__.audit, audit);
  assert.equal(element("btn-audit").disabled, false);
});

test("audit UI renders an ABORT guardrail when simulation returns HTTP 503", async () => {
  const html = renderDashboardHtml();
  const start = html.indexOf("async function runAudit() {");
  const end = html.indexOf("async function runBlinkSim()", start);
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: id === "audit-mint" ? JUP_MINT : "2500", innerHTML: "" });
    return elements.get(id);
  };
  const responses = [
    Response.json({ token: { name: "Jupiter", symbol: "JUP" }, risk: { verdict: "CAUTION", findings: [] } }),
    Response.json({ error: "RPC unavailable", guardrail: { recommendedAction: "EXECUTE" } }, { status: 503 }),
    Response.json({ forensics: { verdict: "UNVERIFIED" } }),
  ];
  const context = {
    $: element,
    fetch: async () => responses.shift(),
    esc: (value) => String(value ?? ""),
    fmtUsd: (value) => String(value ?? "Unavailable"),
    fmtPct: (value) => String(value ?? "Unavailable"),
    window: {},
  };
  await runInNewContext(html.slice(start, end) + "\nrunAudit();", context);
  assert.match(element("audit-output").innerHTML, /<span class="badge REJECT">ABORT<\/span>/);
  assert.doesNotMatch(element("audit-output").innerHTML, /\bEXECUTE\b/);
  assert.match(element("audit-output").innerHTML, /<div class="sub" style="margin-top:8px">RPC unavailable<\/div>/);
  assert.equal(context.window.__LAST_AUDIT__.guardrail.failClosed, true);
});

test("pool orderflow forensics verifies an explicit pool belongs to the supplied mint", async (t) => {
  clearCoingeckoState();
  const calls = [];
  t.mock.method(globalThis, "fetch", async (input) => {
    const url = new URL(String(input));
    calls.push(url.pathname);
    if (url.pathname.includes("/tokens/")) {
      return Response.json({
        data: { attributes: { name: "Jupiter", symbol: "JUP" } },
        included: [{ type: "pool", id: `solana_${SAMPLE_PAYER}`, attributes: { address: SAMPLE_PAYER }, relationships: {} }],
      });
    }
    if (url.pathname.endsWith("/trades")) {
      return Response.json({ data: [] });
    }
    assert.fail(`Unexpected upstream request: ${url.pathname}`);
  });

  await assert.rejects(
    executePoolOrderflowForensics({ mint: JUP_MINT, poolAddress: ORCA_PROGRAM }),
    (error) => error.code === "POOL_MINT_MISMATCH" && error.status === 400,
  );
  assert.equal(calls.length, 1);
  assert.match(calls[0], /\/tokens\//);

  const result = await executePoolOrderflowForensics({ mint: JUP_MINT, poolAddress: SAMPLE_PAYER });
  assert.equal(result.mint, JUP_MINT);
  assert.equal(result.poolAddress, SAMPLE_PAYER);
  assert.equal(calls.length, 2);
  assert.ok(calls[1].endsWith(`/pools/${SAMPLE_PAYER}/trades`));
});
import { renderDashboardHtml } from "../src/ui.mjs";
import worker from "../src/worker.mjs";

const JUP_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
const SAMPLE_PAYER = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg";
const ORCA_PROGRAM = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
const RAYDIUM_V4_AUTH = "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1";
const WHALE_OWNER = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const ORCA_VAULT = SAMPLE_PAYER;
const ORCA_VAULT_OWNER = "Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE";
const RETAIL_OWNER = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const VERIFIED_MINT_INFO = { decimals: 6, isInitialized: true, mintAuthority: null, freezeAuthority: null, supply: "1000000000000" };
const RPC_URL = "https://rpc.example.test";
const RPC_ENV = { HELIUS_MAINNET_RPC: RPC_URL };
const TEST_ORIGIN = "https://worker.example.test";

function rpcResult(result) {
  const contextual = result && typeof result === "object" && Array.isArray(result.value) && !result.context
    ? { context: { slot: 100 }, ...result } : result;
  return Response.json({ jsonrpc: "2.0", id: 1, result: contextual });
}

function parsedMintAccount(info = VERIFIED_MINT_INFO) {
  return { owner: SPL_TOKEN_PROGRAM, data: { parsed: { type: "mint", info } } };
}

function simulateWithPool({ reserveUsd, riskScore, riskVerdict, failClosed, ...options }) {
  return simulateSwapGuardrail({
    ...options,
    audit: { primaryPool: { poolAddress: SAMPLE_PAYER, reserveUsd, dexId: "raydium-cpmm" }, risk: { score: riskScore, verdict: riskVerdict, failClosed } },
  });
}

function parsedTokenAccount(owner, amount, program = SPL_TOKEN_PROGRAM, mint = JUP_MINT) {
  return { owner: program, data: { parsed: { type: "account", info: { mint, owner, tokenAmount: { amount } } } } };
}

function poolBinary(length, discriminator, keys) {
  const bytes = Buffer.alloc(length);
  bytes.set(discriminator);
  for (const [offset, address] of keys) bytes.set(decodeBase58(address), offset);
  return [bytes.toString("base64"), "base64"];
}

function orcaPool(mint = JUP_MINT) {
  return {
    owner: ORCA_PROGRAM,
    data: poolBinary(653, [63, 149, 209, 12, 225, 128, 99, 9], [[101, mint], [133, ORCA_VAULT]]),
  };
}

function mcpToolCall(name, args) {
  return { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } };
}

test("CPMM floors split chunk USD before the chunk can exceed the slippage limit", () => {
  const reserveUsd = 10112;
  const limit = 0.01;
  const simulate = (tradeUsd) => simulateSwapGuardrail({
    audit: {
      primaryPool: { poolAddress: "Pool1", dexId: "raydium-cpmm", reserveUsd },
      risk: { verdict: "SAFE", score: 95 },
    },
    tradeUsd,
    maxAllowedSlippagePct: limit,
  });
  for (const [tradeUsd, chunks, chunkUsd] of [[1.015, 2, 0.5], [1.02, 3, 0.34]]) {
    const result = simulate(tradeUsd);
    assert.equal(result.recommendedAction, "SPLIT_ORDERS");
    assert.equal(result.suggestedChunks, chunks);
    assert.equal(result.suggestedChunkUsd, chunkUsd);
    assert.ok(100 * chunkUsd / (reserveUsd / 2 + chunkUsd) <= limit);
  }
});

test("1. scoreTokenRisk awards SAFE only when fully verified and strictly fails closed to UNKNOWN on missing holders or liquidity", () => {
  const safeInput = {
    pool: { dexId: "raydium-cpmm", reserveUsd: 2_500_000, fdvUsd: 50_000_000, volumeUsd: { h24: 1_200_000 }, priceChange: { h1: 1.5, h24: 8 }, txns: { h24Buys: 500, h24Sells: 480 } },
    onchain: {
      found: true,
      isMintAccount: true,
      mintAuthorityRevoked: true,
      freezeAuthorityRevoked: true,
      holderCheckStatus: "VERIFIED",
      nonLpTop10OwnersPct: 22,
      nonLpTop1OwnerPct: 5,
      rawTop10AccountsPct: 38,
      lpVaultSupplyPct: 16,
      lpVaultProofs: [{ dexLabel: "Orca Whirlpool" }],
      extensions: [],
    },
  };
  const safe = scoreTokenRisk(safeInput);
  assert.equal(safe.verdict, "SAFE");
  assert.equal(safe.failClosed, false);
  assert.ok(safe.score >= 90);
  assert.equal(safe.maxSafeTradeUsd, 12500);
  const frozen = scoreTokenRisk({
    ...safeInput,
    onchain: { ...safeInput.onchain, defaultAccountStateFrozen: true },
  });
  assert.equal(frozen.failClosed, false);
  assert.equal(frozen.maxSafeTradeUsd, 0);
  for (const dexId of ["raydium-clmm", "orca", "meteora-dlmm", undefined]) {
    const risk = scoreTokenRisk({ ...safeInput, pool: { ...safeInput.pool, dexId, reserveUsd: 1_000_000 } });
    assert.equal(risk.verdict, "SAFE");
    assert.equal(risk.maxSafeTradeUsd, null);
  }

  // Fail-closed: missing holder concentration MUST yield UNKNOWN / UNVERIFIED, NEVER SAFE or Grade A!
  const missingHolders = scoreTokenRisk({
    pool: { dexId: "raydium-cpmm", reserveUsd: 2_500_000, fdvUsd: 50_000_000, volumeUsd: { h24: 1_200_000 }, priceChange: { h1: 1, h24: 3 }, txns: { h24Buys: 200, h24Sells: 180 } },
    onchain: {
      found: true,
      isMintAccount: true,
      mintAuthorityRevoked: true,
      freezeAuthorityRevoked: true,
      holderCheckStatus: "UNAVAILABLE",
      holderCheckError: "getTokenLargestAccounts RPC timeout",
      nonLpTop10OwnersPct: null,
      top10HoldersPct: null,
      extensions: [],
    },
  });
  assert.equal(missingHolders.verdict, "UNKNOWN");
  assert.equal(missingHolders.grade, "UNVERIFIED");
  assert.equal(missingHolders.failClosed, true);
  assert.ok(missingHolders.score <= 64);
  assert.equal(missingHolders.maxSafeTradeUsd, 0);
  assert.ok(missingHolders.findings.some((f) => f.code === "HOLDER_CONCENTRATION_UNVERIFIED"));

  // Fail-closed: missing liquidity reserve MUST yield UNKNOWN / UNVERIFIED and null maxSafeTradeUsd!
  const missingLiquidity = scoreTokenRisk({
    pool: { reserveUsd: null, fdvUsd: null, volumeUsd: { h24: null }, priceChange: { h1: null, h24: null }, txns: { h24Buys: null, h24Sells: null } },
    onchain: {
      found: true,
      isMintAccount: true,
      mintAuthorityRevoked: true,
      freezeAuthorityRevoked: true,
      holderCheckStatus: "VERIFIED",
      nonLpTop10OwnersPct: 18,
      nonLpTop1OwnerPct: 4,
      extensions: [],
    },
  });
  assert.equal(missingLiquidity.verdict, "UNKNOWN");
  assert.equal(missingLiquidity.grade, "UNVERIFIED");
  assert.equal(missingLiquidity.maxSafeTradeUsd, null);

  // Confirmed DANGER rug MUST stay DANGER even if holder RPC timed out!
  const dangerWithMissingHolders = scoreTokenRisk({
    pool: { dexId: "raydium-cpmm", reserveUsd: 4500, fdvUsd: 5_000_000, volumeUsd: { h24: 5000 }, priceChange: { h1: 80, h24: 350 }, txns: { h24Buys: 40, h24Sells: 0 } },
    onchain: {
      found: true,
      isMintAccount: true,
      mintAuthorityRevoked: false,
      freezeAuthorityRevoked: false,
      mintAuthority: "BadMint",
      freezeAuthority: "BadFreeze",
      holderCheckStatus: "UNAVAILABLE",
      holderCheckError: "RPC 429",
      extensions: ["permanentDelegate"],
    },
  });
  assert.equal(dangerWithMissingHolders.verdict, "DANGER");
  assert.equal(dangerWithMissingHolders.verificationStatus, "PARTIAL_CONFIRMED_DANGER");
  assert.equal(dangerWithMissingHolders.maxSafeTradeUsd, 0);
  assert.ok(dangerWithMissingHolders.findings.some((f) => f.code === "ZERO_SELL_HONEYPOT_SIGNAL"));
  assert.ok(dangerWithMissingHolders.findings.some((f) => f.code === "TOKEN2022_PERMANENT_DELEGATE"));
});

test("2. aggregateHoldersByOwner merges split whale accounts via BigInt and excludes only on-chain verified DEX LP vaults", () => {
  const supplyRawBig = 1_000_000_000_000n; // 1,000,000 tokens @ 6 decimals
  const largestAccounts = [
    { address: ORCA_VAULT, amount: "350000000000" }, // 35% Orca Whirlpool vault
    { address: RETAIL_OWNER, amount: "180000000000" }, // 18% SAME whale acct 2 -> 30% combined!
    { address: SYSTEM_PROGRAM, amount: "150000000000" }, // 15% under a system-owned authority
    { address: WHALE_OWNER, amount: "120000000000" }, // 12% Whale acct 1
    { address: JUP_MINT, amount: "50000000000" },  // 5% Retail wallet
  ];
  const tokenAccountInfos = [
    parsedTokenAccount(ORCA_VAULT_OWNER, "350000000000"),
    parsedTokenAccount(WHALE_OWNER, "180000000000"),
    parsedTokenAccount(RAYDIUM_V4_AUTH, "150000000000"),
    parsedTokenAccount(WHALE_OWNER, "120000000000"),
    parsedTokenAccount(RETAIL_OWNER, "50000000000"),
  ];
  const ownerAccountInfosByAddress = new Map([
    [ORCA_VAULT_OWNER, orcaPool()],
    [RAYDIUM_V4_AUTH, { owner: SYSTEM_PROGRAM }],
    [WHALE_OWNER, { owner: SYSTEM_PROGRAM }],
    [RETAIL_OWNER, { owner: SYSTEM_PROGRAM }],
  ]);

  const agg = aggregateHoldersByOwner({
    supplyRawBig,
    decimals: 6,
    largestAccounts,
    tokenAccountInfos,
    ownerAccountInfosByAddress,
    mintAddress: JUP_MINT,
    mintOwnerProgram: SPL_TOKEN_PROGRAM,
    largestAccountsSlot: 100,
    holderSnapshotSlot: 100,
  });

  assert.equal(agg.holderCheckStatus, "VERIFIED");
  assert.equal(agg.rawTop10AccountsPct, 85);
  assert.equal(agg.ownerGroupedTop10Pct, 85);
  assert.equal(agg.lpVaultSupplyPct, 35);
  assert.equal(agg.nonLpTop10OwnersPct, 50); // 30% merged whale + 15% system-owned authority + 5% retail
  assert.equal(agg.nonLpTop1OwnerPct, 30);   // Merged across 2 token accounts!
  assert.equal(agg.multiAccountOwnersCount, 1);
  assert.equal(agg.lpVaultProofs.length, 1);
  assert.equal(agg.lpVaultProofs[0].dexLabel, "Orca Whirlpool");
  assert.equal(agg.lpVaultProofs[0].verificationMethod, "onchain-dex-pool-binary-vault-proof");
  assert.equal(agg.ownerGroupedTopHolders.find((h) => h.owner === RAYDIUM_V4_AUTH).isVerifiedLpVault, false);
  ownerAccountInfosByAddress.set(RAYDIUM_V4_AUTH, null);
  const noAuthorityAccount = aggregateHoldersByOwner({
    supplyRawBig, decimals: 6, largestAccounts, tokenAccountInfos, ownerAccountInfosByAddress, mintAddress: JUP_MINT, mintOwnerProgram: SPL_TOKEN_PROGRAM,
    largestAccountsSlot: 100, holderSnapshotSlot: 100,
  });
  assert.equal(noAuthorityAccount.lpVaultProofs.length, 1);
  assert.equal(noAuthorityAccount.nonLpTop10OwnersPct, 50);
});

test("DEX vault proof validates both sides of each binary layout and excludes only the matching account", () => {
  const discriminatorOrca = [63, 149, 209, 12, 225, 128, 99, 9];
  const fixtures = [
    [ORCA_PROGRAM, 653, discriminatorOrca, [[101, 133], [181, 213]]],
    ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK", 1544, [247, 237, 227, 245, 215, 195, 222, 70], [[73, 137], [105, 169]]],
    ["LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo", 904, [33, 11, 49, 98, 181, 101, 177, 13], [[88, 152], [120, 184]]],
    ["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA", 211, [241, 154, 109, 4, 17, 177, 109, 188], [[43, 139], [75, 171]]],
  ];
  for (const [program, length, discriminator, pairs] of fixtures) {
    for (const [mintOffset, vaultOffset] of pairs) {
      const keys = [[mintOffset, JUP_MINT], [vaultOffset, ORCA_VAULT]];
      const data = poolBinary(length, discriminator, keys);
      for (const [owner, binary, mint, account, expected] of [
        [program, data, JUP_MINT, ORCA_VAULT, true],
        [program, data, JUP_MINT, RETAIL_OWNER, false],
        [program, data, WHALE_OWNER, ORCA_VAULT, false],
        [SYSTEM_PROGRAM, data, JUP_MINT, ORCA_VAULT, false],
        [program, poolBinary(length, [], keys), JUP_MINT, ORCA_VAULT, false],
        [program, poolBinary(length - 1, discriminator, keys), JUP_MINT, ORCA_VAULT, false],
        [program, ["", "base64"], JUP_MINT, ORCA_VAULT, false],
        [program, ["invalid %%", "base64"], JUP_MINT, ORCA_VAULT, false],
      ]) {
        assert.equal(classifyOwnerOnChain(ORCA_VAULT_OWNER, { owner, data: binary }, mint, account).isVerifiedLpVault, expected);
      }
    }
    const crossSide = poolBinary(length, discriminator, [[pairs[0][0], JUP_MINT], [pairs[1][1], ORCA_VAULT]]);
    assert.equal(classifyOwnerOnChain(ORCA_VAULT_OWNER, { owner: program, data: crossSide }, JUP_MINT, ORCA_VAULT).isVerifiedLpVault, false);
  }

  const inputs = {
    largestAccountsSlot: 100, holderSnapshotSlot: 100,
    supplyRawBig: 100n, decimals: 0, mintAddress: JUP_MINT, mintOwnerProgram: SPL_TOKEN_PROGRAM,
    largestAccounts: [{ address: ORCA_VAULT, amount: "45" }, { address: RETAIL_OWNER, amount: "35" }],
    tokenAccountInfos: [parsedTokenAccount(ORCA_VAULT_OWNER, "45"), parsedTokenAccount(ORCA_VAULT_OWNER, "35")],
  };
  const mixed = aggregateHoldersByOwner({ ...inputs, ownerAccountInfosByAddress: new Map([[ORCA_VAULT_OWNER, orcaPool()]]) });
  assert.equal(mixed.ownerGroupedTop10Pct, 80);
  assert.equal(mixed.nonLpTop10OwnersPct, 35);
  assert.equal(mixed.lpVaultSupplyPct, 45);
  assert.deepEqual(mixed.lpVaultProofs[0].tokenAccounts, [ORCA_VAULT]);
  const impostor = aggregateHoldersByOwner({
    ...inputs, ownerAccountInfosByAddress: new Map([[ORCA_VAULT_OWNER, { owner: ORCA_PROGRAM, data: ["", "base64"] }]]),
  });
  assert.equal(impostor.nonLpTop10OwnersPct, 80);
  assert.deepEqual(impostor.lpVaultProofs, []);
});

test("3. simulateSwapGuardrail and runAutonomousPolicyTriage strictly block PASS/EXECUTE on UNKNOWN or unverified tokens", () => {
  const exec = simulateWithPool({ tradeUsd: 500, reserveUsd: 500_000, riskScore: 85, riskVerdict: "SAFE", failClosed: false, maxAllowedSlippagePct: 2 });
  assert.equal(exec.recommendedAction, "EXECUTE");

  const split = simulateWithPool({ tradeUsd: 10_000, reserveUsd: 300_000, riskScore: 85, riskVerdict: "SAFE", failClosed: false, maxAllowedSlippagePct: 2 });
  assert.equal(split.recommendedAction, "SPLIT_ORDERS");
  assert.ok(split.suggestedChunks >= 3);

  const review = simulateWithPool({ tradeUsd: 500, reserveUsd: 500_000, riskScore: 64, riskVerdict: "UNKNOWN", failClosed: true, maxAllowedSlippagePct: 2 });
  assert.equal(review.recommendedAction, "REQUIRE_MANUAL_REVIEW");
  assert.equal(review.suggestedChunks, 0);

  const abortDanger = simulateWithPool({ tradeUsd: 100, reserveUsd: 500_000, riskScore: 30, riskVerdict: "DANGER", failClosed: false, maxAllowedSlippagePct: 2 });
  assert.equal(abortDanger.recommendedAction, "ABORT");

  const reviewMissingReserve = simulateWithPool({ tradeUsd: 100, reserveUsd: null, riskScore: 64, riskVerdict: "UNKNOWN", failClosed: true });
  assert.equal(reviewMissingReserve.recommendedAction, "REQUIRE_MANUAL_REVIEW");

  const triage = runAutonomousPolicyTriage([
    {
      pool: { baseSymbol: "SAFE1", baseMint: "Mint1", reserveUsd: 200_000, priceUsd: 1.2, volumeUsd: { h24: 90_000 } },
      onchain: { found: true, isMintAccount: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true, holderCheckStatus: "VERIFIED", nonLpTop10OwnersPct: 25, lpVaultProofs: [] },
      risk: { score: 92, grade: "A+", verdict: "SAFE", failClosed: false, maxSafeTradeUsd: 1000 },
      evidenceBundle: { evidenceSha256: "a".repeat(64) },
    },
    {
      pool: { baseSymbol: "UNVER1", baseMint: "MintUnver", reserveUsd: 500_000, priceUsd: 2.0, volumeUsd: { h24: 100_000 } },
      onchain: { found: true, isMintAccount: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true, holderCheckStatus: "UNAVAILABLE", holderCheckError: "RPC 429", nonLpTop10OwnersPct: null },
      risk: { score: 64, grade: "UNVERIFIED", verdict: "UNKNOWN", failClosed: true, maxSafeTradeUsd: 0 },
      evidenceBundle: { evidenceSha256: "b".repeat(64) },
    },
    {
      pool: { baseSymbol: "NORPC", baseMint: "MintNoRpc", reserveUsd: 500_000, priceUsd: 2.0, volumeUsd: { h24: 100_000 } },
      onchain: { found: false, isMintAccount: null, holderCheckStatus: "UNAVAILABLE", error: "RPC down" },
      risk: { score: 64, grade: "UNVERIFIED", verdict: "UNKNOWN", failClosed: true, maxSafeTradeUsd: 0 },
      evidenceBundle: { evidenceSha256: "c".repeat(64) },
    },
    {
      pool: { baseSymbol: "RUG1", baseMint: "Mint2", reserveUsd: 12_000, priceUsd: 0.001, volumeUsd: { h24: 3000 } },
      onchain: { found: true, isMintAccount: true, mintAuthorityRevoked: false, freezeAuthorityRevoked: true, holderCheckStatus: "VERIFIED", nonLpTop10OwnersPct: 85 },
      risk: { score: 32, grade: "F", verdict: "DANGER", failClosed: false, maxSafeTradeUsd: 0 },
      evidenceBundle: { evidenceSha256: "d".repeat(64) },
    },
  ]);

  assert.equal(triage.summary.passed, 1);
  assert.equal(triage.summary.watch, 2);
  assert.equal(triage.summary.rejected, 1);
  assert.equal(triage.summary.unverifiedFailClosed, 2);
  assert.equal(triage.decisions[1].decision, "WATCH");
  assert.equal(triage.decisions[2].decision, "WATCH");
  assert.equal(triage.decisions[3].decision, "REJECT");
});

test("4. Base58, pure-JS SPL Memo TX, canonical JSON, normalizePool nullable fields, and UI inline JS compilation", async () => {
  assert.equal(isValidSolanaAddress(JUP_MINT), true);
  assert.equal(isValidSolanaAddress("not-a-solana-address"), false);
  assert.equal(decodeBase58(SPL_MEMO_PROGRAM_V2).length, 32);

  const tx = buildUnsignedMemoTransaction({
    feePayerBase58: SAMPLE_PAYER,
    recentBlockhashBase58: SYSTEM_PROGRAM,
    memoText: "SOLTAIL_GUARD_V2|score=95",
  });
  assert.ok(tx.transactionBase64.length > 100);
  assert.equal(tx.memoProgram, SPL_MEMO_PROGRAM_V2);

  const h1 = await sha256Hex(canonicalizeJson({ b: 2, a: 1 }));
  const h2 = await sha256Hex(canonicalizeJson({ a: 1, b: 2 }));
  assert.equal(h1, h2);
  assert.match(h1, /^[0-9a-f]{64}$/);

  const missingPool = normalizePool({ id: "solana_Pool1", attributes: { address: "Pool1", name: "FOO / SOL" }, relationships: {} });
  assert.equal(missingPool.reserveUsd, null);
  assert.equal(missingPool.priceUsd, null);
  assert.equal(missingPool.volumeUsd.h24, null);

  const html = renderDashboardHtml("https://soltail-guardian.tranduybaocloud2026.workers.dev");
  assert.ok(html.includes(OWNERSHIP_DISCLOSURE));
  assert.ok(html.includes("Data provided by CoinGecko"));
  assert.ok(html.includes("Simulate Solana Mainnet Blink TX"));
  assert.ok(html.includes("Hashed 6-Tool MCP"));
  assert.ok(html.includes("Discover all 6 Agent MCP Tools"));
  assert.ok(html.includes('<option value="forensics">tools/call — inspect_pool_orderflow_forensics (JUP live trades)</option>'));
  assert.doesNotMatch(html, /Devnet Blink/i);
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script && script.length > 500);
  assert.doesNotThrow(() => new Function(script));
});

test("5. Worker routes, MCP evidence bundles, Mainnet Blinks, fail-closed RPC handling, and 429/503 cooldowns", async (t) => {
  clearCoingeckoState();
  clearSolanaRpcState();
  clearJupiterState();

  let failLargestAccounts = false;
  let holderRpcStatus;
  let holderRpcRetryAfter;
  let malformedSimulation;
  const oversizedSymbol = "A-._!".repeat(100);
  let memoForSimulation;
  let returnNonMint = false;
  let poolReserve = "5000000";
  let tokenDetailStatus;
  let holderChartStatus;
  let omitPools = false;
  let dexId = "raydium-cpmm";
  let jupiterStatus = 200;
  let quotedSlippageBps = 10;
  let quoteOverrides;
  let beforeQuote;
  let beforeBlockhash;
  let beforeTransactionSimulation;
  let scanMints = [JUP_MINT];
  let beforeTokenDetail;
  let afterPoolAccountRead;
  let mintSlot = 481500000;
  let holderSlot = 481500001;
  let pausedMint;
  let pausedSnapshotDrift = false;
  let largestAccountReads = 0;
  const rotatedMints = new Set();
  const requestedSlippageBps = [];
  let batchRequests;
  let batchMode;
  const batchSnapshotReads = new Map();
  const extraRpcUrl = "https://second-rpc.example.test";

  t.mock.method(globalThis, "fetch", async (url, init = {}) => {
    const u = String(url);
    if (batchRequests) batchRequests.push({ url: u, method: JSON.parse(init.body || "{}").method });
    if (new URL(u).hostname.endsWith(".jup.ag")) {
      const { hostname, searchParams } = new URL(u);
      assert.equal(hostname, "api.jup.ag");
      assert.equal(searchParams.get("inputMint"), USDC_MINT);
      assert.equal(searchParams.get("outputMint"), JUP_MINT);
      assert.equal(searchParams.get("amount"), "1000000000");
      requestedSlippageBps.push(searchParams.get("slippageBps"));
      await beforeQuote?.();
      return jupiterStatus === 200
        ? Response.json(jupiterQuoteFixture({ slippageBps: quotedSlippageBps, contextSlot: holderSlot, ...quoteOverrides }))
        : new Response(null, { status: jupiterStatus });
    }
    if (u.includes("coingecko.com") || u.includes("geckoterminal.com")) {
      if (u.includes("/trending_pools")) {
        return Response.json({
          data: scanMints.map((mint, index) => ({
            attributes: { address: `Pool${index}`, name: "JUP / USDC", reserve_in_usd: poolReserve },
            relationships: {
              base_token: { data: { id: `solana_${mint}` } },
              dex: { data: { id: dexId } },
            },
          })),
        });
      }
      if (u.includes("/top_holders")) {
        return Response.json({
          data: {
            attributes: {
              last_updated_at: "2026-12-14T15:00:00Z",
              last_updated_timestamp: "2026-12-13T15:00:00Z",
              holders: [
                { rank: 1, address: ORCA_VAULT_OWNER, label: "Orca Whirlpool", amount: "350000", percentage: 35, value: 350000 },
                { rank: 2, address: WHALE_OWNER, label: null, amount: "200000", percentage: 20, value: 200000 },
              ],
            },
          },
        });
      }
      if (u.includes("/holders_chart")) {
        if (holderChartStatus) return new Response(null, { status: holderChartStatus });
        return Response.json({
          data: {
            attributes: {
              token_holders_list: [
                [1765152000, 10000],
                [1765756800, 11200],
              ],
            },
          },
        });
      }
      if (u.includes("/info")) {
        return Response.json({
          data: {
            attributes: {
              name: "Jupiter",
              symbol: "JUP",
              coingecko_coin_id: "jupiter-exchange-solana",
              gt_score: 94.5,
              websites: ["https://jup.ag"],
              twitter_handle: "JupiterExchange",
            },
          },
        });
      }
      if (u.includes("/tokens/")) {
        await beforeTokenDetail?.();
        if (batchMode === "budget" && new URL(u).hostname === "pro-api.coingecko.com") {
          return new Response(null, { status: 500 });
        }
        if (tokenDetailStatus) {
          assert.ok(["pro-api.coingecko.com", "api.geckoterminal.com"].includes(new URL(u).hostname));
          // Give the concurrent audit lookups time to finish before the fixture rejects.
          await new Promise((resolve) => setImmediate(resolve));
          return new Response(null, { status: tokenDetailStatus, headers: { "Retry-After": "7" } });
        }
        return Response.json({
          data: {
            attributes: {
              name: "Jupiter",
              symbol: oversizedSymbol,
              decimals: 6,
              price_usd: "1.00",
              fdv_usd: "1000000000",
              market_cap_usd: "500000000",
              total_reserve_in_usd: "5000000",
              volume_usd: { h24: "2000000" },
              gt_score: 94.5,
            },
          },
          included: omitPools ? [] : [
            {
              type: "pool",
              id: "solana_PoolJup1",
              attributes: {
                address: "PoolJup1",
                name: "JUP / USDC",
                base_token_price_usd: "1.00",
                fdv_usd: "1000000000",
                reserve_in_usd: poolReserve,
                volume_usd: { h24: "2000000" },
                price_change_percentage: { h1: "0.5", h24: "2.1" },
                transactions: { h24: { buys: 400, sells: 380 } },
              },
              relationships: {
                base_token: { data: { id: `solana_${JUP_MINT}` } },
                quote_token: { data: { id: "solana_EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" } },
                dex: { data: { id: dexId } },
              },
            },
          ],
        });
      }
    }

    // Solana RPC mock
    const rpcBody = JSON.parse(init.body || "{}");
    const { method, params } = rpcBody;
    if (batchMode === "gateway" && [RPC_URL, SOLANA_MAINNET_RPC].includes(u)) {
      return new Response(null, { status: 502 });
    }
    if (batchMode === "limited" && u === SOLANA_MAINNET_RPC) return new Response(null, { status: 502 });
    if (method === "getGenesisHash") {
      return Response.json({ jsonrpc: "2.0", id: 1, result: SOLANA_MAINNET_GENESIS_HASH });
    }
    if (batchMode === "limited" && u === RPC_URL) {
      return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "RPC node is behind" } });
    }
    if (batchMode === "budget" && u !== SOLANA_MAINNET_FALLBACK_RPC) {
      return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32603, message: "Internal error" } });
    }
    if (method === "getAccountInfo") {
      if (rotatedMints.has(params[0])) return rpcResult({ context: { slot: mintSlot }, value: null });
      if (returnNonMint) {
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: { context: { slot: 481500000 }, value: { owner: SYSTEM_PROGRAM, data: ["", "base64"] } },
        });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          context: { slot: mintSlot },
          value: pausedMint ?? parsedMintAccount(),
        },
      });
    }
    if (method === "getTokenLargestAccounts") {
      largestAccountReads++;
      if (holderRpcStatus) {
        return new Response(null, {
          status: holderRpcStatus,
          headers: holderRpcRetryAfter === undefined ? {} : { "Retry-After": holderRpcRetryAfter },
        });
      }
      if (failLargestAccounts) {
        return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "RPC method disabled" } });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          context: { slot: mintSlot },
          value: [
            { address: ORCA_VAULT, amount: "800000000000" },
            { address: RETAIL_OWNER, amount: "200000000000" },
          ],
        },
      });
    }
    if (method === "getMultipleAccounts") {
      const addrs = params[0];
      if (params[1]?.encoding === "jsonParsed") {
        const [mint] = addrs;
        if (batchMode === "limited" || batchMode === "budget") {
          batchSnapshotReads.set(mint, (batchSnapshotReads.get(mint) ?? 0) + 1);
        }
        const hasDrift = pausedSnapshotDrift || batchSnapshotReads.get(mint) === 1;
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: {
            context: { slot: holderSlot },
            value: addrs.map((a) =>
              a === mint
                ? pausedMint ?? parsedMintAccount()
                : a === ORCA_VAULT
                  ? parsedTokenAccount(ORCA_VAULT_OWNER, hasDrift ? "799999999999" : "800000000000", pausedMint?.owner, mint)
                  : parsedTokenAccount(WHALE_OWNER, "200000000000", pausedMint?.owner, mint)
            ),
          },
        });
      }
      assert.equal(params[1].encoding, "base64");
      if (!params[1].dataSlice) {
        assert.deepEqual(addrs, [ORCA_VAULT_OWNER]);
        afterPoolAccountRead?.();
        return rpcResult({ context: { slot: holderSlot }, value: [orcaPool()] });
      }
      return rpcResult({
        context: { slot: holderSlot },
        value: addrs.map((address) => ({ owner: address === ORCA_VAULT_OWNER ? ORCA_PROGRAM : SYSTEM_PROGRAM })),
      });
    }
    if (method === "getLatestBlockhash") {
      await beforeBlockhash?.();
      return Response.json({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: SYSTEM_PROGRAM, lastValidBlockHeight: 999999 } } });
    }
    if (method === "simulateTransaction") {
      memoForSimulation = Buffer.from(params[0], "base64").toString("ascii");
      await beforeTransactionSimulation?.();
      if (malformedSimulation) {
        return rpcResult({ value: malformedSimulation });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: { value: { err: null, unitsConsumed: 1200, logs: ["Program MemoSq4... invoke", "Program log: Memo: SOLTAIL_GUARD_V2"] } },
      });
    }
    throw new Error(`Unexpected fetch URL: ${u} (${method})`);
  });

  const env = { COINGECKO_API_KEY: "pro-test-key", COINGECKO_API_TIER: "pro", HELIUS_MAINNET_RPC: "https://rpc.example.test", BUILD_COMMIT: "abc1234" };
  const origin = "https://soltail-guardian.tranduybaocloud2026.workers.dev";
  const req = (path, method = "GET", body = undefined, requestEnv = env) =>
    worker.fetch(
      new Request(`${origin}${path}`, {
        method,
        ...(body !== undefined ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
      }),
      requestEnv
    );

  // /health + /actions.json
  const h = await (await req("/health")).json();
  assert.equal(h.version, "6.1.0");
  assert.equal(h.failClosed, true);
  assert.equal(h.buildCommit, "abc1234");
  assert.equal(h.solanaNetwork, "mainnet-beta");
  assert.equal(h.ownershipDisclosure, OWNERSHIP_DISCLOSURE);

  const act = await req("/actions.json");
  assert.equal(act.status, 200);
  assert.equal(act.headers.get("X-Action-Version"), "2.1.3");
  assert.equal(act.headers.get("X-Blockchain-Ids"), SOLANA_MAINNET_CAIP2);

  // Full verified audit
  const auditRes = await req(`/api/audit/${JUP_MINT}`);
  assert.equal(auditRes.status, 200);
  const audit = await auditRes.json();
  assert.equal(audit.risk.verdict, "SAFE");
  assert.equal(audit.onchain.holderCheckStatus, "VERIFIED");
  assert.equal(audit.onchain.rawTop10AccountsPct, 100);
  assert.equal(audit.onchain.nonLpTop10OwnersPct, 20);
  assert.equal(audit.onchain.lpVaultProofs.length, 1);
  assert.equal(audit.coingeckoTopHolders.status, "AVAILABLE");
  assert.equal(audit.coingeckoTopHolders.lastUpdatedAt, "2026-12-14T15:00:00Z");
  assert.equal(audit.evidenceBundle.coingeckoTopHolders.lastUpdatedAt, "2026-12-14T15:00:00Z");
  assert.equal(audit.evidenceBundle.extensionsVerified, true);
  assert.equal(audit.evidenceBundle.largestAccountsSlot, 481500000);
  assert.equal(audit.evidenceBundle.holderSnapshotSlot, 481500001);
  assert.equal(audit.holdersChart7d.status, "AVAILABLE");
  assert.equal(audit.holdersChart7d.deltaPct, 12);
  assert.match(audit.evidenceBundle.evidenceSha256, /^[0-9a-f]{64}$/);
  assert.equal(audit.evidenceBundle.ownershipDisclosure, OWNERSHIP_DISCLOSURE);

  const batch = await req("/api/batch-audit", "POST", { mints: [JUP_MINT, SAMPLE_PAYER] });
  assert.equal(batch.status, 200);
  const { results } = await batch.json();
  assert.equal(results.length, 2);
  for (const item of results) {
    const { checkedAt, evidenceSha256, ...payload } = item.evidenceBundle;
    assert.ok(Number.isFinite(Date.parse(checkedAt)));
    assert.equal(payload.mint, item.mint);
    assert.equal(payload.reserveUsd, 5_000_000);
    assert.equal(evidenceSha256, item.evidenceSha256);
    assert.equal(evidenceSha256, await sha256Hex(canonicalizeJson(payload)));
  }
  assert.equal(results[0].evidenceSha256, audit.evidenceBundle.evidenceSha256);
  await t.test("batch audit rejects invalid arrays and keeps two mints within the failover budget", async (t) => {
    clearSolanaRpcState();
    clearCoingeckoState();
    batchRequests = [];
    batchMode = "gateway";
    try {
      for (const mints of [
        [], [JUP_MINT, SAMPLE_PAYER, USDC_MINT], [JUP_MINT, SAMPLE_PAYER, USDC_MINT, RETAIL_OWNER],
        [JUP_MINT, SAMPLE_PAYER, USDC_MINT, RETAIL_OWNER, ORCA_VAULT_OWNER],
        [null, [JUP_MINT]], [JUP_MINT, " "],
      ]) {
        const rejected = await req("/api/batch-audit", "POST", { mints });
        assert.equal(rejected.status, 400);
        assert.equal((await rejected.json()).error, "Provide 1-2 valid Solana SPL mint addresses in `mints` array.");
      }
      assert.equal(batchRequests.length, 0);
      const mints = [
        JUP_MINT,
        "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
      ];
      const response = await req("/api/batch-audit", "POST", { mints: [` ${JUP_MINT} `, ...mints.slice(1)] });
      assert.equal(response.status, 200);
      const { count, results } = await response.json();
      assert.equal(count, 2);
      assert.deepEqual(results.map(({ mint, holderCheckStatus }) => [mint, holderCheckStatus]),
        mints.map((mint) => [mint, "VERIFIED"]));
      for (const deadEndpoint of [RPC_URL, SOLANA_MAINNET_RPC]) {
        const attempts = batchRequests.filter(({ url }) => url === deadEndpoint);
        assert.ok(attempts.length >= 1 && attempts.length <= 2);
        assert.ok(attempts.every(({ method }) => method === "getGenesisHash"));
      }
      const fallbackMethods = batchRequests.filter(({ url }) => url === SOLANA_MAINNET_FALLBACK_RPC);
      assert.equal(fallbackMethods.filter(({ method }) => method !== "getGenesisHash").length, 10);
      assert.ok(batchRequests.length <= 35, `Batch used ${batchRequests.length} subrequests`);
      t.diagnostic(`Batch with two primary RPC 502s used ${batchRequests.length} subrequests`);
    } finally {
      batchRequests = batchMode = undefined;
      clearSolanaRpcState();
      clearCoingeckoState();
    }
  });

  for (const mode of ["limited", "budget"]) {
    await t.test(mode === "limited"
      ? "two Pro batch mints verify after JSON-RPC -32005, gateway failover and both holder retries"
      : "batch caps subrequests even when three RPCs repeatedly fail and CoinGecko falls back", async (t) => {
      clearSolanaRpcState();
      clearCoingeckoState();
      batchRequests = [];
      batchMode = mode;
      try {
        const mints = [JUP_MINT, "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"];
        const batchEnv = mode === "budget" ? { ...env, SOLANA_MAINNET_RPC: extraRpcUrl } : env;
        const response = await req("/api/batch-audit", "POST", { mints }, batchEnv);
        assert.equal(response.status, 200);
        const { count, results } = await response.json();
        assert.equal(count, 2);
        assert.deepEqual(results.map(({ mint }) => mint), mints);
        const marketCalls = batchRequests.filter(({ method }) => method === undefined);
        assert.equal(marketCalls.filter(({ url }) => new URL(url).hostname === "pro-api.coingecko.com").length, 8);
        if (mode === "limited") {
          assert.deepEqual(results.map(({ holderCheckStatus }) => holderCheckStatus), ["VERIFIED", "VERIFIED"]);
          assert.deepEqual(mints.map((mint) => batchSnapshotReads.get(mint)), [2, 2]);
          const primaryMethods = batchRequests.filter(({ url }) => url === RPC_URL).map(({ method }) => method);
          assert.ok(primaryMethods.includes("getAccountInfo"));
          assert.ok(primaryMethods.every((method) => ["getAccountInfo", "getGenesisHash"].includes(method)));
          assert.ok(batchRequests.length <= 30, `Batch used ${batchRequests.length} subrequests`);
        } else {
          assert.equal(marketCalls.length, 10);
          assert.equal(batchRequests.length - marketCalls.length, 39);
          for (const item of results.filter(({ holderCheckStatus }) => holderCheckStatus !== "VERIFIED")) {
            assert.equal(item.holderCheckStatus, "UNAVAILABLE");
            assert.match(item.evidenceBundle.holderCheckError, /RPC subrequest budget exhausted/);
          }
          assert.ok(results.some(({ holderCheckStatus }) => holderCheckStatus === "UNAVAILABLE"));
        }
        t.diagnostic(`Batch used ${batchRequests.length} subrequests`);
      } finally {
        batchRequests = batchMode = undefined;
        batchSnapshotReads.clear();
        clearSolanaRpcState();
        clearCoingeckoState();
      }
    });
  }

  // Blink GET + POST (Mainnet CAIP-2 + LinkedAction.type = transaction + unsigned-tx message)
  const blinkGet = await (await req(`/api/actions/guard?mint=${JUP_MINT}`)).json();
  assert.equal(blinkGet.links.actions[0].type, "transaction");
  const blinkPost = await (await req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER })).json();
  assert.match(blinkPost.message, /Unsigned Solana Mainnet transaction/);
  assert.equal(blinkPost.evidenceSha256, audit.evidenceBundle.evidenceSha256);
  assert.equal((await req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", null)).status, 400);
  poolReserve = null;
  clearCoingeckoState();
  const missingReserveBlink = await req(`/api/actions/guard?mint=${JUP_MINT}`);
  assert.equal(missingReserveBlink.status, 200);
  const missingReserveDescription = (await missingReserveBlink.json()).description;
  assert.match(missingReserveDescription, /Max Safe Swap: Unavailable \|/);
  assert.doesNotMatch(missingReserveDescription, /Quote Required/);
  poolReserve = "5000000";
  clearCoingeckoState();

  // Simulate Blink: strict err === null vs malformed 503
  const simOk = await req(`/api/actions/simulate?mint=${JUP_MINT}`);
  assert.equal(simOk.status, 200);
  const simPayload = await simOk.json();
  assert.equal(simPayload.ok, true);
  assert.ok(Buffer.byteLength(simPayload.mainnetTransaction.memoText) <= 500);
  assert.match(simPayload.mainnetTransaction.memoText, /\|sym=(?:A-\._){6}\|/);
  assert.ok(memoForSimulation.endsWith(`|sha256=${simPayload.evidenceSha256}`));
  for (malformedSimulation of [{}, { err: null, logs: null }, { err: null, logs: "log" }]) {
    const response = await req(`/api/actions/simulate?mint=${JUP_MINT}`);
    assert.equal(response.status, 503);
    assert.equal((await response.json()).code, "SIMULATION_MALFORMED");
  }
  malformedSimulation = undefined;

  // A failed holder RPC makes the audit unverified and aborts swap simulations.
  clearSolanaRpcState();
  failLargestAccounts = true;
  const fcAudit = await (await req(`/api/audit/${JUP_MINT}`)).json();
  assert.equal(fcAudit.onchain.holderCheckStatus, "UNAVAILABLE");
  assert.equal(fcAudit.risk.verdict, "UNKNOWN");
  assert.equal(fcAudit.risk.grade, "UNVERIFIED");
  assert.equal(fcAudit.risk.failClosed, true);

  // Exercise the upstream method error independently of the cooldown from each preceding request.
  clearSolanaRpcState();
  const rpcOutageRest = await req(`/api/simulate?mint=${JUP_MINT}&tradeUsd=1000`);
  assert.equal(rpcOutageRest.status, 502);
  clearSolanaRpcState();
  const rpcOutageMcp = await req("/mcp", "POST", mcpToolCall("simulate_swap_guardrail", { mint: JUP_MINT, tradeUsd: 1000 }));
  assert.equal(rpcOutageMcp.status, 502);
  const rpcOutageResult = (await rpcOutageMcp.json()).result;
  assert.equal(rpcOutageResult.isError, true);
  for (const payload of [await rpcOutageRest.json(), rpcOutageResult.structuredContent]) {
    assert.equal(payload.code, "RPC_METHOD_ERROR");
    assert.equal(payload.guardrail.recommendedAction, "ABORT");
    assert.equal(payload.guardrail.failClosed, true);
    assert.equal(payload.ownershipDisclosure, OWNERSHIP_DISCLOSURE);
    assert.deepEqual(payload.attribution, COINGECKO_ATTRIBUTION);
  }
  failLargestAccounts = false;
  clearSolanaRpcState();

  // Non-mint account rejected cleanly by inspectSolanaMintOnChain
  returnNonMint = true;
  const nonMint = await inspectSolanaMintOnChain(SAMPLE_PAYER, env);
  assert.equal(nonMint.found, false);
  assert.equal(nonMint.isMintAccount, false);
  returnNonMint = false;

  // MCP tools/list & tools/call return evidenceBundle
  const mcpList = await handleMcpJsonRpc({ jsonrpc: "2.0", id: 1, method: "tools/list" }, env, origin);
  assert.equal(mcpList.result.tools.length, MCP_TOOLS.length);
  const mcpCall = await handleMcpJsonRpc(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "audit_solana_token", arguments: { mint: JUP_MINT } } },
    env,
    origin
  );
  assert.match(mcpCall.result.structuredContent.evidenceBundle.evidenceSha256, /^[0-9a-f]{64}$/);
  assert.equal(mcpCall.result.structuredContent.ownershipDisclosure, OWNERSHIP_DISCLOSURE);

  const simulateArgs = { mint: JUP_MINT, tradeUsd: 1000 };
  const simulateRest = async (maxSlip = 2) => {
    const response = await req(`/api/simulate?mint=${JUP_MINT}&maxSlippagePct=${maxSlip}`);
    assert.equal(response.status, 200);
    return response.json();
  };
  const simulateMcp = async (maxSlip = 2) => {
    const response = await req("/mcp", "POST", mcpToolCall("simulate_swap_guardrail", {
      ...simulateArgs, maxAllowedSlippagePct: maxSlip,
    }));
    assert.equal(response.status, 200);
    return (await response.json()).result.structuredContent;
  };

  const auditRest = async () => {
    const response = await req(`/api/audit/${JUP_MINT}`);
    assert.equal(response.status, 200);
    return response.json();
  };

  function setupSlotRace(t, slot) {
    clearSolanaRpcState();
    clearCoingeckoState();
    mintSlot = holderSlot = slot;
    t.after(() => {
      beforeTokenDetail = beforeBlockhash = beforeTransactionSimulation = pausedMint = undefined;
      scanMints = [JUP_MINT];
      mintSlot = 481500000;
      holderSlot = 481500001;
      clearSolanaRpcState();
      clearCoingeckoState();
    });
  }

  async function observePausedSlot() {
    mintSlot = holderSlot = 200;
    pausedMint = {
      ...parsedMintAccount({
        ...VERIFIED_MINT_INFO,
        extensions: [{ extension: "pausableConfig", state: { paused: true } }],
      }),
      owner: SPL_TOKEN_2022_PROGRAM,
    };
    const newer = await auditRest();
    assert.equal(newer.onchain.slot, 200);
    assert.equal(newer.onchain.mintPaused, true);
    assert.equal(newer.risk.verdict, "DANGER");
  }

  function holdSlotEvidence(t, mint, verdict) {
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    const firstSafeHash = Promise.withResolvers();
    const observed = { held: null, downgraded: null };
    t.mock.method(crypto.subtle, "digest", async (algorithm, bytes) => {
      assert.equal(algorithm, "SHA-256");
      const payload = new TextDecoder("utf-8").decode(bytes);
      if (payload.startsWith("{")) {
        const evidence = JSON.parse(payload);
        if (evidence.mint === mint && evidence.slot === 102 && (!verdict || evidence.verdict === verdict)) {
          observed.held = evidence;
          entered.resolve();
          await release.promise;
        }
        if (evidence.mint === JUP_MINT && evidence.slot === 102 && evidence.verdict === "SAFE") {
          firstSafeHash.resolve();
        }
        if (evidence.mint === JUP_MINT && evidence.slot <= 102 && evidence.verdict === "UNKNOWN") {
          observed.downgraded = evidence;
        }
      }
      return Uint8Array.from(createHash("sha256").update(bytes).digest()).buffer;
    });
    return { entered, release, observed, firstSafeHash };
  }

  async function assertSupersededEvidence(bundle) {
    assert.equal(bundle.slot, 102);
    assert.equal(bundle.verdict, "UNKNOWN");
    assert.equal(bundle.grade, "UNVERIFIED");
    assert.equal(bundle.failClosed, true);
    assert.equal(bundle.holderCheckStatus, "UNAVAILABLE");
    assert.equal(bundle.nonLpTop10OwnersPct, null);
    assert.match(bundle.holderCheckError, /slot 102 superseded by newer observed slot 200/);
    const { checkedAt, evidenceSha256, ...canonical } = bundle;
    assert.equal(evidenceSha256, await sha256Hex(canonicalizeJson(canonical)));
  }

  for (const [label, requestScan] of [
    ["REST scan", () => req("/api/scan?limit=1")],
    ["REST triage", () => req("/api/triage?limit=1")],
    ...["autonomous_watchlist_triage", "scan_solana_pools", "scan_solana_trending_longtail"].map((name) =>
      [name, () => req("/mcp", "POST", mcpToolCall(name, { limit: 1 }))]),
  ]) {
    await t.test(`${label} discards slot 102 when a paused mint is observed during evidence hashing`, async (t) => {
      setupSlotRace(t, 102);
      const { entered, release } = holdSlotEvidence(t, JUP_MINT, "SAFE");
      const pending = requestScan();
      try {
        await Promise.race([entered.promise, pending.then(() => assert.fail("Expected slot 102 SAFE evidence"))]);
        await observePausedSlot();
        release.resolve();
        const response = await pending;
        assert.equal(response.status, 200);
        const body = await response.json();
        const payload = body.result ? body.result.structuredContent : body;
        const verdicts = payload.triage ? payload.triage.decisions : payload.items.map(({ risk }) => risk);
        assert.equal(verdicts.length, 1);
        assert.equal(verdicts[0].verdict, "UNKNOWN");
        assert.equal(verdicts[0].grade, "UNVERIFIED");
        assert.equal(verdicts[0].failClosed, true);
        if (payload.triage) {
          assert.equal(payload.triage.summary.passed, 0);
          assert.equal(verdicts[0].decision, "WATCH");
        }
        await assertSupersededEvidence(payload.evidenceBundles?.[0] ?? payload.items[0].evidenceBundle);
      } finally {
        release.resolve();
        await pending;
      }
    });
  }

  await t.test("Blink POST rebuilds the unsigned memo when its slot is superseded during getLatestBlockhash", async (t) => {
    setupSlotRace(t, 100);
    const clean = await auditRest();
    assert.equal(clean.onchain.slot, 100);
    assert.equal(clean.risk.verdict, "SAFE");
    const { observed } = holdSlotEvidence(t, JUP_MINT, "SAFE");
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    beforeBlockhash = async () => {
      entered.resolve();
      await release.promise;
    };
    const pending = req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER });
    try {
      await Promise.race([entered.promise, pending.then(() => assert.fail("Expected getLatestBlockhash to wait"))]);
      await observePausedSlot();
      release.resolve();
      const response = await pending;
      assert.equal(response.status, 200);
      const body = await response.json();
      const wire = Buffer.from(body.transaction, "base64");
      const memo = wire.subarray(wire.length - Buffer.byteLength(body.memoText)).toString("utf8");
      assert.equal(memo, body.memoText);
      assert.match(memo, /\|verdict=UNKNOWN\|/);
      assert.doesNotMatch(wire.toString("utf8"), /verdict=SAFE/);
      assert.match(body.message, /Mint snapshot superseded during transaction preparation; verdict downgraded to UNKNOWN/);
      assert.equal(observed.downgraded.slot, 100);
      assert.equal(observed.downgraded.holderCheckStatus, "UNAVAILABLE");
      assert.equal(observed.downgraded.failClosed, true);
      assert.equal(body.evidenceSha256, await sha256Hex(canonicalizeJson(observed.downgraded)));
      assert.ok(memo.endsWith(`|sha256=${body.evidenceSha256}`));
      assert.notEqual(body.evidenceSha256, clean.evidenceBundle.evidenceSha256);
    } finally {
      release.resolve();
      await pending;
    }
  });

  await t.test("Blink simulation invalidates its SAFE transaction when slot 200 reports NO_SUPPLY", async (t) => {
    setupSlotRace(t, 100);
    const clean = await auditRest();
    assert.equal(clean.onchain.slot, 100);
    assert.equal(clean.risk.verdict, "SAFE");
    const { observed } = holdSlotEvidence(t, JUP_MINT, "SAFE");
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    beforeTransactionSimulation = async () => {
      entered.resolve();
      await release.promise;
      malformedSimulation = { err: null, logs: [memoForSimulation.slice(memoForSimulation.indexOf("SOLTAIL_GUARD_V2"))] };
    };
    const pending = req(`/api/actions/simulate?mint=${JUP_MINT}`);
    try {
      await Promise.race([entered.promise, pending.then(() => assert.fail("Expected simulateTransaction to wait"))]);
      assert.match(memoForSimulation, /\|verdict=SAFE\|/);
      mintSlot = holderSlot = 200;
      pausedMint = parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "0" });
      const newer = await auditRest();
      assert.equal(newer.onchain.slot, 200);
      assert.equal(newer.onchain.holderCheckStatus, "NO_SUPPLY");
      assert.equal(newer.risk.verdict, "DANGER");
      release.resolve();
      const response = await pending;
      assert.equal(response.status, 200);
      const body = await response.json();
      assert.equal(body.ok, false);
      assert.equal(body.verdict, "UNKNOWN");
      assert.equal(body.grade, "UNVERIFIED");
      assert.equal(observed.downgraded.slot, 100);
      assert.equal(observed.downgraded.verdict, "UNKNOWN");
      assert.equal(observed.downgraded.failClosed, true);
      assert.match(observed.downgraded.holderCheckError, /slot 100 superseded by newer observed slot 200/);
      assert.equal(body.evidenceSha256, await sha256Hex(canonicalizeJson(observed.downgraded)));
      assert.notEqual(body.evidenceSha256, clean.evidenceBundle.evidenceSha256);
      const { mainnetTransaction } = body;
      assert.deepEqual(mainnetTransaction.simulation, {
        ok: false,
        slotSuperseded: true,
        reason: "Mint snapshot superseded during transaction simulation",
      });
      assert.match(mainnetTransaction.memoText, /\|verdict=UNKNOWN\|/);
      assert.ok(mainnetTransaction.memoText.endsWith(`|sha256=${body.evidenceSha256}`));
      assert.doesNotMatch(JSON.stringify(body), /verdict=SAFE/);
      const wire = Buffer.from(mainnetTransaction.transactionBase64, "base64").toString("utf8");
      assert.ok(wire.endsWith(mainnetTransaction.memoText));
      assert.doesNotMatch(wire, /verdict=SAFE/);
    } finally {
      release.resolve();
      await pending;
      malformedSimulation = undefined;
    }
  });

  for (const [label, phase, requestAudit] of [
    ["REST audit", "CoinGecko", () => req(`/api/audit/${JUP_MINT}`)],
    ["REST scan", "hash", () => req("/api/scan?limit=1")],
    ["REST triage", "hash", () => req("/api/triage?limit=1")],
    ["Blink GET", "CoinGecko", () => req(`/api/actions/guard?mint=${JUP_MINT}`)],
    ["Blink POST", "blockhash", () => req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER })],
    ["REST simulate", "CoinGecko", () => req(`/api/simulate?mint=${JUP_MINT}`)],
    ["batch audit", "hash", () => req("/api/batch-audit", "POST", { mints: [JUP_MINT] })],
    ["MCP audit", "CoinGecko", () => req("/mcp", "POST", mcpToolCall("audit_solana_token", { mint: JUP_MINT }))],
    ["MCP simulate", "hash", () => req("/mcp", "POST", mcpToolCall("simulate_swap_guardrail", simulateArgs))],
  ]) {
    await t.test(`${label} preserves slot 102 zero-supply DANGER when the slot advances during ${phase}`, async (t) => {
      setupSlotRace(t, 102);
      pausedMint = parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "0" });
      const { entered, release } = phase === "hash" ? holdSlotEvidence(t, JUP_MINT, "DANGER")
        : { entered: Promise.withResolvers(), release: Promise.withResolvers() };
      const hold = async () => {
        entered.resolve();
        await release.promise;
      };
      if (phase === "CoinGecko") beforeTokenDetail = hold;
      if (phase === "blockhash") beforeBlockhash = hold;

      const pending = requestAudit();
      try {
        await Promise.race([entered.promise, pending.then(() => assert.fail(`Expected to wait during ${phase}`))]);
        await new Promise((resolve) => setImmediate(resolve));
        assert.equal(await getLatestObservedMintSlot(JUP_MINT, env), 102);
        beforeTokenDetail = undefined;
        await observePausedSlot();
        release.resolve();

        const response = await pending;
        assert.equal(response.status, 200);
        const body = await response.json();
        const payload = body.result ? body.result.structuredContent : body;
        if (label === "Blink GET") {
          assert.match(payload.title, /\(DANGER\)$/);
        } else if (label === "Blink POST") {
          const tx = Buffer.from(payload.transaction, "base64");
          assert.ok(tx.toString("utf8").endsWith(payload.memoText));
          assert.match(payload.memoText, /\|verdict=DANGER\|/);
          assert.match(payload.message, /DANGER/);
        } else {
          const audit = payload.items?.[0] ?? payload.results?.[0] ?? payload;
          assert.equal(audit.risk?.verdict ?? audit.verdict ?? audit.riskVerdict, "DANGER");
          assert.equal(audit.evidenceBundle.slot, 102);
          assert.equal(audit.evidenceBundle.verdict, "DANGER");
          assert.equal(audit.evidenceBundle.holderCheckStatus, "NO_SUPPLY");
          if (payload.guardrail) {
            assert.equal(payload.guardrail.slotSuperseded, true);
            assert.equal(payload.guardrail.recommendedAction, "ABORT");
            assert.equal(payload.guardrail.riskVerdict, "DANGER");
          }
          if (payload.triage) {
            assert.equal(payload.triage.decisions[0].decision, "REJECT");
            assert.equal(payload.triage.decisions[0].holderCheckStatus, "NO_SUPPLY");
          }
        }
      } finally {
        release.resolve();
        await pending;
      }
    });
  }

  await t.test("batch audits identical mints once and preserves duplicate entries", async (t) => {
    setupSlotRace(t, 102);
    batchRequests = [];
    try {
      const response = await req("/api/batch-audit", "POST", { mints: [JUP_MINT, JUP_MINT] });
      assert.equal(response.status, 200);
      const { count, results } = await response.json();
      assert.equal(count, 2);
      assert.equal(results.length, 2);
      assert.equal(results[0].verdict, "SAFE");
      assert.deepEqual(results[0], results[1]);
      assert.equal(batchRequests.filter(({ method }) => method === "getAccountInfo").length, 1);
    } finally {
      batchRequests = undefined;
    }
  });

  for (const [label, requestBoth] of [
    ["scan", () => req("/api/scan?limit=2")],
    ["batch", () => req("/api/batch-audit", "POST", { mints: [JUP_MINT, USDC_MINT] })],
  ]) {
    await t.test(`${label} rechecks completed entries after a different mint finishes`, async (t) => {
      setupSlotRace(t, 102);
      scanMints = [JUP_MINT, USDC_MINT];
      const { entered, release, observed, firstSafeHash } = holdSlotEvidence(t, USDC_MINT);
      const pending = requestBoth();
      try {
        await Promise.race([Promise.all([entered.promise, firstSafeHash.promise]),
          pending.then(() => assert.fail("Expected the second mint to wait"))]);
        // Give the first audit time to finish before observing the new slot.
        await new Promise((resolve) => setImmediate(resolve));
        await observePausedSlot();
        release.resolve();
        const response = await pending;
        assert.equal(response.status, 200);
        const body = await response.json();
        const entries = body.items ?? body.results;
        assert.equal(entries.length, 2);
        const [first, second] = entries;
        assert.equal(first.evidenceBundle.mint, JUP_MINT);
        assert.equal(second.evidenceBundle.mint, USDC_MINT);
        const { checkedAt, evidenceSha256, ...secondCanonical } = second.evidenceBundle;
        assert.deepEqual(secondCanonical, observed.held);
        assert.equal(evidenceSha256, await sha256Hex(canonicalizeJson(observed.held)));
        const risk = first.risk ?? first;
        assert.equal(risk.verdict, "UNKNOWN");
        assert.equal(risk.grade, "UNVERIFIED");
        assert.equal(risk.failClosed, true);
        assert.equal((first.onchain ?? first).holderCheckStatus, "UNAVAILABLE");
        assert.equal((first.onchain ?? first).nonLpTop10OwnersPct, null);
        await assertSupersededEvidence(first.evidenceBundle);
        if (label === "batch") assert.equal(first.evidenceSha256, first.evidenceBundle.evidenceSha256);
      } finally {
        release.resolve();
        await pending;
      }
    });
  }

  await t.test("Blink CPMM fails closed when a paused slot supersedes its snapshot during CoinGecko lookup", async () => {
    clearSolanaRpcState();
    clearCoingeckoState();
    mintSlot = holderSlot = 100;
    poolReserve = "1000000";
    const coinGeckoPending = Promise.withResolvers();
    const releaseCoinGecko = Promise.withResolvers();
    const poolAccountRead = Promise.withResolvers();
    beforeTokenDetail = async () => {
      beforeTokenDetail = undefined;
      coinGeckoPending.resolve();
      await releaseCoinGecko.promise;
    };
    afterPoolAccountRead = () => poolAccountRead.resolve();
    const blink = req(`/api/actions/guard?mint=${JUP_MINT}`);
    try {
      await Promise.race([
        Promise.all([coinGeckoPending.promise, poolAccountRead.promise]),
        blink.then(() => assert.fail("Expected Blink to wait for CoinGecko")),
      ]);
      // Let the old RPC response finish parsing before changing the fixture to slot 120.
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(await getLatestObservedMintSlot(JUP_MINT, env), 100);
      mintSlot = holderSlot = 120;
      pausedMint = {
        ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [{ extension: "pausableConfig", state: { paused: true } }] }),
        owner: SPL_TOKEN_2022_PROGRAM,
      };
      const newer = await inspectSolanaMintOnChain(JUP_MINT, env);
      assert.equal(newer.slot, 120);
      assert.equal(newer.mintPaused, true);
      releaseCoinGecko.resolve();

      const response = await blink;
      assert.equal(response.status, 200);
      const action = await response.json();
      assert.match(action.title, /\(UNKNOWN\)$/);
      assert.match(action.links.actions[0].label, /\(UNVERIFIED\)$/);
      assert.match(action.description, /Max Safe Swap: \$0 \|/);
    } finally {
      releaseCoinGecko.resolve();
      await blink;
      beforeTokenDetail = afterPoolAccountRead = pausedMint = undefined;
      mintSlot = 481500000;
      holderSlot = 481500001;
      poolReserve = "5000000";
      clearSolanaRpcState();
      clearCoingeckoState();
    }
  });

  await t.test("REST and MCP require manual review for default-frozen Token-2022 destinations", async () => {
    pausedMint = {
      ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [{ extension: "defaultAccountState", state: { accountState: "frozen" } }] }),
      owner: SPL_TOKEN_2022_PROGRAM,
    };
    quoteOverrides = { priceImpactPct: "0.001" };
    try {
      for (const poolType of ["raydium-clmm", "meteora-dlmm", "raydium-cpmm"]) {
        dexId = poolType;
        clearSolanaRpcState();
        clearCoingeckoState();
        const audit = await auditRest();
        assert.equal(audit.onchain.defaultAccountStateFrozen, true);
        assert.ok(audit.risk.findings.some(({ code }) => code === "TOKEN2022_DEFAULT_FROZEN"));
        if (poolType === "raydium-cpmm") {
          assert.equal(audit.risk.maxSafeTradeUsd, 0);
          assert.equal(audit.risk.verdict, "CAUTION");
          assert.equal(audit.onchain.mintAuthorityRevoked, true);
          assert.equal(audit.onchain.freezeAuthorityRevoked, true);
          const policy = { minScore: 0, requireRevokedAuthorities: false, maxTop10Pct: 100 };
          for (const entry of [
            { pool: audit.primaryPool, onchain: audit.onchain, risk: audit.risk },
            { pool: audit.primaryPool, onchain: { ...audit.onchain, defaultAccountStateFrozen: false }, risk: audit.risk },
          ]) {
            const { decisions, summary } = runAutonomousPolicyTriage([entry], policy);
            assert.equal(summary.passed, 0);
            assert.equal(summary.watch, 1);
            assert.equal(decisions[0].decision, "REVIEW");
            assert.equal(decisions[0].maxSafeTradeUsd, 0);
            assert.ok(decisions[0].reasons.includes("Token-2022 DefaultAccountState is frozen — new destination accounts require issuer thaw"));
          }
          const blink = await req(`/api/actions/guard?mint=${JUP_MINT}`);
          assert.equal(blink.status, 200);
          assert.match((await blink.json()).description, /Max Safe Swap: \$0 \|/);
        }
        for (const simulate of [simulateRest, simulateMcp]) {
          const { guardrail } = await simulate();
          if (poolType !== "raydium-cpmm") {
            assert.equal(guardrail.slippageModel, "JUPITER_EXECUTABLE_QUOTE");
            assert.equal(guardrail.estimatedPriceImpactPct, 0.1);
          }
          assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
          assert.equal(guardrail.failClosed, true);
          assert.equal(guardrail.suggestedChunks, 0);
          assert.equal(guardrail.suggestedChunkUsd, 0);
          assert.match(guardrail.rationale, /DefaultAccountState is frozen — new destination token accounts cannot receive swaps until thawed by the issuer\./);
        }
      }
    } finally {
      quoteOverrides = pausedMint = undefined;
      dexId = "raydium-cpmm";
      requestedSlippageBps.length = 0;
      clearSolanaRpcState();
      clearCoingeckoState();
    }
  });

  for (const poolType of ["raydium-clmm", "meteora-dlmm", "raydium-cpmm"]) {
    await t.test(`${poolType} reads Token-2022 pause live across consecutive scans`, async (t) => {
      let now = Date.now();
      t.mock.method(Date, "now", () => now);
      const setMintPause = (paused) => {
        pausedMint = {
          ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [{ extension: "pausableConfig", state: { paused } }] }),
          owner: SPL_TOKEN_2022_PROGRAM,
        };
      };
      try {
        dexId = poolType;
        for (const simulate of [auditRest, simulateRest, simulateMcp]) {
          clearSolanaRpcState();
          clearCoingeckoState();
          mintSlot = holderSlot = 100;
          setMintPause(false);
          const readsBeforeScans = largestAccountReads;
          assert.equal((await auditRest()).onchain.holderCheckStatus, "VERIFIED");
          assert.equal((await auditRest()).onchain.mintPaused, false);
          assert.equal(largestAccountReads, readsBeforeScans + 2);
          now += 1_000;
          mintSlot = holderSlot = 200;
          setMintPause(true);
          const result = await simulate();
          assert.equal(largestAccountReads, readsBeforeScans + 3);
          if (simulate === auditRest) {
            assert.equal(result.onchain.slot, 200);
            assert.equal(result.onchain.mintPaused, true);
            assert.equal(result.risk.verdict, "DANGER");
            assert.equal(simulateSwapGuardrail({ audit: result, tradeUsd: 1000 }).recommendedAction, "ABORT");
          } else {
            assert.equal(result.evidenceBundle.holderSnapshotSlot, 200);
            assert.equal(result.guardrail.riskVerdict, "DANGER");
            assert.equal(result.guardrail.recommendedAction, "ABORT");
            assert.equal(result.guardrail.failClosed, true);
          }
        }
        clearSolanaRpcState();
        setMintPause(false);
        await auditRest();
        for (const simulate of [simulateRest, simulateMcp]) {
          await auditRest();
          const readsBeforeSwap = largestAccountReads;
          assert.equal((await simulate()).guardrail.recommendedAction, "EXECUTE");
          assert.equal(largestAccountReads, readsBeforeSwap + 1);
        }
        setMintPause(true);
        mintSlot = holderSlot = 201;
        failLargestAccounts = true;
        for (const simulate of [simulateRest, simulateMcp]) {
          clearSolanaRpcState();
          const { guardrail } = await simulate();
          assert.equal(guardrail.riskVerdict, "DANGER");
          assert.equal(guardrail.recommendedAction, "ABORT");
        }
      } finally {
        failLargestAccounts = false;
        pausedMint = undefined;
        mintSlot = 481500000;
        holderSlot = 481500001;
        dexId = "raydium-cpmm";
        requestedSlippageBps.length = 0;
        clearSolanaRpcState();
        clearCoingeckoState();
      }
    });
  }

  for (const poolType of ["raydium-cpmm", "meteora-dlmm"]) {
    await t.test(`${poolType} preserves paused DANGER across holder drift in REST and MCP`, async () => {
      dexId = poolType;
      mintSlot = 100;
      holderSlot = 101;
      pausedMint = {
        ...parsedMintAccount({
          ...VERIFIED_MINT_INFO,
          extensions: [{ extension: "pausableConfig", state: { paused: true } }],
        }),
        owner: SPL_TOKEN_2022_PROGRAM,
      };
      pausedSnapshotDrift = true;
      try {
        for (const [simulate, verdictKey] of [[simulateRest, "verdict"], [simulateMcp, "riskVerdict"]]) {
          clearSolanaRpcState();
          clearCoingeckoState();
          const readsBefore = largestAccountReads;
          const result = await simulate();
          assert.equal(largestAccountReads - readsBefore, 2);
          assert.equal(result.evidenceBundle.slot, 100);
          assert.equal(result.evidenceBundle.holderSnapshotSlot, 101);
          assert.equal(result.evidenceBundle.mintPaused, true);
          assert.match(result.evidenceBundle.holderCheckError, /balance\/ranking drift at slots 100->101/);
          assert.equal(result[verdictKey], "DANGER");
          assert.equal(result.riskGrade, "F");
          assert.equal(result.failClosed, true);
          const { guardrail } = result;
          assert.equal(guardrail.slotSuperseded, true);
          assert.equal(guardrail.latestObservedMintSlot, 101);
          assert.equal(guardrail.riskVerdict, "DANGER");
          assert.equal(guardrail.recommendedAction, "ABORT");
          assert.equal(guardrail.failClosed, true);
          assert.equal(guardrail.suggestedChunkUsd, 0);
          assert.equal(guardrail.suggestedChunks, 0);
          assert.match(guardrail.rationale, /slot 100 was superseded by newer observed slot 101/);
        }
        assert.deepEqual(requestedSlippageBps, []);
      } finally {
        pausedSnapshotDrift = false;
        pausedMint = undefined;
        mintSlot = 481500000;
        holderSlot = 481500001;
        dexId = "raydium-cpmm";
        clearSolanaRpcState();
        clearCoingeckoState();
      }
    });
  }

  assert.equal((await simulateRest()).guardrail.recommendedAction, "EXECUTE");
  dexId = "raydium-clmm";
  clearCoingeckoState();
  for (const simulate of [simulateRest, simulateMcp]) {
    const { guardrail } = await simulate(0.1);
    assert.equal(guardrail.recommendedAction, "EXECUTE");
    assert.equal(guardrail.slippageModel, "JUPITER_EXECUTABLE_QUOTE");
    assert.equal(guardrail.jupiterQuote.priceImpactBps, 5);
    assert.equal(guardrail.estimatedSlippagePct, 0.05);
    assert.equal(guardrail.quotedSlippageTolerancePct, 0.1);
    assert.equal(guardrail.quotedSlippageBps, 10);
  }
  assert.deepEqual(requestedSlippageBps.splice(0), ["10", "10"]);
  poolReserve = "1000000";
  clearCoingeckoState();
  const clmmBlink = await req(`/api/actions/guard?mint=${JUP_MINT}`);
  assert.equal(clmmBlink.status, 200);
  const { description } = await clmmBlink.json();
  assert.match(description, /Liquidity: \$1,000,000/);
  assert.match(description, /Max Safe Swap: Unverified \/ Quote Required/);
  assert.doesNotMatch(description, /Max Safe Swap: \$/);
  poolReserve = "5000000";
  clearCoingeckoState();

  for (const [interfaceName, simulate, verdictKey] of [
    ["REST", simulateRest, "verdict"], ["MCP", simulateMcp, "riskVerdict"],
  ]) {
    await t.test(`${interfaceName} rehashes swap evidence after slot 200 arrives during the Jupiter quote`, async (t) => {
      setupSlotRace(t, 100);
      dexId = "raydium-clmm";
      holderSlot = 102;
      const clean = await simulate();
      assert.equal(clean[verdictKey], "SAFE");
      assert.equal(clean.evidenceBundle.slot, 102);
      assert.equal(clean.guardrail.slippageModel, "JUPITER_EXECUTABLE_QUOTE");

      const quoting = Promise.withResolvers();
      const release = Promise.withResolvers();
      beforeQuote = async () => {
        quoting.resolve();
        await release.promise;
      };
      const pending = simulate();
      try {
        await Promise.race([quoting.promise, pending.then(() => assert.fail("Expected the Jupiter quote to wait"))]);
        await observePausedSlot();
        release.resolve();
        const result = await pending;
        await assertSupersededEvidence(result.evidenceBundle);
        assert.notEqual(result.evidenceBundle.evidenceSha256, clean.evidenceBundle.evidenceSha256);
        assert.equal(result[verdictKey], result.evidenceBundle.verdict);
        assert.equal(result.riskGrade, result.evidenceBundle.grade);
        assert.equal(result.riskScore, result.evidenceBundle.score);
        assert.equal(result.guardrail.riskScore, result.evidenceBundle.score);
        assert.equal(result.failClosed, true);
        assert.equal(result.guardrail.slotSuperseded, true);
        assert.equal(result.guardrail.latestObservedMintSlot, 200);
        assert.equal(result.guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      } finally {
        release.resolve();
        await pending;
        beforeQuote = undefined;
        requestedSlippageBps.length = 0;
      }
    });
    for (const poolType of ["CLMM", "CPMM"]) {
      await t.test(`${interfaceName} ${poolType} rejects slot 102 after paused slot 202 is evicted`, async (t) => {
        clearSolanaRpcState();
        clearCoingeckoState();
        dexId = poolType === "CLMM" ? "raydium-clmm" : "raydium-cpmm";
        mintSlot = 100;
        holderSlot = 102;
        const blocked = Promise.withResolvers();
        const release = Promise.withResolvers();
        let time = Date.now();
        t.mock.method(Date, "now", () => time);
        const pause = async () => {
          blocked.resolve();
          await release.promise;
        };
        if (poolType === "CLMM") {
          beforeQuote = async () => {
            beforeQuote = undefined;
            await pause();
          };
        } else {
          const digest = crypto.subtle.digest.bind(crypto.subtle);
          t.mock.method(crypto.subtle, "digest", async (algorithm, bytes) => {
            if (new TextDecoder("utf-8").decode(bytes).includes('"holderSnapshotSlot":102')) await pause();
            return digest(algorithm, bytes);
          });
        }
        const older = simulate();
        try {
          await Promise.race([blocked.promise, older.then(() => assert.fail("Expected the old simulation to pause"))]);
          time += 61_000; // Expire the cached slot-102 snapshot while the simulation is pending.
          mintSlot = holderSlot = 202;
          pausedMint = {
            ...parsedMintAccount({
              ...VERIFIED_MINT_INFO,
              extensions: [{ extension: "pausableConfig", state: { paused: true } }],
            }),
            owner: SPL_TOKEN_2022_PROGRAM,
          };
          const newer = await simulate();
          assert.equal(newer[verdictKey], "DANGER");
          assert.equal(newer.evidenceBundle.holderSnapshotSlot, 202);
          assert.equal(newer.guardrail.recommendedAction, "ABORT");

          assert.deepEqual(await checkObservedMintSlotStaleness(JUP_MINT, 102, env),
            { stale: true, latestSlot: 202, evicted: false });
          mintSlot = 201;
          const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
          for (let i = 0; i < 205; i++) {
            const mint = `${"1".repeat(30)}${alphabet[10 + Math.floor(i / 58)]}${alphabet[i % 58]}`;
            assert.ok(isValidSolanaAddress(mint));
            rotatedMints.add(mint);
            assert.equal((await inspectSolanaMintOnChain(mint, env)).slot, 201);
          }
          assert.equal(rotatedMints.size, 205);

          release.resolve();
          const late = await older;
          assert.equal(late.evidenceBundle.holderSnapshotSlot, 102);
          assert.equal(late[verdictKey], "UNKNOWN");
          assert.equal(late.riskGrade, "UNVERIFIED");
          assert.equal(late.failClosed, true);
          assert.equal(late.guardrail.slotSuperseded, true);
          assert.equal(late.guardrail.latestObservedMintSlot, 202);
          assert.equal(late.guardrail.riskVerdict, "UNKNOWN");
          assert.equal(late.guardrail.failClosed, true);
          assert.equal(late.guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
          assert.equal(late.guardrail.suggestedChunkUsd, 0);
          assert.equal(late.guardrail.suggestedChunks, 0);
          assert.match(late.guardrail.rationale, /slot 102 was evicted from bounded slot history/);
          assert.deepEqual(await checkObservedMintSlotStaleness(JUP_MINT, 102, env),
            { stale: true, latestSlot: 202, evicted: true });
          assert.deepEqual(await checkObservedMintSlotStaleness(JUP_MINT, 202, env),
            { stale: false, latestSlot: 202, evicted: false });
          assert.equal(await getLatestObservedMintSlot(JUP_MINT, env), 202);
          assert.equal(await getLatestObservedMintSlot(JUP_MINT, { HELIUS_MAINNET_RPC: "https://other-rpc.example.test" }), 0);
          if (poolType === "CLMM") {
            const unpinned = await executeSwapGuardrail({
              audit: {
                token: { mint: JUP_MINT },
                onchain: { slot: 102 },
                risk: { verdict: "SAFE", score: 90 },
                primaryPool: { address: SAMPLE_PAYER, dexId: "raydium-cpmm", reserveUsd: 5_000_000 },
              },
              tradeUsd: 1000,
              env,
            });
            assert.equal(unpinned.slotSuperseded, true);
            assert.equal(unpinned.latestObservedMintSlot, 202);
            assert.equal(unpinned.failClosed, true);
            assert.equal(unpinned.recommendedAction, "REQUIRE_MANUAL_REVIEW");
            assert.match(unpinned.rationale, /slot 102 was evicted from bounded slot history/);
          } else {
            assert.deepEqual(requestedSlippageBps, []);
          }

          // A separate request starts after the original simulation releases its pin.
          mintSlot = holderSlot = 102;
          pausedMint = undefined;
          const stale = await simulate();
          assert.equal(stale.evidenceBundle.holderSnapshotSlot, 102);
          assert.equal(stale[verdictKey], "UNKNOWN");
          assert.equal(stale.riskGrade, "UNVERIFIED");
          assert.equal(stale.failClosed, true);
          assert.equal(stale.guardrail.latestObservedMintSlot, 202);
          assert.equal(stale.guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
          assert.equal(stale.guardrail.failClosed, true);
          const rejectedMint = await inspectSolanaMintOnChain(JUP_MINT, env);
          assert.equal(rejectedMint.slot, 102);
          assert.equal(rejectedMint.holderCheckStatus, "UNAVAILABLE");
          assert.match(rejectedMint.holderCheckError, /slot 102 is older than observed slot 202/);

          mintSlot = holderSlot = 205;
          const fresh = await simulate();
          assert.equal(fresh.evidenceBundle.holderSnapshotSlot, 205);
          assert.equal(fresh[verdictKey], "SAFE");
          assert.equal(fresh.guardrail.recommendedAction, "EXECUTE");
          assert.equal(fresh.guardrail.failClosed, false);
          assert.equal((await inspectSolanaMintOnChain(JUP_MINT, env)).holderCheckStatus, "VERIFIED");
        } finally {
          release.resolve();
          await older;
          beforeQuote = pausedMint = undefined;
          mintSlot = 481500000;
          holderSlot = 481500001;
          dexId = "raydium-clmm";
          rotatedMints.clear();
          requestedSlippageBps.length = 0;
          clearSolanaRpcState();
          clearCoingeckoState();
        }
      });
    }
  }
  await t.test("REST and MCP reject malformed Jupiter thresholds and context slots", async () => {
    try {
      for (const [, overrides] of invalidJupiterQuotes) {
        quoteOverrides = overrides;
        for (const simulate of [simulateRest, simulateMcp]) {
          const { guardrail } = await simulate();
          assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
          assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
          assert.equal(guardrail.failClosed, true);
          assert.match(guardrail.jupiterQuoteError, /invalid quote schema/);
        }
      }
    } finally {
      quoteOverrides = undefined;
      requestedSlippageBps.length = 0;
    }
  });
  await t.test("REST and MCP reject a Jupiter quote outside the observed slot window", async () => {
    try {
      quoteOverrides = { contextSlot: 1 };
      for (const simulate of [simulateRest, simulateMcp]) {
        const { guardrail } = await simulate();
        assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
        assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
        assert.equal(guardrail.failClosed, true);
        assert.equal(guardrail.jupiterQuoteError, "Jupiter quote contextSlot is stale relative to observed Solana slot");
      }
      const audit = await auditRest();
      const guardrail = await executeSwapGuardrail({ audit: { ...audit, onchain: undefined }, tradeUsd: 1000, env });
      assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(guardrail.failClosed, true);
      assert.equal(guardrail.jupiterQuoteError, "Jupiter quote contextSlot is stale relative to observed Solana slot");
    } finally {
      quoteOverrides = undefined;
      requestedSlippageBps.length = 0;
    }
  });
  quotedSlippageBps = 50;
  for (const simulate of [simulateRest, simulateMcp]) {
    const { guardrail } = await simulate(0.1);
    assert.equal(guardrail.failClosed, true);
    assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
    assert.match(guardrail.jupiterQuoteError, /invalid quote schema/);
    assert.deepEqual(requestedSlippageBps.splice(0), ["10"]);
  }
  const { guardrail: subBpsGuardrail } = await simulateRest(0.009);
  assert.equal(subBpsGuardrail.failClosed, true);
  assert.equal(subBpsGuardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
  assert.deepEqual(requestedSlippageBps, []);
  quotedSlippageBps = 10;
  jupiterStatus = 404;
  for (const simulate of [simulateRest, simulateMcp]) {
    const { guardrail } = await simulate();
    assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
    assert.match(guardrail.jupiterQuoteError, /HTTP 404/);
  }
  dexId = "raydium-cpmm";
  holderChartStatus = 503;
  clearCoingeckoState();
  const missingChart = await (await req(`/api/audit/${JUP_MINT}`)).json();
  assert.equal(missingChart.holderChartStatus, "UNAVAILABLE");
  assert.match(missingChart.holderChartError, /503/);
  assert.equal(missingChart.risk.verdict, "UNKNOWN");
  assert.equal(missingChart.risk.grade, "UNVERIFIED");
  // Clear cooldown between requests so each request can fetch token detail before chart fails.
  for (const simulate of [simulateRest, simulateMcp]) {
    clearCoingeckoState();
    const result = await simulate();
    assert.equal(result.guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(result.guardrail.failClosed, true);
  }
  for (const tier of ["demo", "public"]) {
    clearCoingeckoState();
    const lowerTierEnv = tier === "demo" ? { ...env, COINGECKO_API_TIER: "demo" } : RPC_ENV;
    const lowerTierAudit = await executeTokenAudit(JUP_MINT, lowerTierEnv, origin);
    assert.equal(lowerTierAudit.holderChartStatus, "NOT_REQUESTED");
    assert.equal(simulateSwapGuardrail({ tradeUsd: 1000, audit: lowerTierAudit }).recommendedAction, "EXECUTE");
  }
  for (const key of [undefined, "", "  "]) {
    clearCoingeckoState();
    const missingKeyEnv = { ...env, COINGECKO_API_KEY: key };
    const audit = await executeTokenAudit(JUP_MINT, missingKeyEnv, origin);
    const reason = "COINGECKO_API_TIER=pro is configured without COINGECKO_API_KEY; required Pro holder-chart check could not run";
    assert.equal(audit.holderChartStatus, "UNAVAILABLE");
    assert.equal(audit.holderChartError, reason);
    assert.equal(audit.risk.verdict, "UNKNOWN");
    assert.equal(audit.risk.grade, "UNVERIFIED");
    assert.equal(audit.risk.failClosed, true);
    const { result } = await handleMcpJsonRpc(mcpToolCall("simulate_swap_guardrail", simulateArgs), missingKeyEnv, origin);
    const { guardrail } = result.structuredContent;
    assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(guardrail.failClosed, true);
    assert.equal(guardrail.rationale, reason);
  }
  holderChartStatus = undefined;

  for (const absent of [false, true]) {
    omitPools = absent;
    poolReserve = absent ? "5000000" : null;
    clearCoingeckoState();
    const missingPoolReserve = await (await req(`/api/audit/${JUP_MINT}`)).json();
    assert.equal(missingPoolReserve.token.totalReserveUsd, 5_000_000);
    assert.equal(missingPoolReserve.primaryPool === null, absent);
    assert.equal(missingPoolReserve.risk.verdict, "UNKNOWN");
    assert.equal(missingPoolReserve.risk.grade, "UNVERIFIED");
    assert.equal(missingPoolReserve.risk.liquidityVerified, false);
    assert.equal(missingPoolReserve.risk.maxSafeTradeUsd, null);
    assert.equal(missingPoolReserve.evidenceBundle.reserveUsd, null);
    const missingPoolBatch = await (await req("/api/batch-audit", "POST", { mints: [JUP_MINT] })).json();
    assert.equal(missingPoolBatch.results[0].reserveUsd, null);
    for (const result of [await simulateRest(), await simulateMcp()]) {
      assert.equal(result.guardrail.reserveUsd, null);
      assert.equal(result.guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(result.guardrail.failClosed, true);
      assert.equal(result.guardrail.primaryPoolAddress, null);
      assert.equal(result.guardrail.priceImpactPct, null);
      assert.equal(result.guardrail.estimatedSlippagePct, null);
    }
  }
  omitPools = false;

  function assertOutageGuidance(data) {
    assert.equal(data.guardrail.recommendedAction, "ABORT");
    assert.equal(data.guardrail.failClosed, true);
    assert.match(data.guardrail.rationale, /CoinGecko token detail is unavailable/);
    assert.equal(data.ownershipDisclosure, OWNERSHIP_DISCLOSURE);
    assert.deepEqual(data.attribution, COINGECKO_ATTRIBUTION);
  }
  for (const status of [429, 502, 503, 504]) {
    const retryAfter = [429, 503].includes(status) ? "7" : null;
    tokenDetailStatus = status;
    clearCoingeckoState();
    await assert.rejects(executeTokenAudit(JUP_MINT, env, origin), (err) => {
      assert.equal(err.status, status);
      assert.equal(err.retryAfter, retryAfter === null ? null : 7);
      assertOutageGuidance(err.details);
      return true;
    });
    for (const path of [`/api/audit/${JUP_MINT}`, `/api/simulate?mint=${JUP_MINT}`]) {
      clearCoingeckoState();
      const response = await req(path);
      assert.equal(response.status, status);
      assert.equal(response.headers.get("Retry-After"), retryAfter);
      assertOutageGuidance(await response.json());
    }
    for (const tool of ["audit_solana_token", "simulate_swap_guardrail"]) {
      clearCoingeckoState();
      const response = await req("/mcp", "POST", mcpToolCall(tool, simulateArgs));
      assert.equal(response.status, status);
      assert.equal(response.headers.get("Retry-After"), retryAfter);
      const { result } = await response.json();
      assert.equal(result.isError, true);
      assertOutageGuidance(result.structuredContent);
    }
  }

  await t.test("CoinGecko 503 preserves NO_SUPPLY DANGER across REST, Blink and MCP", async (t) => {
    tokenDetailStatus = 503;
    pausedMint = parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "0" });
    const requests = [
      [`/api/audit/${JUP_MINT}`],
      [`/api/actions/guard?mint=${JUP_MINT}`],
      [`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER }],
      [`/api/simulate?mint=${JUP_MINT}`],
      ...["audit_solana_token", "simulate_swap_guardrail"].map((tool) =>
        ["/mcp", "POST", mcpToolCall(tool, simulateArgs)]),
    ];
    try {
      for (const [path, method, body] of requests) {
        clearCoingeckoState();
        clearSolanaRpcState();
        const response = await req(path, method, body);
        assert.equal(response.status, 503, path);
        assert.equal(response.headers.get("Retry-After"), "7");
        let payload = await response.json();
        if (path === "/mcp") {
          assert.equal(payload.result.isError, true);
          payload = payload.result.structuredContent;
        }
        assertOutageGuidance(payload);
        assert.equal(payload.verdict, "DANGER");
        assert.equal(payload.risk.verdict, "DANGER");
        assert.ok(payload.risk.findings.some(({ code }) => code === "ZERO_TOKEN_SUPPLY"));
        assert.equal(payload.onchain.holderCheckStatus, "NO_SUPPLY");
        assert.equal(payload.guardrail.riskVerdict, "DANGER");
      }
      await t.test("batch audit returns HTTP 200 and preserves the NO_SUPPLY DANGER entry", async () => {
        clearCoingeckoState();
        clearSolanaRpcState();
        const response = await req("/api/batch-audit", "POST", { mints: [JUP_MINT] });
        assert.equal(response.status, 200);
        const { count, results } = await response.json();
        assert.equal(count, 1);
        assert.equal(results.length, 1);
        const [entry] = results;
        assert.equal(entry.mint, JUP_MINT);
        assert.match(entry.error, /CoinGecko HTTP 503/);
        assert.equal(entry.verdict, "DANGER");
        assert.equal(entry.failClosed, true);
        assert.equal(entry.risk.verdict, "DANGER");
        assert.equal(entry.score, entry.risk.score);
        assert.equal(entry.grade, entry.risk.grade);
        assert.ok(entry.risk.findings.some(({ code }) => code === "ZERO_TOKEN_SUPPLY"));
        assert.equal(entry.onchain.holderCheckStatus, "NO_SUPPLY");
        assertOutageGuidance(entry);
        assert.equal(entry.guardrail.riskVerdict, "DANGER");
        const script = renderDashboardHtml().match(/<script>([\s\S]*?)<\/script>/)[1];
        const escDefinition = script.match(/^const esc = .*$/m)[0];
        const start = script.indexOf('$("btn-batch-bluechips").addEventListener');
        const end = script.indexOf('$("btn-export-triage-csv").addEventListener', start);
        const tbody = {};
        let click;
        const elements = {
          "triage-body": tbody,
          "triage-stats": {},
          "btn-batch-bluechips": { addEventListener: (event, listener) => {
            assert.equal(event, "click");
            click = listener;
          } },
        };
        runInNewContext(escDefinition + "\n" + script.slice(start, end), {
          $: (id) => elements[id],
          window: {},
          fetch: async (url, init) => {
            assert.equal(url, "/api/batch-audit");
            assert.equal(init.method, "POST");
            return Response.json({ count, results });
          },
        });
        await click();
        assert.match(tbody.innerHTML, /<span class="badge DANGER">DANGER<\/span> <b>ABORT<\/b> .*CoinGecko HTTP 503/);
        assert.ok(tbody.innerHTML.includes(JUP_MINT));
      });
    } finally {
      tokenDetailStatus = pausedMint = undefined;
      clearCoingeckoState();
      clearSolanaRpcState();
    }
  });

  await t.test("CoinGecko fetch failure preserves NO_SUPPLY DANGER across REST, Blink and MCP", async (t) => {
    pausedMint = parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "0" });
    beforeTokenDetail = () => { throw new TypeError("fetch failed"); };
    t.after(() => {
      pausedMint = beforeTokenDetail = undefined;
      clearCoingeckoState();
      clearSolanaRpcState();
    });
    for (const [path, method, body] of [
      [`/api/audit/${JUP_MINT}`],
      [`/api/actions/guard?mint=${JUP_MINT}`],
      [`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER }],
      [`/api/simulate?mint=${JUP_MINT}`],
      ...["audit_solana_token", "simulate_swap_guardrail"].map((tool) =>
        ["/mcp", "POST", mcpToolCall(tool, simulateArgs)]),
      ["/api/batch-audit", "POST", { mints: [JUP_MINT] }],
    ]) {
      clearCoingeckoState();
      clearSolanaRpcState();
      const response = await req(path, method, body);
      const batch = path === "/api/batch-audit";
      assert.equal(response.status, batch ? 200 : 503, path);
      let payload = await response.json();
      if (batch) {
        assert.equal(payload.count, 1);
        assert.equal(payload.results.length, 1);
        [payload] = payload.results;
      } else if (path === "/mcp") {
        assert.equal(payload.result.isError, true);
        payload = payload.result.structuredContent;
      }
      assert.equal(payload.error, "fetch failed", path);
      assert.equal(payload.verdict, "DANGER", path);
      assert.equal(payload.risk.verdict, "DANGER", path);
      assert.ok(payload.risk.findings.some(({ code }) => code === "ZERO_TOKEN_SUPPLY"), path);
      assert.equal(payload.onchain.holderCheckStatus, "NO_SUPPLY", path);
      assert.equal(payload.guardrail.riskVerdict, "DANGER", path);
      assertOutageGuidance(payload);
    }
  });

  await t.test("holder RPC HTTP 504 preserves permanent delegate DANGER in REST and MCP swaps", async () => {
    pausedMint = {
      ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [{ extension: "permanentDelegate", state: { delegate: SAMPLE_PAYER } }] }),
      owner: SPL_TOKEN_2022_PROGRAM,
    };
    holderRpcStatus = 504;
    try {
      for (const path of [`/api/simulate?mint=${JUP_MINT}`, "/mcp"]) {
        clearSolanaRpcState();
        const before = largestAccountReads;
        const response = path === "/mcp"
          ? await req(path, "POST", mcpToolCall("simulate_swap_guardrail", simulateArgs))
          : await req(path);
        assert.equal(response.status, 200);
        const payload = await response.json();
        const data = path === "/mcp" ? payload.result.structuredContent : payload;
        assert.equal(path === "/mcp" ? data.riskVerdict : data.verdict, "DANGER");
        assert.equal(data.guardrail.riskVerdict, "DANGER");
        assert.equal(data.guardrail.recommendedAction, "ABORT");
        assert.equal(data.guardrail.failClosed, true);
        assert.equal(largestAccountReads - before, 3);
      }
    } finally {
      holderRpcStatus = pausedMint = undefined;
      clearCoingeckoState();
      clearSolanaRpcState();
    }
  });

  await t.test("holder RPC HTTP 504 preserves permanent delegate DANGER in Blink POST and simulation", async () => {
    pausedMint = {
      ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [{ extension: "permanentDelegate", state: { delegate: SAMPLE_PAYER } }] }),
      owner: SPL_TOKEN_2022_PROGRAM,
    };
    holderRpcStatus = 504;
    try {
      for (holderRpcRetryAfter of [undefined, "0"]) {
        for (const [route, method, data] of [
          ["guard", "POST", { account: SAMPLE_PAYER }],
          ["simulate", "GET", undefined],
        ]) {
          clearSolanaRpcState();
          const before = largestAccountReads;
          const response = await req(`/api/actions/${route}?mint=${JUP_MINT}`, method, data);
          const payload = await response.json();
          assert.equal(largestAccountReads - before, 3);
          assert.equal(payload.verdict, "DANGER");
          assert.match(payload.evidenceSha256, /^[0-9a-f]{64}$/);
          if (holderRpcRetryAfter === undefined) {
            assert.equal(response.status, 503);
            assert.match(payload.error, /gateway cooldown active/);
            assert.ok(payload.risk.findings.some(({ code }) => code === "TOKEN2022_PERMANENT_DELEGATE"));
          } else {
            assert.equal(response.status, 200);
            const memoText = route === "guard" ? payload.memoText : payload.mainnetTransaction.memoText;
            assert.match(memoText, /\|verdict=DANGER\|/);
            assert.ok(memoText.endsWith(`|sha256=${payload.evidenceSha256}`));
            if (route === "simulate") assert.equal(payload.mainnetTransaction.simulation.ok, true);
          }
        }
      }
    } finally {
      holderRpcRetryAfter = holderRpcStatus = pausedMint = undefined;
      clearCoingeckoState();
      clearSolanaRpcState();
    }
  });

  // Strict 400 validation on bad params
  assert.equal((await req("/api/scan?limit=-1")).status, 400);
  assert.equal((await req("/api/scan?mode=invalid")).status, 400);
  assert.equal((await req(`/api/simulate?mint=${JUP_MINT}&tradeUsd=0`)).status, 400);
  assert.equal((await req("/api/batch-audit", "POST", { mints: ["bad-mint"] })).status, 400);
});

test("6. fetchUpstreamJson enforces per-hostname RFC 9110 Retry-After cooldowns on 429 and 503", async (t) => {
  clearCoingeckoState();
  const now = Date.parse("2026-12-14T15:00:00Z");
  t.mock.timers.enable({ apis: ["Date"], now });
  const futureDate = new Date(now + 8000).toUTCString();
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url) => {
    const u = String(url);
    requests.push(u);
    if (u.endsWith("/ok")) return Response.json({ ok: true });
    if (new URL(u).hostname === "rl.example.test") {
      return new Response("limited", { status: 429, headers: { "Retry-After": "5" } });
    }
    return new Response("down", { status: 503, headers: { "Retry-After": futureDate } });
  });

  await assert.rejects(fetchUpstreamJson("https://rl.example.test/a", {}, { ttlMs: 0 }), { status: 429, retryAfter: 5 });
  await assert.rejects(fetchUpstreamJson("https://rl.example.test/ok", {}, { ttlMs: 0 }), { status: 429, retryAfter: 5 });
  await assert.rejects(fetchUpstreamJson("https://down.example.test/a", {}, { ttlMs: 0 }), { status: 503, retryAfter: 8 });
  t.mock.timers.tick(5000);
  const res = await fetchUpstreamJson("https://rl.example.test/ok", {}, { ttlMs: 0 });
  assert.deepEqual(res.data, { ok: true });
  await assert.rejects(fetchUpstreamJson("https://down.example.test/ok", {}, { ttlMs: 0 }), { status: 429, retryAfter: 3 });
  assert.deepEqual(requests, ["https://rl.example.test/a", "https://down.example.test/a", "https://rl.example.test/ok"]);
});

test("P0.1 aggregate token reserve cannot certify a primary pool", () => {
  const token = { totalReserveUsd: 5_000_000 };
  const onchain = {
    found: true, isMintAccount: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true,
    holderCheckStatus: "VERIFIED", nonLpTop10OwnersPct: 20,
  };
  for (const pool of [null, { reserveUsd: null }, {}]) {
    const risk = scoreTokenRisk({ pool, token, onchain });
    assert.equal(risk.liquidityVerified, false);
    assert.equal(risk.verdict, "UNKNOWN");
    assert.equal(risk.grade, "UNVERIFIED");
    assert.equal(risk.maxSafeTradeUsd, null);
  }
  const danger = scoreTokenRisk({ token, onchain: { ...onchain, extensions: ["permanentDelegate"] } });
  assert.equal(danger.verdict, "DANGER");
});

test("P0.2 malformed SPL mint fields never imply authority revocation", async (t) => {
  clearSolanaRpcState();
  let info;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { method } = JSON.parse(init.body);
    assert.equal(url, RPC_URL);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    assert.equal(method, "getAccountInfo");
    return rpcResult({ value: { owner: SPL_TOKEN_PROGRAM, data: { parsed: { type: "mint", info } } } });
  });

  for (const [field, values] of Object.entries({
    isInitialized: [undefined, false, "true", 1],
    mintAuthority: [undefined, "", "invalid", 3],
    freezeAuthority: [undefined, "", "invalid", 3],
    decimals: [undefined, null, "6", 1.5, -1, 19],
    supply: [undefined, null, "", "-1", "1.2", "0xa", " 10", 100, [100]],
  })) {
    for (const value of values) {
      info = { ...VERIFIED_MINT_INFO, [field]: value };
      const inspection = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
      const label = `${field} = ${String(value)}`;
      assert.equal(inspection.found, false, label);
      assert.equal(inspection.isMintAccount, false, label);
      assert.equal(inspection.holderCheckStatus, "UNAVAILABLE", label);
      assert.equal(inspection.mintAuthorityRevoked, undefined, label);
      assert.equal(inspection.freezeAuthorityRevoked, undefined, label);
      assert.match(inspection.error, new RegExp(field));
    }
  }
  info = { ...VERIFIED_MINT_INFO, mintAuthority: SYSTEM_PROGRAM, supply: "0" };
  const valid = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  assert.equal(valid.found, true);
  assert.equal(valid.mintAuthority, SYSTEM_PROGRAM);
  assert.equal(valid.mintAuthorityRevoked, false);
  assert.equal(valid.freezeAuthorityRevoked, true);
  assert.equal(valid.holderCheckStatus, "NO_SUPPLY");
});

test("P0.3 every nonzero holder requires a valid token program, parsed account, mint and owner", () => {
  const args = {
    supplyRawBig: 100n, decimals: 0, mintAddress: JUP_MINT, mintOwnerProgram: SPL_TOKEN_PROGRAM,
    largestAccounts: [{ address: SAMPLE_PAYER, amount: "25" }],
    largestAccountsSlot: 100, holderSnapshotSlot: 100,
    ownerAccountInfosByAddress: new Map([[WHALE_OWNER, { owner: SYSTEM_PROGRAM }]]),
  };
  for (const modify of [
    (account) => { delete account.owner; },
    (account) => { account.owner = SYSTEM_PROGRAM; },
    (account) => { delete account.data.parsed.type; },
    (account) => { account.data.parsed.type = "mint"; },
    (account) => { delete account.data.parsed.info.mint; },
    (account) => { account.data.parsed.info.mint = SAMPLE_PAYER; },
    (account) => { delete account.data.parsed.info.owner; },
    (account) => { account.data.parsed.info.owner = "#invalid"; },
    (account) => {
      delete account.data.parsed.info.mint;
      account.data.parsed.info.tokenAmount.amount = "0";
    },
  ]) {
    const account = parsedTokenAccount(WHALE_OWNER, "25");
    modify(account);
    const result = aggregateHoldersByOwner({
      ...args,
      largestAccounts: [{ ...args.largestAccounts[0], amount: account.data.parsed.info.tokenAmount.amount }],
      tokenAccountInfos: [account],
    });
    assert.equal(result.holderCheckStatus, "UNAVAILABLE");
    assert.equal(result.nonLpTop10OwnersPct, null);
    assert.match(result.holderCheckError, /token program, parsed type, mint, or owner/);
  }
  for (const program of [SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM]) {
    const result = aggregateHoldersByOwner({
      ...args, mintOwnerProgram: program, tokenAccountInfos: [parsedTokenAccount(WHALE_OWNER, "25", program)],
    });
    assert.equal(result.holderCheckStatus, "VERIFIED");
    assert.equal(result.nonLpTop10OwnersPct, 25);
    const differentProgram = program === SPL_TOKEN_PROGRAM ? SPL_TOKEN_2022_PROGRAM : SPL_TOKEN_PROGRAM;
    const mismatched = aggregateHoldersByOwner({
      ...args, mintOwnerProgram: program, tokenAccountInfos: [parsedTokenAccount(WHALE_OWNER, "25", differentProgram)],
    });
    assert.equal(mismatched.holderCheckStatus, "UNAVAILABLE");
  }
});

test("P0.5 top-20 coverage produces bounds and blocks a materially incomplete owner sample", async (t) => {
  clearSolanaRpcState();
  const suffixes = "23456789ABCDEFGHJKLM";
  const owners = [...suffixes].map((suffix) => "1".repeat(31) + suffix);
  let amounts;
  let supply;
  let withVault = false;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, RPC_URL);
    const { method, params } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") {
      const info = { ...VERIFIED_MINT_INFO, supply: String(supply), decimals: 0 };
      return rpcResult({ value: { owner: SPL_TOKEN_PROGRAM, data: { parsed: { type: "mint", info } } } });
    }
    if (method === "getTokenLargestAccounts") {
      return rpcResult({ value: amounts.map((amount, i) => ({ address: i === 0 ? ORCA_VAULT : owners[i], amount: String(amount) })) });
    }
    assert.equal(method, "getMultipleAccounts");
    if (params[1].encoding === "jsonParsed") {
      assert.equal(params[0][0], JUP_MINT);
      return rpcResult({ value: [
        parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: String(supply), decimals: 0 }),
        ...amounts.map((amount, i) => parsedTokenAccount(withVault && i === 0 ? ORCA_VAULT_OWNER : owners[i], String(amount))),
      ] });
    }
    return rpcResult({ value: params[0].map((owner) => owner === ORCA_VAULT_OWNER ? orcaPool() : { owner: SYSTEM_PROGRAM }) });
  });

  const pool = { reserveUsd: 5_000_000 };
  // The RPC response covers the twenty balances of 10. Another 100 balances of 9 make up the remaining supply.
  amounts = Array(20).fill(10);
  supply = 20 * 10 + 100 * 9;
  const incomplete = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  assert.equal(incomplete.sampledTop20SupplyPct, 18.18);
  assert.equal(incomplete.unsampledSupplyPct, 81.82);
  assert.equal(incomplete.minSampledAccountPct, 0.91);
  assert.equal(incomplete.nonLpTop10OwnersPct, 9.09);
  assert.equal(incomplete.nonLpTop10OwnersPctIsLowerBound, true);
  assert.equal(incomplete.nonLpTop10OwnersUpperBoundPct, 90.91);
  assert.equal(incomplete.holderSampleTruncated, true);
  assert.equal(incomplete.holderCheckStatus, "VERIFIED");
  assert.equal(incomplete.holderCoverageComplete, false);
  assert.equal(incomplete.maxPossibleNonLpTop10Pct, 90.91);
  const unknown = scoreTokenRisk({ pool, onchain: incomplete });
  assert.equal(unknown.verdict, "UNKNOWN");
  assert.equal(unknown.grade, "UNVERIFIED");
  assert.equal(unknown.failClosed, true);
  const finding = unknown.findings.find(({ code }) => code === "HOLDER_TOP20_SAMPLE_INCOMPLETE");
  assert.equal(finding.severity, "HIGH");
  assert.match(finding.detail, /lower bound of 9\.09%.*upper bound of 90\.91%/);
  assert.equal(runAutonomousPolicyTriage([{ pool, onchain: incomplete, risk: unknown }]).decisions[0].decision, "WATCH");

  for (const [balances, expectedCoverage, lower, upper] of [
    [[...Array(10).fill(40), ...Array(10).fill(4)], 44, 40, 96],
    [Array(20).fill(25), 50, 25, 75],
  ]) {
    amounts = balances;
    supply = 1000;
    clearSolanaRpcState();
    const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(onchain.sampledTop20SupplyPct, expectedCoverage);
    assert.equal(onchain.nonLpTop10OwnersPct, lower);
    assert.equal(onchain.maxPossibleNonLpTop10Pct, upper);
    assert.equal(onchain.holderCheckStatus, "VERIFIED");
    assert.equal(onchain.holderSampleTruncated, true);
    const risk = scoreTokenRisk({ pool, onchain });
    assert.equal(risk.verdict, "UNKNOWN");
    assert.equal(risk.grade, "UNVERIFIED");
    assert.equal(risk.failClosed, true);
    assert.equal(runAutonomousPolicyTriage([{ pool, onchain, risk }], { maxTop10Pct: 100 }).decisions[0].decision, "WATCH");

    const danger = scoreTokenRisk({ pool, onchain: { ...onchain, extensions: ["permanentDelegate"] } });
    assert.equal(danger.verdict, "DANGER");
  }

  withVault = true;
  supply = 100;
  for (const [balances, complete, upper, truncated] of [
    [[46, ...Array(19).fill(1)], false, 45, true],
    [[47, ...Array(19).fill(1)], false, 44, false],
    [[81, ...Array(19).fill(1)], true, 10, false],
    [[90, ...Array(10).fill(1)], true, 10, false],
  ]) {
    amounts = balances;
    clearSolanaRpcState();
    const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(onchain.holderCoverageComplete, complete);
    assert.equal(onchain.maxPossibleNonLpTop10Pct, upper);
    assert.equal(onchain.holderSampleTruncated, truncated);
    if (upper === 44) {
      const risk = scoreTokenRisk({ pool, onchain });
      assert.equal(risk.verdict, "SAFE");
      const entries = [{ pool, onchain, risk }];
      assert.equal(runAutonomousPolicyTriage(entries, { maxTop10Pct: 44 }).decisions[0].decision, "PASS");
      assert.equal(runAutonomousPolicyTriage(entries, { maxTop10Pct: 43 }).decisions[0].decision, "WATCH");
    }
  }
});

test("P0.6 each RPC URL must prove Mainnet before use, including a same-host fallback URL", async (t) => {
  const primary = "https://rpc.example.test/mainnet-primary";
  const wrongNetwork = "https://rpc.example.test/wrong-network";
  const fallback = "https://rpc.example.test/mainnet-fallback";
  const endpoints = [primary, wrongNetwork, fallback];
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { method } = JSON.parse(init.body);
    assert.equal(init.redirect, "manual");
    calls.push([url, method]);
    if (method === "getGenesisHash") {
      return rpcResult(url === wrongNetwork ? "different-genesis" : SOLANA_MAINNET_GENESIS_HASH);
    }
    assert.notEqual(url, wrongNetwork);
    if (url === primary) return Response.json({ error: { message: "Method unavailable" } });
    assert.equal(url, fallback);
    return rpcResult("fallback-result");
  });
  for (const method of [
    "getAccountInfo", "getTokenAccountsByOwner", "getBalance", "getLatestBlockhash", "simulateTransaction",
  ]) {
    clearSolanaRpcState();
    calls.length = 0;
    const response = await solanaRpc(method, [], endpoints);
    assert.equal(response.result, "fallback-result");
    assert.equal(response.rpcUrl, fallback);
    assert.deepEqual(calls, [
      [primary, "getGenesisHash"], [primary, method], [wrongNetwork, "getGenesisHash"],
      [fallback, "getGenesisHash"], [fallback, method],
    ]);
    await solanaRpc(method, [], [fallback]);
    assert.deepEqual(calls.slice(5), [[fallback, method]]);
  }

  clearSolanaRpcState();
  calls.length = 0;
  await assert.rejects(solanaRpc("getAccountInfo", [], [wrongNetwork]), { code: "WRONG_SOLANA_NETWORK" });
  assert.deepEqual(calls, [[wrongNetwork, "getGenesisHash"]]);
  const genesis = await assertSolanaMainnet({ HELIUS_MAINNET_RPC: wrongNetwork, SOLANA_MAINNET_RPC: fallback });
  assert.deepEqual(genesis, { genesisHash: SOLANA_MAINNET_GENESIS_HASH, rpcUrl: fallback });
  assert.deepEqual(calls.slice(1), [[wrongNetwork, "getGenesisHash"], [fallback, "getGenesisHash"]]);
});

test("P0.7 absent risk requires manual review", () => {
  const trade = { tradeUsd: 100, reserveUsd: 1_000_000 };
  for (const riskScore of [undefined, null]) {
    for (const riskVerdict of [undefined, null]) {
      const result = simulateWithPool({ ...trade, riskScore, riskVerdict });
      assert.equal(result.recommendedAction, "REQUIRE_MANUAL_REVIEW");
      assert.equal(result.failClosed, true);
      assert.match(result.rationale, /risk score or verdict is required/);
    }
  }
  assert.equal(simulateWithPool({ ...trade, riskScore: 90 }).recommendedAction, "EXECUTE");
  assert.equal(simulateWithPool({ ...trade, riskVerdict: "SAFE" }).recommendedAction, "EXECUTE");
});

test("Non-finite swap risk scores require manual review even with a SAFE verdict", () => {
  for (const riskScore of [NaN, Infinity, -Infinity]) {
    const result = simulateWithPool({ tradeUsd: 100, reserveUsd: 1_000_000, riskScore, riskVerdict: "SAFE" });
    assert.equal(result.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.equal(result.failClosed, true);
    assert.equal(result.riskVerdict, "UNKNOWN");
    assert.equal(result.suggestedChunks, 0);
  }
});

test("MCP rejects non-object tool arguments before fetching", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => assert.fail("Unexpected upstream fetch"));
  for (const args of [null, [], ["mint"], "mint", 5, false]) {
    const result = await handleMcpJsonRpc(mcpToolCall("scan_solana_trending_longtail", args));
    assert.deepEqual(result, {
      jsonrpc: "2.0",
      id: 2,
      error: { code: -32602, message: "Invalid params: arguments must be a JSON object" },
    });
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("P1.8 both slippage thresholds use unrounded price impact", () => {
  const risk = { riskScore: 90, riskVerdict: "SAFE", maxAllowedSlippagePct: 2 };
  const split = simulateWithPool({ ...risk, tradeUsd: 1022.5, reserveUsd: 100_000 });
  assert.equal(split.estimatedPriceImpactPct, 2);
  assert.equal(split.recommendedAction, "SPLIT_ORDERS");
  const abort = simulateWithPool({ ...risk, tradeUsd: 4349, reserveUsd: 100_000 });
  assert.equal(abort.estimatedPriceImpactPct, 8);
  assert.equal(abort.recommendedAction, "ABORT");
  assert.equal(simulateWithPool({ ...risk, tradeUsd: 1000, reserveUsd: 98_000 }).recommendedAction, "EXECUTE");
  assert.equal(simulateWithPool({ ...risk, tradeUsd: 4000, reserveUsd: 92_000 }).recommendedAction, "SPLIT_ORDERS");
});

test("P1.9 invalid core and MCP triage policies fail before any upstream request", async (t) => {
  const fetchMock = t.mock.method(globalThis, "fetch", async () => {
    assert.fail("Invalid policy must be rejected before an upstream request");
  });
  const invalid = { status: 400, code: "INVALID_PARAM" };
  for (const [name, values] of Object.entries({
    minScore: ["bad", "70", NaN, Infinity, -1, 101, null],
    minLiquidityUsd: ["bad", NaN, Infinity, -1, null],
    maxTop10Pct: ["bad", NaN, -1, 101, null],
    requireRevokedAuthorities: ["false", 0, null],
  })) {
    for (const value of values) {
      const args = { [name]: value };
      assert.throws(() => runAutonomousPolicyTriage([], args), invalid);
      const { error } = await handleMcpJsonRpc(mcpToolCall("autonomous_watchlist_triage", args));
      assert.equal(error.code, -32602);
      assert.match(error.message, new RegExp(name));
    }
  }
  assert.equal(fetchMock.mock.callCount(), 0);
  const { rules } = runAutonomousPolicyTriage([], {
    minScore: 0, minLiquidityUsd: 0, maxTop10Pct: 100, requireRevokedAuthorities: false,
  });
  assert.deepEqual(rules, {
    minScore: 0, minLiquidityUsd: 0, maxTop10Pct: 100, requireRevokedAuthorities: false, failClosedOnUnverified: true,
  });
});

test("P1.11 a wallet requires a numeric balance and both token account lists", async (t) => {
  clearSolanaRpcState();
  let balance;
  let spl;
  let token2022;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, RPC_URL);
    const { method, params } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getBalance") return rpcResult(balance);
    assert.equal(method, "getTokenAccountsByOwner");
    const program = params[1].programId;
    assert.ok([SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM].includes(program));
    return rpcResult(program === SPL_TOKEN_PROGRAM ? spl : token2022);
  });
  for (const [badBalance, badSpl, badToken2022] of [
    [{}, null, null],
    [{ value: "0" }, null, null],
    [null, {}, null],
    [null, { value: {} }, null],
    [null, null, {}],
    [null, null, { value: {} }],
  ]) {
    balance = badBalance ?? { value: 0 };
    spl = badSpl ?? { value: [] };
    token2022 = badToken2022 ?? { value: [] };
    await assert.rejects(inspectSolanaWalletHoldings(SAMPLE_PAYER, RPC_ENV), {
      status: 503, code: "RPC_MALFORMED", message: "Solana RPC returned malformed wallet account response",
    });
  }
  const walletItem = (type, mint, amount, decimals, program = SPL_TOKEN_PROGRAM, owner = SAMPLE_PAYER) => ({
    account: { owner: program, data: { parsed: { type, info: { mint, owner, tokenAmount: { amount, decimals } } } } },
  });
  for (const item of [
    {},
    walletItem("mint", JUP_MINT, "0", 6),
    walletItem("account", "invalid", "0", 6),
    walletItem("account", JUP_MINT, [100], 6),
    walletItem("account", JUP_MINT, "-1", 6),
    walletItem("account", JUP_MINT, "0", "6"),
  ]) {
    for (const badProgram of [SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM]) {
      spl = { value: badProgram === SPL_TOKEN_PROGRAM ? [item] : [] };
      token2022 = { value: badProgram === SPL_TOKEN_2022_PROGRAM ? [
        item.account ? { account: { ...item.account, owner: SPL_TOKEN_2022_PROGRAM } } : item,
      ] : [] };
      await assert.rejects(inspectSolanaWalletHoldings(SAMPLE_PAYER, RPC_ENV), {
        status: 503, code: "RPC_MALFORMED",
      });
    }
  }
  for (const [program, otherProgram] of [
    [SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM],
    [SPL_TOKEN_2022_PROGRAM, SPL_TOKEN_PROGRAM],
  ]) {
    for (const item of [
      walletItem("account", JUP_MINT, "0", 6, otherProgram),
      walletItem("account", JUP_MINT, "0", 6, program, WHALE_OWNER),
    ]) {
      spl = { value: program === SPL_TOKEN_PROGRAM ? [item] : [] };
      token2022 = { value: program === SPL_TOKEN_2022_PROGRAM ? [item] : [] };
      await assert.rejects(inspectSolanaWalletHoldings(SAMPLE_PAYER, RPC_ENV), { status: 503, code: "RPC_MALFORMED" });
    }
  }
  spl = { value: [walletItem("account", JUP_MINT, "0", 6)] };
  token2022 = { value: [] };
  const verified = await inspectSolanaWalletHoldings(SAMPLE_PAYER, RPC_ENV);
  assert.equal(verified.splAccountsVerified, true);
  assert.equal(verified.token2022AccountsVerified, true);
  assert.equal(verified.solBalance, 0);
  assert.equal(verified.tokenCount, 0);
});

test("P1.14 Retry-After accepts HTTP dates or integer seconds and starts at response receipt", async (t) => {
  clearCoingeckoState();
  clearSolanaRpcState();
  const now = Date.parse("2026-12-14T15:00:00Z");
  t.mock.timers.enable({ apis: ["Date"], now });
  for (const malformed of ["1.5", "-1", "1e1", "2026-12-14T15:00:10Z", "Mon, 32 Dec 2026 15:00:10 GMT", "Tue, 14 Dec 2026 15:00:10 GMT"]) {
    assert.equal(parseRetryAfterSeconds(malformed, now), null, malformed);
  }
  for (const date of ["Mon, 14 Dec 2026 15:00:10 GMT", "Monday, 14-Dec-26 15:00:10 GMT", "Mon Dec 14 15:00:10 2026"]) {
    assert.equal(parseRetryAfterSeconds(date, now), 10, date);
  }
  assert.equal(parseRetryAfterSeconds("0", now), 0);
  assert.equal(parseRetryAfterSeconds("7200", now), 7200);
  assert.equal(parseRetryAfterSeconds("Mon, 14 Dec 2026 17:00:00 GMT", now), 7200);

  const attempts = new Map();
  const fetchMock = t.mock.method(globalThis, "fetch", async (url, init) => {
    const method = init?.body ? JSON.parse(init.body).method : null;
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    const count = attempts.get(url) ?? 0;
    attempts.set(url, count + 1);
    if (count > 0) return rpcResult({ ok: true });
    const retryAt = new Date(Date.now() + 10_000).toUTCString();
    t.mock.timers.tick(4000);
    return new Response(null, { status: 503, headers: { "Retry-After": method ? "6" : retryAt } });
  });

  for (const request of [
    () => fetchUpstreamJson("https://cg.example.test/slow", {}, { ttlMs: 0 }),
    () => solanaRpc("getAccountInfo", [], [RPC_URL]),
  ]) {
    await assert.rejects(request(), { status: 503, retryAfter: 6 });
    const count = fetchMock.mock.callCount();
    t.mock.timers.tick(5000);
    await assert.rejects(request(), { status: 429, retryAfter: 1 });
    assert.equal(fetchMock.mock.callCount(), count);
    t.mock.timers.tick(1000);
    await request();
    assert.equal(fetchMock.mock.callCount(), count + 1);
  }
});

test("RPC 502 and 504 cool down the host for five seconds without Retry-After", async (t) => {
  t.after(clearSolanaRpcState);
  let now = 100_000;
  let status = 502;
  t.mock.method(Date, "now", () => now);
  const fetchMock = t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    return status === 200 ? rpcResult({ ok: true }) : new Response(null, { status });
  });
  const request = () => solanaRpc("getAccountInfo", [], [RPC_URL]);
  for (const gatewayStatus of [502, 504]) {
    clearSolanaRpcState();
    status = gatewayStatus;
    await assert.rejects(request(), { status: 503, retryAfter: null });
    const calls = fetchMock.mock.callCount();
    now += 4_999;
    await assert.rejects(request(), { status: 503, retryAfter: null });
    assert.equal(fetchMock.mock.callCount(), calls);
    now++;
    status = 200;
    assert.deepEqual((await request()).result, { ok: true });
    assert.equal(fetchMock.mock.callCount(), calls + 1);
  }
});

test("RPC 502 and 504 honor a 30-second Retry-After without exposing it to callers", async (t) => {
  t.after(clearSolanaRpcState);
  let now = 100_000;
  let status;
  t.mock.method(Date, "now", () => now);
  const fetchMock = t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    return status === 200 ? rpcResult({ ok: true }) :
      new Response(null, { status, headers: { "Retry-After": "30" } });
  });
  const request = () => solanaRpc("getAccountInfo", [], [RPC_URL]);
  for (const gatewayStatus of [502, 504]) {
    clearSolanaRpcState();
    status = gatewayStatus;
    await assert.rejects(request(), { status: 503, retryAfter: null, message: new RegExp(`HTTP ${gatewayStatus}`) });
    const calls = fetchMock.mock.callCount();
    for (const elapsed of [5_001, 24_998]) {
      now += elapsed;
      await assert.rejects(request(), { status: 503, retryAfter: null, message: /gateway cooldown active/ });
      assert.equal(fetchMock.mock.callCount(), calls);
    }
    now++;
    status = 200;
    assert.deepEqual((await request()).result, { ok: true });
    assert.equal(fetchMock.mock.callCount(), calls + 1);
  }
});

test("RPC response body failure cools down the host for exactly five seconds", async (t) => {
  clearSolanaRpcState();
  t.after(clearSolanaRpcState);
  t.mock.timers.enable({ apis: ["Date"], now: 100_000 });
  const failedBody = new Response();
  const readBody = t.mock.method(failedBody, "json", async () => { throw new TypeError("terminated"); });
  const fetchMock = t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    return method === "getGenesisHash" ? rpcResult(SOLANA_MAINNET_GENESIS_HASH) :
      Date.now() < 105_000 ? failedBody : rpcResult({ ok: true });
  });
  const request = () => solanaRpc("getAccountInfo", [], [RPC_URL]);
  await assert.rejects(request(), { name: "TypeError", message: "terminated" });
  assert.equal(readBody.mock.callCount(), 1);
  assert.equal(fetchMock.mock.callCount(), 2);
  t.mock.timers.tick(4_999);
  await assert.rejects(request(), { status: 503, retryAfter: null, message: /gateway cooldown active/ });
  assert.equal(fetchMock.mock.callCount(), 2);
  t.mock.timers.tick(1);
  assert.deepEqual((await request()).result, { ok: true });
  assert.equal(fetchMock.mock.callCount(), 3);
});

test("RPC -32005 honors Retry-After seconds and HTTP dates before retrying", async (t) => {
  t.after(clearSolanaRpcState);
  const started = 100_000;
  let now = started;
  let retryAfter;
  let limited = true;
  t.mock.method(Date, "now", () => now);
  const fetchMock = t.mock.method(globalThis, "fetch", async (_url, init) => {
    if (JSON.parse(init.body).method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    return limited
      ? Response.json({ error: { code: -32005, message: "RPC node is behind" } }, {
          headers: retryAfter ? { "Retry-After": retryAfter } : {},
        })
      : rpcResult({ ok: true });
  });
  const request = () => solanaRpc("getAccountInfo", [], [RPC_URL]);
  for (const header of ["30", new Date(started + 30_000).toUTCString(), undefined]) {
    clearSolanaRpcState();
    now = started;
    retryAfter = header;
    limited = true;
    await assert.rejects(request(), { code: "RPC_METHOD_ERROR" });
    const calls = fetchMock.mock.callCount();
    const cooldown = header ? 30_000 : 5_000;
    for (const elapsed of header ? [5_000, 29_999] : [4_999]) {
      now = started + elapsed;
      await assert.rejects(request(), { status: 503, message: /gateway cooldown active/ });
      assert.equal(fetchMock.mock.callCount(), calls);
    }
    now = started + cooldown;
    limited = false;
    assert.deepEqual((await request()).result, { ok: true });
    assert.equal(fetchMock.mock.callCount(), calls + 1);
  }
});

test("Overlapping Retry-After responses preserve the longest cooldown per provider", async (t) => {
  clearCoingeckoState();
  clearSolanaRpcState();
  t.mock.timers.enable({ apis: ["Date"], now: 100_000 });
  const pending = [];
  t.mock.method(globalThis, "fetch", (url, init) => {
    const method = init?.body ? JSON.parse(init.body).method : null;
    if (method === "getGenesisHash") return Promise.resolve(rpcResult(SOLANA_MAINNET_GENESIS_HASH));
    if (method === "getBalance") return Promise.resolve(rpcResult({ value: 1 }));
    return new Promise((resolve) => pending.push(resolve));
  });
  await solanaRpc("getBalance", [], [RPC_URL]);

  for (const request of [
    () => fetchUpstreamJson("https://cg.example.test/parallel", {}, { ttlMs: 0 }),
    () => solanaRpc("getAccountInfo", [], [RPC_URL]),
  ]) {
    const long = assert.rejects(request(), { status: 429, retryAfter: 20 });
    const short = assert.rejects(request(), (err) => {
      assert.equal(err.status, 503);
      assert.equal(err.retryAfter, 15);
      assert.match(err.message, /retry after 15s/);
      return true;
    });
    assert.equal(pending.length, 2);
    pending.shift()(new Response(null, { status: 429, headers: { "Retry-After": "20" } }));
    await long;
    t.mock.timers.tick(5000);
    pending.shift()(new Response(null, { status: 503, headers: { "Retry-After": "1" } }));
    await short;
    await assert.rejects(request(), { status: 429, retryAfter: 15 });
    assert.equal(pending.length, 0);
  }
});

const packageManifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

test("P1.15 live CI enforces the deployed commit, verified JUP audit and Mainnet simulation", async () => {
  const workflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const script = workflow.match(/node -e '([\s\S]+?)\n\s*'/)[1];
  assert.match(workflow, /EXPECTED_BUILD_COMMIT:.*vars\.EXPECTED_BUILD_COMMIT/);
  const health = {
    ok: true, version: packageManifest.version, failClosed: true, solanaNetwork: "mainnet-beta", buildCommit: "abc1234",
  };
  const audit = {
    onchain: { found: true, isMintAccount: true, holderCheckStatus: "VERIFIED" },
    holderChartStatus: "AVAILABLE",
    risk: { score: 83 },
  };
  const run = (fixture, expected, githubSha, simulationError = null, auditResponse = Response.json(audit)) => runInNewContext(script, {
    require: (name) => ({ "node:assert/strict": assert, "./package.json": packageManifest })[name],
    process: { env: { EXPECTED_BUILD_COMMIT: expected, GITHUB_SHA: githubSha } },
    console: { log() {} },
    fetch: async (url) => {
      if (url.endsWith("/health")) return Response.json(fixture);
      if (url.endsWith("/server-card.json")) return Response.json({ tools: MCP_TOOLS });
      if (url.endsWith(`/api/audit/${JUP_MINT}`)) return auditResponse;
      if (url.endsWith(`/api/actions/simulate?mint=${JUP_MINT}`)) {
        const evidenceSha256 = "a".repeat(64);
        return Response.json({
          ok: true, mint: JUP_MINT, symbol: "JUP", network: "solana-mainnet-beta", evidenceSha256,
          mainnetTransaction: { simulation: { err: simulationError, logs: [evidenceSha256] } },
        });
      }
      assert.ok(url.endsWith("/actions.json"));
      return new Response(null, { headers: { "X-Action-Version": "2.1.3", "X-Blockchain-Ids": SOLANA_MAINNET_CAIP2 } });
    },
  });
  await assert.rejects(run(health), { code: "ERR_ASSERTION" });
  await run(health, undefined, "abc1234" + "0".repeat(33));
  await assert.rejects(run(health, undefined, "def5678" + "0".repeat(33)), { code: "ERR_ASSERTION" });
  await run(health, "abc1234", "def5678");
  await assert.rejects(run(health, "abc1234", undefined, "AccountNotFound"), { code: "ERR_ASSERTION" });
  const brokenRpc = {
    ...audit,
    onchain: { found: false, isMintAccount: null, holderCheckStatus: "UNAVAILABLE" },
    risk: { score: 64, verdict: "UNKNOWN" },
  };
  for (const [body, status, message] of [
    [brokenRpc, 500, /HTTP 200/],
    [brokenRpc, 200, /find the mint/],
    [{ ...audit, onchain: { ...audit.onchain, isMintAccount: false } }, 200, /verify the mint account/],
    [{ ...audit, onchain: { ...audit.onchain, holderCheckStatus: "UNAVAILABLE" } }, 200, /verify on-chain holders/],
    [{ ...audit, holderChartStatus: "UNAVAILABLE" }, 200, /include the Pro holder chart/],
    [{ ...audit, risk: { score: null } }, 200, /finite risk score/],
  ]) {
    await assert.rejects(run(health, "abc1234", undefined, null, Response.json(body, { status })), {
      code: "ERR_ASSERTION", message,
    });
  }
  await run(health, "abc1234" + "0".repeat(33));
  await assert.rejects(run(health, "def5678"), { code: "ERR_ASSERTION" });
  for (const fixture of [
    { ...health, version: "0.0.0" },
    { ...health, buildCommit: "dev" },
    { ...health, buildCommit: "not-a-sha" },
  ]) {
    await assert.rejects(run(fixture, "abc1234"), { code: "ERR_ASSERTION" });
  }
});

test("P1.15 deploy checks git status before invoking Wrangler", { skip: process.platform === "win32" }, () => {
  const run = (treeStatus, statusExit = "0") => spawnSync("sh", ["-c", `
    fixture_status=$1
    fixture_exit=$2
    git() {
      case "$*" in
        "status --porcelain --untracked-files=all") printf '%s' "$fixture_status"; return "$fixture_exit" ;;
        "rev-parse --short=7 HEAD") printf '%s' abc1234 ;;
        *) return 2 ;;
      esac
    }
    npx() { printf '%s\\n' "$@"; }
    ${packageManifest.scripts.deploy}
  `, "deploy-fixture", treeStatus, statusExit], { encoding: "utf8" });
  const clean = run("");
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(clean.stdout, "wrangler\ndeploy\n--var\nBUILD_COMMIT:abc1234\n");

  const dirty = run(" M src/worker.mjs");
  assert.equal(dirty.status, 1);
  assert.equal(dirty.stdout, "");
  assert.match(dirty.stderr, /Refusing to deploy dirty working tree/);

  const untracked = run("?? ignored-by-status-config.txt");
  assert.equal(untracked.status, 1);
  assert.equal(untracked.stdout, "");

  const inaccessible = run("", "128");
  assert.equal(inaccessible.status, 128);
  assert.equal(inaccessible.stdout, "");
});

test("RPC and CoinGecko reject upstream 3xx without requesting a redirect target", async (t) => {
  clearSolanaRpcState();
  clearCoingeckoState();
  let status;
  const fetchMock = t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(init.redirect, "manual");
    const host = new URL(url).hostname;
    assert.ok(["rpc.example.test", "pro-api.coingecko.com"].includes(host));
    if (host === "pro-api.coingecko.com") assert.equal(init.headers["x-cg-pro-api-key"], "fixture-key");
    return new Response(null, { status, headers: { Location: "https://redirect.example.test" } });
  });
  for (status of [300, 302, 304, 307, 399]) {
    for (const request of [
      () => solanaRpc("getBalance", [], [RPC_URL, "https://fallback.example.test"]),
      () => getSolanaTokenDetail(JUP_MINT, { COINGECKO_API_TIER: "pro", COINGECKO_API_KEY: "fixture-key" }),
    ]) {
      const calls = fetchMock.mock.callCount();
      await assert.rejects(request(), {
        status: 502, code: "UPSTREAM_REDIRECT_BLOCKED", message: "Upstream returned unexpected HTTP redirect",
      });
      assert.equal(fetchMock.mock.callCount(), calls + 1);
    }
  }
});

test("holder snapshot uses atomic supply and balances with the matching owners", async (t) => {
  clearSolanaRpcState();
  let balances = ["20", "980"];
  let snapshotSlot = 5;
  let ownerSlot = 5;
  let poolSlot = 5;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, RPC_URL);
    const { method, params } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") {
      return rpcResult({ context: { slot: snapshotSlot - 4 }, value: parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "1000" }) });
    }
    if (method === "getTokenLargestAccounts") {
      return rpcResult({ context: { slot: snapshotSlot - 3 }, value: [
        { address: SYSTEM_PROGRAM, amount: "980" }, { address: ORCA_VAULT, amount: "20" },
      ] });
    }
    assert.equal(method, "getMultipleAccounts");
    if (params[1].encoding === "jsonParsed") {
      assert.deepEqual(params[0], [JUP_MINT, SYSTEM_PROGRAM, ORCA_VAULT]);
      return rpcResult({ context: { slot: snapshotSlot }, value: [
        parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "1000" }),
        parsedTokenAccount(WHALE_OWNER, balances[1]),
        parsedTokenAccount(ORCA_VAULT_OWNER, balances[0]),
      ] });
    }
    return rpcResult({
      context: { slot: params[1].dataSlice ? ownerSlot : poolSlot },
      value: params[0].map((owner) => owner === ORCA_VAULT_OWNER ? orcaPool() : { owner: SYSTEM_PROGRAM }),
    });
  });
  const snapshot = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  assert.equal(snapshot.slot, 5);
  assert.equal(snapshot.largestAccountsSlot, 2);
  assert.equal(snapshot.holderSnapshotSlot, 5);
  assert.equal(snapshot.holderSlotDelta, 3);
  assert.equal(snapshot.supplyRaw, "1000");
  assert.equal(snapshot.holderCoverageComplete, true);
  assert.equal(snapshot.nonLpTop10OwnersPct, 98);
  assert.equal(snapshot.lpVaultSupplyPct, 2);
  assert.equal(snapshot.rawTop10AccountsPct, 100);

  snapshotSlot = 102;
  for ([ownerSlot, poolSlot] of [[50, 102], [102, 50], [102, "102"], [102, undefined]]) {
    clearSolanaRpcState();
    const stale = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(stale.holderCheckStatus, "UNAVAILABLE");
    const invalidSlot = ownerSlot < snapshotSlot ? ownerSlot : poolSlot;
    assert.equal(stale.holderCheckError, `LP/owner account proof slot ${invalidSlot} is older than holder snapshot slot 102`);
    assert.equal(stale.top10HoldersPct, null);
    assert.deepEqual(stale.lpVaultProofs, []);
    const primaryPool = { address: SAMPLE_PAYER, dexId: "raydium-cpmm", reserveUsd: 5_000_000 };
    const risk = scoreTokenRisk({ pool: primaryPool, onchain: stale });
    assert.equal(risk.verdict, "UNKNOWN");
    assert.equal(simulateSwapGuardrail({ tradeUsd: 100, audit: { primaryPool, risk, onchain: stale } }).recommendedAction,
      "REQUIRE_MANUAL_REVIEW");
  }
  ownerSlot = poolSlot = 103;
  clearSolanaRpcState();
  const newerProof = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  assert.equal(await getLatestObservedMintSlot(JUP_MINT, RPC_ENV), 102);
  assert.equal(newerProof.holderCheckStatus, "VERIFIED");
  assert.equal(newerProof.holderSnapshotSlot, 102);
  snapshotSlot = 5;
  ownerSlot = poolSlot = 5;

  for (balances of [["0", "1001"], ["20", "981"]]) {
    clearSolanaRpcState();
    const invalid = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(invalid.holderCheckStatus, "UNAVAILABLE");
    assert.match(invalid.holderCheckError, /balance\/ranking drift/);
    assert.equal(invalid.nonLpTop10OwnersPct, null);
  }
});

test("holder snapshot slot and cross-call balance drift fail closed", async (t) => {
  clearSolanaRpcState();
  let largestSlot = 10;
  let snapshotSlot = 11;
  let holderAmount = "60";
  let snapshotSupply = "100";
  let largestCalls = 0;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") return rpcResult({ context: { slot: 9 }, value: parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "100", decimals: 0 }) });
    if (method === "getTokenLargestAccounts") {
      largestCalls++;
      const result = { value: [{ address: SAMPLE_PAYER, amount: "60" }] };
      if (largestSlot !== null) result.context = { slot: largestSlot };
      return largestSlot === null ? Response.json({ jsonrpc: "2.0", id: 1, result }) : rpcResult(result);
    }
    assert.equal(method, "getMultipleAccounts");
    const result = { value: [
      parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: snapshotSupply, decimals: 0 }),
      parsedTokenAccount(WHALE_OWNER, holderAmount),
    ] };
    if (snapshotSlot !== null) result.context = { slot: snapshotSlot };
    return snapshotSlot === null ? Response.json({ jsonrpc: "2.0", id: 1, result }) : rpcResult(result);
  });
  for (const [ls, hs, balance, supply, reason, retryCount] of [
    [null, 11, "60", "100", /slots/, 1],
    [12, 11, "60", "100", /slots/, 1],
    [10, 61, "60", "100", /slots/, 1],
    [10, 11, "61", "100", /drift/, 2],
    [10, 11, "60", "101", /supply drift/, 2],
  ]) {
    largestSlot = ls; snapshotSlot = hs; holderAmount = balance; snapshotSupply = supply; largestCalls = 0;
    const inspection = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(inspection.holderCheckStatus, "UNAVAILABLE");
    assert.match(inspection.holderCheckError, reason);
    assert.equal(scoreTokenRisk({ pool: { reserveUsd: 100_000 }, onchain: inspection }).verdict, "UNKNOWN");
    assert.equal(largestCalls, retryCount);
  }
});

test("scan and triage enforce the 49-subrequest cap under RPC failover and holder retries", async (t) => {
  const mints = [..."123456789A"].map((last) => JUP_MINT.slice(0, -1) + last);
  assert.ok(mints.every(isValidSolanaAddress));
  for (const failure of [500, 502, "network", "budget", "budget-with-market-fallback"]) {
    await t.test(String(failure), async (t) => {
      const reset = () => { clearCoingeckoState(); clearSolanaRpcState(); };
      t.after(reset);
      t.mock.method(Date, "now", () => 100_000);
      let requests;
      let holderReads;
      const exhaustBudget = String(failure).startsWith("budget");
      const marketFallback = failure === "budget-with-market-fallback";
      const env = marketFallback ? { ...RPC_ENV, COINGECKO_API_KEY: "fixture" } : RPC_ENV;
      t.mock.method(globalThis, "fetch", async (input, init = {}) => {
        const url = String(input);
        const { method, params } = JSON.parse(init.body || "{}");
        requests.push({ url, method });
        if (url.includes("/trending_pools")) {
          if (marketFallback && new URL(url).hostname === "pro-api.coingecko.com") {
            return new Response(null, { status: 502 });
          }
          return Response.json({
            data: mints.map((mint, index) => ({
              attributes: { address: `Pool${index}`, reserve_in_usd: "5000000" },
              relationships: { base_token: { data: { id: `solana_${mint}` } } },
            })),
          });
        }
        if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
        if (url === RPC_URL) {
          if (failure === "network") throw new TypeError("fetch failed");
          if (exhaustBudget) return Response.json({ error: { code: -32603, message: "Internal error" } });
          return new Response(null, { status: failure });
        }
        assert.equal(url, SOLANA_MAINNET_RPC);
        const account = parsedMintAccount();
        if (method === "getAccountInfo") return rpcResult({ context: { slot: 100 }, value: account });
        if (method === "getTokenLargestAccounts") {
          const mint = params[0];
          holderReads.set(mint, (holderReads.get(mint) ?? 0) + 1);
          // An older first holder read lets balance drift trigger a retry without advancing the mint watermark.
          const slot = exhaustBudget && holderReads.get(mint) === 1 ? 99 : 100;
          return rpcResult({ context: { slot }, value: [{ address: SAMPLE_PAYER, amount: account.data.parsed.info.supply }] });
        }
        assert.equal(method, "getMultipleAccounts");
        if (params[1].encoding === "jsonParsed") {
          const [mint] = params[0];
          const amount = exhaustBudget && holderReads.get(mint) === 1 ? "999999999999" : account.data.parsed.info.supply;
          return rpcResult({ context: { slot: 100 }, value: [account, parsedTokenAccount(WHALE_OWNER, amount, SPL_TOKEN_PROGRAM, mint)] });
        }
        return rpcResult({ value: [{ owner: SYSTEM_PROGRAM }] });
      });

      for (const limit of [10, 8]) {
        reset();
        requests = [];
        holderReads = new Map();
        let payload;
        if (limit === 10) {
          payload = await executeScan("trending", limit, env);
        } else {
          const response = await worker.fetch(new Request(`${TEST_ORIGIN}/api/triage?limit=${limit}`), env);
          assert.equal(response.status, 200);
          payload = await response.json();
        }
        assert.deepEqual(payload.items.map(({ onchain }) => onchain.mint), mints.slice(0, limit));
        const marketCalls = requests.filter(({ method }) => !method);
        assert.equal(marketCalls.length, marketFallback ? 2 : 1);
        assert.ok(requests.length <= 49);
        if (exhaustBudget) {
          assert.equal(requests.length, 49);
          assert.ok([...holderReads.values()].some((count) => count === 2));
          const unavailable = payload.items.filter(({ onchain }) => onchain.holderCheckStatus === "UNAVAILABLE");
          assert.ok(unavailable.length > 0);
          for (const { risk, onchain } of unavailable) {
            assert.match(onchain.holderCheckError, /subrequest budget exhausted/);
            assert.equal(risk.verdict, "UNKNOWN");
            assert.equal(risk.failClosed, true);
          }
        } else {
          const primaryFailures = requests.filter(({ url, method }) => url === RPC_URL && method !== "getGenesisHash");
          assert.ok(primaryFailures.length >= 1 && primaryFailures.length <= 2);
          assert.ok(primaryFailures.every(({ method }) => method === "getAccountInfo"));
          assert.ok(payload.items.every(({ onchain }) => onchain.holderCheckStatus === "VERIFIED"));
          if (payload.triage) {
            assert.equal(payload.triage.decisions.length, limit);
            assert.ok(payload.triage.decisions.every(({ holderCheckStatus }) => holderCheckStatus === "VERIFIED"));
          }
        }
        t.diagnostic(`limit=${limit}: ${requests.length} subrequests, ${payload.items.filter(({ onchain }) => onchain.holderCheckStatus === "VERIFIED").length}/${limit} verified`);
      }
    });
  }
});

test("holder transfers change live risk across slots even when the mint account is identical", async (t) => {
  clearSolanaRpcState();
  t.after(clearSolanaRpcState);
  t.mock.method(Date, "now", () => 100_000);
  let slot = 100;
  let largestLookups = 0;
  const mint = parsedMintAccount();
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    const context = { slot };
    const whaleAmount = slot === 100 ? "200000000000" : mint.data.parsed.info.supply;
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") return rpcResult({ context, value: mint });
    if (method === "getTokenLargestAccounts") {
      largestLookups++;
      const whale = { address: RETAIL_OWNER, amount: whaleAmount };
      const vault = { address: ORCA_VAULT, amount: "800000000000" };
      return rpcResult({ context, value: slot === 100 ? [vault, whale] : [whale] });
    }
    assert.equal(method, "getMultipleAccounts");
    if (params[1].encoding === "jsonParsed") {
      const whale = parsedTokenAccount(WHALE_OWNER, whaleAmount);
      const vault = parsedTokenAccount(ORCA_VAULT_OWNER, "800000000000");
      return rpcResult({ context, value: slot === 100 ? [mint, vault, whale] : [mint, whale] });
    }
    return rpcResult({ context, value: params[0].map((owner) => owner === ORCA_VAULT_OWNER
      ? (params[1].dataSlice ? { owner: ORCA_PROGRAM } : orcaPool()) : { owner: SYSTEM_PROGRAM }) });
  });
  let previousOnchain;
  for (const [pct, volume, score, verdict, decision] of [
    [20, 3_000_000, 74, "CAUTION", "PASS"],
    [100, 5_000_000, 44, "DANGER", "REJECT"],
  ]) {
    const pool = { reserveUsd: 100_000, fdvUsd: 20_000_000, volumeUsd: { h24: volume }, priceChange: { h1: 50 } };
    const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(onchain.slot, slot);
    assert.equal(onchain.holderSnapshotSlot, slot);
    assert.equal(onchain.holderCheckStatus, "VERIFIED");
    assert.equal(onchain.nonLpTop10OwnersPct, pct);
    const risk = scoreTokenRisk({ pool, onchain });
    assert.equal(risk.score, score);
    assert.equal(risk.verdict, verdict);
    assert.equal(runAutonomousPolicyTriage([{ pool, onchain, risk }]).decisions[0].decision, decision);
    if (previousOnchain) {
      assert.equal(scoreTokenRisk({ pool, onchain: previousOnchain }).verdict, "CAUTION");
    }
    previousOnchain = onchain;
    slot++;
  }
  assert.equal(largestLookups, 2);
});

test("slot 200 arriving during the slot 102 owner lookup preserves only already dangerous risk", async (t) => {
  const deepPool = { reserveUsd: 5_000_000 };
  const dangerPool = { reserveUsd: 100_000, fdvUsd: 20_000_000, volumeUsd: { h24: 5_000_000 }, priceChange: { h1: 50 } };
  const thinFreshPool = { ...dangerPool, reserveUsd: 40_000, poolCreatedAt: new Date().toISOString() };
  for (const [top10, pool, freshVerdict, staleVerdict, staleScore] of [
    [100, dangerPool, "DANGER", "DANGER", 44],
    [60, thinFreshPool, "DANGER", "DANGER", 36],
    [20, deepPool, "SAFE", "UNKNOWN", 64],
    [75, deepPool, "SAFE", "UNKNOWN", 64],
  ]) {
    await t.test(`${top10}%: ${freshVerdict} → ${staleVerdict}`, async (t) => {
      clearSolanaRpcState();
      t.after(clearSolanaRpcState);
      const entered = Promise.withResolvers();
      const release = Promise.withResolvers();
      const whale = { address: RETAIL_OWNER, owner: WHALE_OWNER, amount: String(top10 * 10_000_000_000) };
      const vault = { address: ORCA_VAULT, owner: ORCA_VAULT_OWNER, amount: String((100 - top10) * 10_000_000_000) };
      const holders = top10 === 100 ? [whale] : top10 > 50 ? [whale, vault] : [vault, whale];
      let holdOwners = false;
      let newer = false;
      t.mock.method(globalThis, "fetch", async (_url, init) => {
        const { method, params } = JSON.parse(init.body);
        if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
        if (method === "getAccountInfo") {
          const value = parsedMintAccount(newer ? { ...VERIFIED_MINT_INFO, supply: "0" } : VERIFIED_MINT_INFO);
          return rpcResult({ context: { slot: newer ? 200 : 100 }, value });
        }
        if (method === "getTokenLargestAccounts") {
          return rpcResult({ context: { slot: 101 }, value: holders.map(({ address, amount }) => ({ address, amount })) });
        }
        assert.equal(method, "getMultipleAccounts");
        const context = { slot: 102 };
        if (params[1].encoding === "jsonParsed") {
          const balances = holders.map(({ owner, amount }) => parsedTokenAccount(owner, amount));
          return rpcResult({ context, value: [parsedMintAccount(), ...balances] });
        }
        if (!params[1].dataSlice) return rpcResult({ context, value: [orcaPool()] });
        if (holdOwners) {
          entered.resolve();
          await release.promise;
        }
        return rpcResult({ context, value: params[0].map((owner) =>
          ({ owner: owner === ORCA_VAULT_OWNER ? ORCA_PROGRAM : SYSTEM_PROGRAM })) });
      });

      const fresh = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
      assert.equal(fresh.nonLpTop10OwnersPct, top10);
      const freshRisk = scoreTokenRisk({ pool, onchain: fresh });
      assert.equal(freshRisk.verdict, freshVerdict);
      holdOwners = true;
      const pending = inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
      try {
        await Promise.race([entered.promise, pending.then(() => assert.fail("Expected an in-flight owner lookup"))]);
        newer = true;
        const observed = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
        assert.equal(observed.slot, 200);
        assert.equal(observed.holderCheckStatus, "NO_SUPPLY");
      } finally {
        release.resolve();
      }
      const stale = await pending;
      assert.equal(stale.slot, 102);
      assert.equal(stale.holderCheckStatus, "UNAVAILABLE");
      assert.equal(stale.top10HoldersPct, null);
      assert.equal(stale.nonLpTop10OwnersPct, null);
      assert.equal(stale.staleWhaleTop10Pct, top10 >= 45 ? top10 : undefined);
      assert.match(stale.holderCheckError, /slot 102 is older than observed slot 200/);
      const risk = scoreTokenRisk({ pool, onchain: stale });
      assert.equal(risk.verdict, staleVerdict);
      assert.equal(risk.score, staleScore);
      if (staleVerdict === "DANGER") assert.equal(risk.score, freshRisk.score);
      assert.equal(risk.failClosed, true);
      assert.equal(risk.findings.some(({ code }) => code === "EXTREME_WHALE_CONCENTRATION"), top10 >= 70);
      assert.equal(risk.findings.some(({ code }) => code === "MODERATE_WHALE_CONCENTRATION"), top10 >= 45 && top10 < 70);
      assert.ok(risk.findings.some(({ code }) => code === "HOLDER_CONCENTRATION_UNVERIFIED"));
    });
  }
});

test("slot 200 paused or unavailable scans invalidate concurrent slot 102 evidence", async (t) => {
  for (const paused of [true, false]) {
    for (const olderFinishesLast of [true, false]) {
      await t.test(`${paused ? "paused" : "unavailable"}, older finishes ${olderFinishesLast ? "last" : "first"}`, async (t) => {
        clearSolanaRpcState();
        t.after(clearSolanaRpcState);
        const oldHolderReadStarted = Promise.withResolvers();
        const releaseOldHolders = Promise.withResolvers();
        const newMintReadStarted = Promise.withResolvers();
        const releaseNewMint = Promise.withResolvers();
        const pausedMint = {
          ...parsedMintAccount({
            ...VERIFIED_MINT_INFO,
            extensions: [{ extension: "pausableConfig", state: { paused: true } }],
          }),
          owner: SPL_TOKEN_2022_PROGRAM,
        };
        const tokenAccounts = [
          { address: ORCA_VAULT, amount: "800000000000" },
          { address: RETAIL_OWNER, amount: "200000000000" },
        ];
        let accountLookups = 0;
        let largestLookups = 0;
        let holderLookups = 0;
        t.mock.method(globalThis, "fetch", async (url, init) => {
          assert.equal(url, RPC_URL);
          const { method, params } = JSON.parse(init.body);
          if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
          if (method === "getAccountInfo") {
            const lookup = ++accountLookups;
            if (lookup === 1) return rpcResult({ context: { slot: 100 }, value: parsedMintAccount() });
            if (lookup === 2) {
              newMintReadStarted.resolve();
              await releaseNewMint.promise;
            }
            return rpcResult({ context: { slot: paused ? 200 : 100 }, value: paused ? pausedMint : parsedMintAccount() });
          }
          if (method === "getTokenLargestAccounts") {
            const old = ++largestLookups === 1;
            return rpcResult({
              context: { slot: old ? 101 : 200 },
              value: old || paused ? tokenAccounts : [],
            });
          }
          assert.equal(method, "getMultipleAccounts");
          if (params[1].encoding === "jsonParsed") {
            const old = ++holderLookups === 1;
            if (old) {
              oldHolderReadStarted.resolve();
              await releaseOldHolders.promise;
            }
            const program = old ? SPL_TOKEN_PROGRAM : SPL_TOKEN_2022_PROGRAM;
            return rpcResult({ context: { slot: old ? 102 : 200 }, value: [
              old ? parsedMintAccount() : pausedMint,
              parsedTokenAccount(old ? ORCA_VAULT_OWNER : SAMPLE_PAYER, tokenAccounts[0].amount, program),
              parsedTokenAccount(WHALE_OWNER, tokenAccounts[1].amount, program),
            ] });
          }
          const slot = params[0].includes(SAMPLE_PAYER) ? 200 : 102;
          return rpcResult({ context: { slot }, value: params[0].map((owner) =>
            owner === ORCA_VAULT_OWNER ? orcaPool() : { owner: SYSTEM_PROGRAM }) });
        });

        const older = inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
        await oldHolderReadStarted.promise;
        const newer = inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
        await newMintReadStarted.promise;
        const riskOf = (onchain) => scoreTokenRisk({ pool: { reserveUsd: 5_000_000 }, onchain }).verdict;
        if (olderFinishesLast) {
          releaseNewMint.resolve();
          await newer;
        } else {
          releaseOldHolders.resolve();
          await older;
          const liveSnapshot = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
          assert.equal(liveSnapshot.slot, paused ? 200 : 100);
          assert.equal(liveSnapshot.mintPaused, paused);
          assert.equal(liveSnapshot.holderCheckStatus, paused ? "VERIFIED" : "UNAVAILABLE");
          assert.equal(riskOf(liveSnapshot), paused ? "DANGER" : "UNKNOWN");
          assert.equal(accountLookups, 3);
          assert.equal(largestLookups, 2);
        }
        releaseOldHolders.resolve();
        releaseNewMint.resolve();

        const oldSnapshot = await older;
        assert.equal(oldSnapshot.slot, 102);
        assert.equal(riskOf(oldSnapshot), olderFinishesLast ? "UNKNOWN" : "SAFE");
        if (olderFinishesLast) {
          assert.equal(oldSnapshot.holderCheckStatus, "UNAVAILABLE");
          assert.equal(oldSnapshot.top10HoldersPct, null);
          assert.match(oldSnapshot.holderCheckError, /slot 102 is older than observed slot 200/);
        }
        for (const snapshot of [await newer, await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV)]) {
          assert.equal(snapshot.mintPaused, paused);
          assert.equal(snapshot.holderCheckStatus, paused ? "VERIFIED" : "UNAVAILABLE");
          assert.equal(riskOf(snapshot), paused ? "DANGER" : "UNKNOWN");
        }
        assert.equal(accountLookups, olderFinishesLast ? 3 : 4);
      });
    }
  }
});

test("exact holder coverage ceilings close a fractional policy breach and short samples", () => {
  const owners = [..."23456789ABCDEFGHJKLM"].map((suffix) => "1".repeat(31) + suffix);
  const sample = (count, vaultAmount) => aggregateHoldersByOwner({
    largestAccountsSlot: 100, holderSnapshotSlot: 100,
    supplyRawBig: 1_000_000n,
    decimals: 0,
    mintAddress: JUP_MINT,
    mintOwnerProgram: SPL_TOKEN_PROGRAM,
    largestAccounts: owners.slice(0, count).map((owner, index) => ({ address: index === 0 ? ORCA_VAULT : owner, amount: index === 0 ? vaultAmount : "1000" })),
    tokenAccountInfos: owners.slice(0, count).map((owner, index) =>
      parsedTokenAccount(index === 0 ? ORCA_VAULT_OWNER : owner, index === 0 ? vaultAmount : "1000")),
    ownerAccountInfosByAddress: new Map([
      ...owners.map((owner) => [owner, { owner: SYSTEM_PROGRAM }]), [ORCA_VAULT_OWNER, orcaPool()],
    ]),
  });
  const covered = sample(20, "550951");
  assert.equal(covered.maxPossibleNonLpTop10Pct, 44.01);
  assert.equal(covered.holderSampleTruncated, false);
  const pool = { reserveUsd: 5_000_000 };
  const validMint = { found: true, isMintAccount: true, mintAuthorityRevoked: true, freezeAuthorityRevoked: true };
  const onchain = { ...validMint, ...covered };
  const risk = scoreTokenRisk({ pool, onchain });
  assert.equal(risk.verdict, "SAFE");
  const entries = [{ pool, onchain, risk }];
  assert.equal(runAutonomousPolicyTriage(entries, { maxTop10Pct: 44 }).decisions[0].decision, "WATCH");
  assert.equal(runAutonomousPolicyTriage(entries, { maxTop10Pct: 44.01 }).decisions[0].decision, "PASS");

  const short = sample(2, "998999");
  assert.equal(short.unsampledSupplyPct, 0);
  assert.equal(short.holderCoverageComplete, false);
  assert.equal(short.holderSampleTruncated, true);
  assert.equal(short.maxPossibleNonLpTop10Pct, 0.11);
  assert.equal(scoreTokenRisk({ pool, onchain: { ...validMint, ...short } }).verdict, "UNKNOWN");
});

test("no identifiable primary pool keeps swaps fail-closed", () => {
  for (const primaryPool of [undefined, null, { reserveUsd: 5_000_000 }, { address: SAMPLE_PAYER }]) {
    for (const verdict of ["SAFE", "DANGER"]) {
      const result = simulateSwapGuardrail({
        tradeUsd: 100, audit: { primaryPool, risk: { score: 90, verdict }, token: { totalReserveUsd: 5_000_000 } },
      });
      assert.equal(result.recommendedAction, verdict === "DANGER" ? "ABORT" : "REQUIRE_MANUAL_REVIEW");
      assert.equal(result.failClosed, true);
      assert.equal(result.primaryPoolAddress, null);
      assert.equal(result.estimatedPriceImpactPct, null);
      assert.equal(result.estimatedSlippagePct, null);
    }
  }
});

test("MCP rejects coercible primitive arguments before fetching", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => assert.fail("Unexpected upstream fetch"));
  for (const [tool, seed, badFields] of [
    ["audit_solana_token", { mint: JUP_MINT }, { mint: [JUP_MINT], mints: [JUP_MINT, 2], payer: [SAMPLE_PAYER] }],
    ["audit_solana_wallet_exposure", { wallet: SAMPLE_PAYER }, { wallet: [SAMPLE_PAYER], mints: JUP_MINT }],
    ["simulate_swap_guardrail", { mint: JUP_MINT, tradeUsd: 100 }, {
      tradeUsd: "100", maxSlippagePct: "2", maxAllowedSlippagePct: Infinity, simulate: "false",
    }],
    ["autonomous_watchlist_triage", {}, {
      maxTop10Pct: "44", minLiquidityUsd: "50000", maxRiskScore: NaN, requireMintRevoked: 1, requireFreezeRevoked: null,
    }],
  ]) {
    for (const [field, value] of Object.entries(badFields)) {
      const result = await handleMcpJsonRpc(mcpToolCall(tool, { ...seed, [field]: value }));
      assert.equal(result.error.code, -32602);
      assert.match(result.error.message, new RegExp(field));
    }
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("a 429 during concurrent genesis verification blocks the awaiting RPC POST", async (t) => {
  clearSolanaRpcState();
  t.mock.timers.enable({ apis: ["Date"], now: 100_000 });
  let finishGenesis;
  const calls = [];
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    calls.push(method);
    if (calls.length === 1) return new Promise((resolve) => { finishGenesis = resolve; });
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") return new Response(null, { status: 429, headers: { "Retry-After": "20" } });
    return rpcResult({ value: 1 });
  });

  const waiting = solanaRpc("getBalance", [], [RPC_URL]);
  await assert.rejects(solanaRpc("getAccountInfo", [], [RPC_URL]), { status: 429, retryAfter: 20 });
  finishGenesis(rpcResult(SOLANA_MAINNET_GENESIS_HASH));
  await assert.rejects(waiting, { status: 429, retryAfter: 20 });
  assert.deepEqual(calls, ["getGenesisHash", "getGenesisHash", "getAccountInfo"]);
  t.mock.timers.tick(20_000);
  assert.deepEqual((await solanaRpc("getBalance", [], [RPC_URL])).result, { value: 1 });
  assert.equal(calls.at(-1), "getBalance");
});

test("non-finite autonomous scores cannot PASS despite a SAFE verdict", () => {
  const pool = { reserveUsd: 5_000_000 };
  const onchain = {
    found: true, isMintAccount: true, holderCheckStatus: "VERIFIED", nonLpTop10OwnersPct: 20,
    mintAuthorityRevoked: true, freezeAuthorityRevoked: true,
  };
  for (const score of [NaN, Infinity, -Infinity, undefined, "90"]) {
    const { decisions: [decision], summary } = runAutonomousPolicyTriage([{ pool, onchain, risk: { score, verdict: "SAFE" } }]);
    assert.equal(summary.passed, 0);
    assert.equal(decision.decision, "WATCH");
    assert.equal(decision.failClosed, true);
    assert.equal(decision.score, null);
    assert.match(decision.reasons[0], /risk score must be finite/);
  }
});

test("CLI prints one fail-closed JSON response and exits 1 on upstream errors", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "soltail-cli-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL("../bin/soltail-agent.mjs", import.meta.url));
  const outputPath = join(cwd, "stdout");
  for (const [command, provider, status, code, retryAfter] of [
    ["simulate", "cg", 429, "UPSTREAM_RATE_LIMITED", 20],
    ["simulate", "rpc", 503, "UPSTREAM_UNAVAILABLE", 7],
    ["audit", "cg", 429, "UPSTREAM_RATE_LIMITED", 20],
    ["wallet", "rpc", 503, "UPSTREAM_UNAVAILABLE", 7],
    ["scan", "cg", 502, "UPSTREAM_ERROR", undefined],
    ["scan", "network", null, "CLI_ERROR", undefined],
    ["triage", "network", null, "CLI_ERROR", undefined],
  ]) {
    const preload = `globalThis.fetch = async (_url, init = {}) => {
      if (${JSON.stringify(provider)} === "network") throw new TypeError("fetch failed");
      if (${JSON.stringify(provider)} === "rpc" && init.method === "POST") {
        return new Response(null, { status: ${status}, headers: { "Retry-After": ${JSON.stringify(String(retryAfter))} } });
      }
      if (${JSON.stringify(provider)} === "cg" && init.method !== "POST") {
        return new Response(null, { status: ${status}, headers: { "Retry-After": ${JSON.stringify(String(retryAfter))} } });
      }
      return Response.json({});
    };`;
    const output = openSync(outputPath, "w");
    let child;
    try {
      child = spawnSync(process.execPath, [
        "--import", `data:text/javascript,${encodeURIComponent(preload)}`, cli, command, JUP_MINT, "--json",
      ], { cwd, env: {}, stdio: ["ignore", output, "inherit"], timeout: 5_000 });
    } finally {
      closeSync(output);
    }
    assert.equal(child.status, 1, child.error?.message);
    const stdout = readFileSync(outputPath, "utf8");
    assert.ok(stdout, `${command} ${provider} ${status} wrote no JSON`);
    const out = JSON.parse(stdout);
    assert.equal(out.ok, false);
    assert.match(out.error, status === null ? /^fetch failed$/ : new RegExp(`HTTP ${status}`));
    assert.equal(out.code, code);
    assert.equal(out.retryAfter, retryAfter);
    assert.equal(out.guardrail.recommendedAction, "ABORT");
    assert.equal(out.guardrail.failClosed, true);
    assert.ok(out.guardrail.rationale);
    assert.equal(out.ownershipDisclosure, OWNERSHIP_DISCLOSURE);
    assert.deepEqual(out.attribution, COINGECKO_ATTRIBUTION);
  }
});

test("Token-2022 malformed extension data fails closed while valid dangerous extensions remain DANGER", async (t) => {
  clearSolanaRpcState();
  let info;
  let mintSpace;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getTokenLargestAccounts") return rpcResult({ value: [] });
    assert.equal(method, "getAccountInfo");
    return rpcResult({ value: { owner: SPL_TOKEN_2022_PROGRAM, space: mintSpace, data: { parsed: { type: "mint", info } } } });
  });
  const inspect = async (extensions, space = undefined) => {
    mintSpace = space;
    info = { ...VERIFIED_MINT_INFO, supply: "1", ...(extensions === undefined ? {} : { extensions }) };
    return inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  };
  const pool = { dexId: "raydium-cpmm", reserveUsd: 500_000 };
  for (const [extensions, space] of [[undefined, undefined], [null, undefined], [[null]], [[{ extension: "unparseableExtension" }]], [[{ extension: "futureDangerExtension" }]], [[{ extension: "pausableConfig", state: {} }]]]) {
    const onchain = await inspect(extensions, space);
    assert.equal(onchain.extensionsVerified, false);
    const risk = scoreTokenRisk({ pool, onchain });
    assert.equal(risk.verdict, "UNKNOWN");
    assert.equal(risk.failClosed, true);
    assert.equal(risk.maxSafeTradeUsd, 0);
    assert.ok(risk.findings.some(({ code }) => code === "TOKEN2022_EXTENSIONS_UNVERIFIED"));
    if (extensions?.[0]?.extension === "futureDangerExtension") {
      assert.match(onchain.extensionsError, /futureDangerExtension/);
      assert.equal(risk.verdict, "UNKNOWN");
    }
    const swap = simulateWithPool({ tradeUsd: 100, reserveUsd: 500_000, riskScore: risk.score, riskVerdict: risk.verdict, failClosed: risk.failClosed });
    assert.equal(swap.recommendedAction, "REQUIRE_MANUAL_REVIEW");
    assert.notEqual(runAutonomousPolicyTriage([{ pool, onchain, risk }]).decisions[0].decision, "PASS");
  }
  const directUnknown = scoreTokenRisk({ pool, onchain: {
    found: true, isMintAccount: true, isToken2022: true, extensions: ["futureDangerExtension"],
    mintAuthorityRevoked: true, freezeAuthorityRevoked: true,
  } });
  assert.equal(directUnknown.verdict, "UNKNOWN");
  assert.equal(directUnknown.failClosed, true);
  assert.ok(directUnknown.findings.some(({ code }) => code === "TOKEN2022_EXTENSIONS_UNVERIFIED"));
  const invalidDefaultState = await inspect([{ extension: "defaultAccountState", state: { accountState: "unexpectedState" } }]);
  assert.equal(invalidDefaultState.extensionsVerified, false);
  assert.equal(scoreTokenRisk({ pool, onchain: invalidDefaultState }).verdict, "UNKNOWN");
  for (const extension of ["metadataPointer", "tokenMetadata"]) {
    assert.equal((await inspect([{ extension, state: {} }])).extensionsVerified, true);
  }
  for (const [extensions, space] of [[undefined, 82], [ [] , undefined]]) {
    assert.equal((await inspect(extensions, space)).extensionsVerified, true);
  }
  const dangerous = await inspect([{ extension: "unparseableExtension" }, { extension: "nonTransferable" }]);
  assert.equal(dangerous.extensionsVerified, false);
  assert.equal(scoreTokenRisk({ pool, onchain: dangerous }).verdict, "DANGER");
  const malformedPause = await inspect([{ extension: "pausableConfig", state: null }]);
  assert.equal(malformedPause.mintPaused, false);
  assert.equal(malformedPause.extensionsVerified, false);
});

test("Token-2022 transfer fees use the higher schedule and malformed schedules fail closed", async (t) => {
  clearSolanaRpcState();
  t.after(clearSolanaRpcState);
  let extensions = [];
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    const mint = {
      ...parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "100", extensions }),
      owner: SPL_TOKEN_2022_PROGRAM,
    };
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") return rpcResult({ context: { slot: 100 }, value: mint });
    if (method === "getTokenLargestAccounts") return rpcResult({ value: [{ address: SAMPLE_PAYER, amount: "100" }] });
    assert.equal(method, "getMultipleAccounts");
    const value = params[1].encoding === "jsonParsed"
      ? [mint, parsedTokenAccount(WHALE_OWNER, "100", SPL_TOKEN_2022_PROGRAM)]
      : [{ owner: SYSTEM_PROGRAM }];
    return rpcResult({ value });
  });
  const pool = { dexId: "raydium-cpmm", reserveUsd: 500_000 };
  const inspect = () => inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
  const fee = (transferFeeBasisPoints) => ({ transferFeeBasisPoints });
  const baseline = await inspect();
  assert.equal(baseline.transferFeeBps, null);
  assert.equal(baseline.holderCheckStatus, "VERIFIED");
  const baseRisk = scoreTokenRisk({ pool, onchain: baseline });
  assert.equal(baseRisk.failClosed, false);

  for (const [state, bps, code, severity, detail, score] of [
    [{ newerTransferFee: fee(0), olderTransferFee: fee(0) }, 0, "TOKEN2022_ZERO_TRANSFER_FEE", "PASS", "0.00", baseRisk.score],
    [{ newerTransferFee: fee(100), olderTransferFee: fee(250) }, 250, "TOKEN2022_TRANSFER_FEE", "MEDIUM", "2.50", baseRisk.score - 8],
    [{ newerTransferFee: fee(0), olderTransferFee: fee(999) }, 999, "TOKEN2022_TRANSFER_FEE", "MEDIUM", "9.99", baseRisk.score - 8],
    [{ newerTransferFee: fee(1000), olderTransferFee: fee(0) }, 1000, "TOKEN2022_HIGH_TRANSFER_FEE", "CRITICAL", "10.00", 44],
    [{ newerTransferFee: fee(1500), olderTransferFee: fee(250) }, 1500, "TOKEN2022_HIGH_TRANSFER_FEE", "CRITICAL", "15.00", 44],
    [{ newerTransferFee: fee(0), olderTransferFee: fee(10_000) }, 10_000, "TOKEN2022_HIGH_TRANSFER_FEE", "CRITICAL", "100.00", 44],
  ]) {
    extensions = [{ extension: "transferFeeConfig", state }];
    const onchain = await inspect();
    assert.equal(onchain.extensionsVerified, true);
    assert.equal(onchain.transferFeeBps, bps);
    const risk = scoreTokenRisk({ pool, onchain });
    assert.equal(risk.verificationStatus, "VERIFIED");
    assert.equal(risk.failClosed, false);
    assert.equal(risk.score, score);
    assert.equal(risk.confirmedDanger, bps >= 1000);
    if (bps >= 1000) {
      assert.equal(risk.verdict, "DANGER");
      assert.equal(risk.maxSafeTradeUsd, 0);
    }
    assert.deepEqual(risk.findings.find((finding) => finding.code === code),
      { code, severity, detail: "Transfer fee of " + detail + "%" });
  }

  const malformedStates = [
    undefined, null, [], {},
    { newerTransferFee: fee(0) },
    { olderTransferFee: fee(0) },
    { newerTransferFee: 0, olderTransferFee: fee(0) },
    { newerTransferFee: fee(0), olderTransferFee: [] },
  ];
  for (const badFee of [null, {}, fee("bad"), fee(-1), fee(1.5), fee(10_001)]) {
    malformedStates.push({ newerTransferFee: badFee, olderTransferFee: fee(1500) });
    malformedStates.push({ newerTransferFee: fee(1500), olderTransferFee: badFee });
  }
  for (const state of malformedStates) {
    extensions = [{ extension: "transferFeeConfig", state }];
    const onchain = await inspect();
    assert.equal(onchain.extensionsVerified, false);
    assert.equal(onchain.transferFeeBps, null);
    const risk = scoreTokenRisk({ pool, onchain });
    assert.equal(risk.verdict, "UNKNOWN");
    assert.equal(risk.failClosed, true);
    assert.equal(risk.maxSafeTradeUsd, 0);
    assert.ok(risk.findings.some(({ code }) => code === "TOKEN2022_EXTENSIONS_UNVERIFIED"));
  }
  const legacyRisk = scoreTokenRisk({ pool, onchain: {
    ...baseline, extensions: ["transferFeeConfig"], transferFeeBps: undefined,
  } });
  assert.equal(legacyRisk.failClosed, true);
  assert.ok(legacyRisk.findings.some(({ code }) => code === "TOKEN2022_EXTENSIONS_UNVERIFIED"));
});

test("Newer holder snapshots confirm zero supply or a Token-2022 pause despite holder drift", async (t) => {
  for (const [info, expectedStatus, findingCode] of [
    [{ supply: "0" }, "NO_SUPPLY", "ZERO_TOKEN_SUPPLY"],
    [{ extensions: [{ extension: "pausableConfig", state: { paused: true } }] }, "UNAVAILABLE", "TOKEN_2022_PAUSED"],
  ]) {
    await t.test(findingCode, async (t) => {
      clearSolanaRpcState();
      t.after(clearSolanaRpcState);
      const mintAccount = (overrides) => ({
        ...parsedMintAccount({ ...VERIFIED_MINT_INFO, extensions: [], ...overrides }),
        owner: SPL_TOKEN_2022_PROGRAM,
      });
      const calls = [];
      t.mock.method(globalThis, "fetch", async (_url, init) => {
        const { method } = JSON.parse(init.body);
        if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
        calls.push(method);
        if (method === "getAccountInfo") return rpcResult({ context: { slot: 100 }, value: mintAccount() });
        if (method === "getTokenLargestAccounts") {
          return rpcResult({ context: { slot: 101 }, value: [{ address: SAMPLE_PAYER, amount: "25" }] });
        }
        assert.equal(method, "getMultipleAccounts");
        return rpcResult({
          context: { slot: 102 },
          value: [mintAccount(info), parsedTokenAccount(RETAIL_OWNER, "24", SPL_TOKEN_2022_PROGRAM)],
        });
      });

      const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV, { throwOnHolderError: true });
      assert.deepEqual(calls, ["getAccountInfo", "getTokenLargestAccounts", "getMultipleAccounts"]);
      assert.equal(onchain.slot, 102);
      assert.equal(onchain.largestAccountsSlot, 101);
      assert.equal(onchain.holderSnapshotSlot, 102);
      assert.equal(onchain.holderSlotDelta, 1);
      assert.equal(onchain.holderCheckStatus, expectedStatus);
      assert.equal(onchain.mintPaused, expectedStatus === "UNAVAILABLE");
      assert.equal(onchain.supplyRaw, info.supply ?? VERIFIED_MINT_INFO.supply);
      assert.match(onchain.holderCheckError, expectedStatus === "UNAVAILABLE" ? /balance\/ranking drift/ : /zero total supply/);
      const risk = scoreTokenRisk({ pool: { dexId: "raydium-cpmm", reserveUsd: 500_000 }, onchain });
      assert.equal(risk.confirmedDanger, true);
      assert.equal(risk.verdict, "DANGER");
      assert.ok(risk.findings.some(({ code }) => code === findingCode));
    });
  }
});

test("Token-2022 pause and non-transferable extensions confirm danger even without holder evidence", async (t) => {
  clearSolanaRpcState();
  let extensions;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    assert.equal(method, "getAccountInfo");
    return rpcResult({ value: {
      ...parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "0", extensions }),
      owner: SPL_TOKEN_2022_PROGRAM,
    } });
  });
  const primaryPool = { poolAddress: SAMPLE_PAYER, reserveUsd: 1_000_000, dexId: "pumpswap" };
  for (const [extension, field, code] of [
    [{ extension: "pausableConfig", state: { paused: true } }, "mintPaused", "TOKEN_2022_PAUSED"],
    [{ extension: "pausable", state: { paused: true } }, "mintPaused", "TOKEN_2022_PAUSED"],
    [{ extension: "nonTransferable" }, "nonTransferable", "TOKEN_2022_NON_TRANSFERABLE"],
  ]) {
    extensions = [extension];
    const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(onchain[field], true);
    assert.equal(onchain.holderCheckStatus, "NO_SUPPLY");
    const risk = scoreTokenRisk({ pool: primaryPool, onchain });
    assert.equal(risk.confirmedDanger, true);
    assert.equal(risk.verdict, "DANGER");
    assert.equal(risk.grade, "F");
    assert.equal(risk.findings.find((finding) => finding.code === code)?.severity, "CRITICAL");
    const guardrail = simulateSwapGuardrail({ tradeUsd: 1000, audit: { primaryPool, onchain, risk } });
    assert.equal(guardrail.recommendedAction, "ABORT");
    assert.equal(guardrail.failClosed, true);
  }
  for (const state of [undefined, { paused: false }, { paused: "true" }]) {
    extensions = [{ extension: "pausableConfig", state }];
    const onchain = await inspectSolanaMintOnChain(JUP_MINT, RPC_ENV);
    assert.equal(onchain.mintPaused, false);
    assert.equal(onchain.nonTransferable, false);
  }
});

test("aggregate TVL never certifies slippage for concentrated or unidentified pools", () => {
  for (const metadata of [
    { dexId: "raydium-clmm" },
    { dex: "orca" },
    { dexId: "orca-whirlpool" },
    { dexId: "meteora" },
    { dexId: "meteora-dlmm" },
    { dexId: "raydium", name: "JUP / SOL Concentrated Liquidity" },
    { dexId: "raydium", poolType: "CLMM" },
    { dexId: "raydium", poolType: "stable" },
    { dexId: "unknown" },
    {},
  ]) {
    const primaryPool = { poolAddress: SAMPLE_PAYER, reserveUsd: 1_000_000, ...metadata };
    for (const verdict of ["SAFE", "DANGER"]) {
      const guardrail = simulateSwapGuardrail({ tradeUsd: 1000, audit: { primaryPool, risk: { verdict } } });
      assert.equal(guardrail.slippageModel, "CONCENTRATED_LIQUIDITY_UNVERIFIED");
      assert.equal(guardrail.priceImpactPct, null);
      assert.equal(guardrail.estimatedPriceImpactPct, null);
      assert.equal(guardrail.estimatedSlippagePct, null);
      assert.equal(guardrail.recommendedAction, verdict === "DANGER" ? "ABORT" : "REQUIRE_MANUAL_REVIEW");
      assert.equal(guardrail.failClosed, true);
      assert.match(guardrail.rationale, /active liquidity could be zero/);
    }
  }
});

test("bare Raydium dexId without poolType requires manual review", () => {
  const guardrail = simulateSwapGuardrail({
    tradeUsd: 1000,
    audit: {
      primaryPool: { poolAddress: "11111111111111111111111111111111", dexId: "raydium", reserveUsd: 1_000_000 },
      risk: { score: 90, verdict: "SAFE", failClosed: false },
    },
  });
  assert.equal(guardrail.estimatedPriceImpactPct, null);
  assert.equal(guardrail.priceImpactPct, null);
  assert.equal(guardrail.estimatedSlippagePct, null);
  assert.equal(guardrail.failClosed, true);
  assert.equal(guardrail.recommendedAction, "REQUIRE_MANUAL_REVIEW");
});

test("CoinGecko price batching leaves mints beyond the 15th batch unpriced", async (t) => {
  clearCoingeckoState();
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const mints = Array.from({ length: 500 }, (_, i) =>
    "1".repeat(30) + alphabet[Math.floor(i / alphabet.length)] + alphabet[i % alphabet.length]);
  const prefix = "/api/v2/simple/networks/solana/token_price/";
  const fetchMock = t.mock.method(globalThis, "fetch", async (input) => {
    const { pathname } = new URL(input);
    assert.ok(pathname.startsWith(prefix));
    const batch = pathname.slice(prefix.length).split(",");
    assert.equal(batch.length, 30);
    return Response.json({ data: { attributes: { token_prices: Object.fromEntries(batch.map((mint) => [mint, "1"])) } } });
  });

  const { prices } = await getSolanaTokenPricesBatch(mints);
  assert.equal(fetchMock.mock.callCount(), 15);
  assert.deepEqual(Object.keys(prices), mints.slice(0, 450));
  assert.deepEqual(mints.filter((mint) => !Object.hasOwn(prices, mint)), mints.slice(450));
});

test("wallet values all distinct mints across CoinGecko batches and reports missing prices", async (t) => {
  clearSolanaRpcState();
  clearCoingeckoState();
  const mints = [..."23456789ABCDEFGHJKLMNPQRSTUVWXY"].map((suffix) => "1".repeat(31) + suffix);
  assert.equal(mints.length, 31);
  const tokenAccount = (mint, amount) => ({
    account: { owner: SPL_TOKEN_PROGRAM, data: { parsed: {
      type: "account", info: { mint, owner: SAMPLE_PAYER, tokenAmount: { amount, decimals: 1 } },
    } } },
  });
  const accounts = mints.map((mint, i) => tokenAccount(mint, i === 0 ? "5" : "10"));
  accounts.push(tokenAccount(mints[0], "5"));
  const batches = [];
  let omitLastPrice = false;
  t.mock.method(globalThis, "fetch", async (input, init = {}) => {
    if (init.method === "POST") {
      const { method, params } = JSON.parse(init.body);
      if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
      if (method === "getBalance") return rpcResult({ value: 0 });
      assert.equal(method, "getTokenAccountsByOwner");
      return rpcResult({ value: params[1].programId === SPL_TOKEN_PROGRAM ? accounts : [] });
    }
    const { pathname } = new URL(input);
    if (pathname.endsWith("/simple/price")) return Response.json({ solana: { usd: 100 } });
    const prefix = "/api/v2/simple/networks/solana/token_price/";
    assert.ok(pathname.startsWith(prefix));
    const batch = pathname.slice(prefix.length).split(",");
    batches.push(batch);
    const prices = Object.fromEntries(batch.filter((mint) => !omitLastPrice || mint !== mints[30])
      .map((mint) => [mint, mint === mints[30] ? "1000" : "1"]));
    return Response.json({ data: { attributes: { token_prices: prices } } });
  });

  for (omitLastPrice of [false, true]) {
    clearCoingeckoState();
    batches.length = 0;
    const result = await executeWalletExposure(SAMPLE_PAYER, RPC_ENV);
    assert.deepEqual(batches, [mints.slice(0, 30), mints.slice(30)]);
    assert.equal(result.tokenCount, 31);
    assert.equal(result.holdings.length, 31);
    assert.equal(result.totalPortfolioUsd, omitLastPrice ? 30 : 1030);
    assert.equal(result.unpricedTokenCount, omitLastPrice ? 1 : 0);
    assert.equal(result.valuationComplete, !omitLastPrice);
  }
});

test("raw token amounts preserve decimal placement beyond 18 and below six fractional digits", () => {
  assert.equal(bigIntToUiNumber(10n ** 19n, 19), 1);
  assert.equal(bigIntToUiNumber(1n, 19), 1e-19);
  assert.equal(bigIntToUiNumber(1n, 255), 1e-255);
  assert.equal(bigIntToUiNumber(10n ** 350n, 350), 1);
  assert.equal(bigIntToUiNumber(-12n, 3), -0.012);
});

test("MCP rejects numeric arguments outside declared bounds before upstream fetch", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => assert.fail("Unexpected upstream fetch"));
  for (const [tool, seed, badFields] of [
    ["scan_solana_trending_longtail", {}, { limit: [0, 11] }],
    ["autonomous_watchlist_triage", {}, {
      limit: [0, 9], minScore: [-1, 101], maxTop10Pct: [-1, 101], minLiquidityUsd: [-1], maxRiskScore: [-1, 101],
    }],
    ["simulate_swap_guardrail", { mint: JUP_MINT, tradeUsd: 100 }, {
      tradeUsd: [0.001], maxAllowedSlippagePct: [0.01, 51],
    }],
  ]) {
    for (const [field, values] of Object.entries(badFields)) {
      for (const value of values) {
        const result = await handleMcpJsonRpc(mcpToolCall(tool, { ...seed, [field]: value }));
        assert.equal(result.error.code, -32602);
        assert.match(result.error.message, new RegExp(field));
      }
    }
  }
  assert.equal(upstream.mock.callCount(), 0);
});
