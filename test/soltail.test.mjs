import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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
  SPL_MEMO_PROGRAM_V2,
  SPL_TOKEN_2022_PROGRAM,
  SPL_TOKEN_PROGRAM,
  SYSTEM_PROGRAM,
  aggregateHoldersByOwner,
  assertSolanaMainnet,
  bigIntToUiNumber,
  buildUnsignedMemoTransaction,
  clearSolanaRpcState,
  classifyOwnerOnChain,
  decodeBase58,
  inspectSolanaMintOnChain,
  inspectSolanaWalletHoldings,
  isValidSolanaAddress,
  solanaRpc,
} from "../src/solana.mjs";
import { COINGECKO_ATTRIBUTION, clearCoingeckoState, fetchPoolRecentTrades, fetchUpstreamJson, getSolanaTokenDetail, normalizePool, parseRetryAfterSeconds } from "../src/coingecko.mjs";
import { MCP_TOOLS, executePoolOrderflowForensics, executeTokenAudit, executeWalletExposure, handleMcpJsonRpc } from "../src/mcp.mjs";
import { analyzePoolOrderflowForensics } from "../src/risk-engine.mjs";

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
    { ok: true, json: async () => ({ guardrail: { recommendedAction: "REQUIRE_MANUAL_REVIEW", rationale: "Review", suggestedChunks: 1, suggestedChunkUsd: 2500 } }) },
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
  assert.match(element("audit-output").innerHTML, /Pool Orderflow Forensics · UNVERIFIED/);
  assert.match(element("audit-output").innerHTML, /Forensics endpoint returned HTTP 503/);
  assert.equal(context.window.__LAST_AUDIT__.audit, audit);
  assert.equal(element("btn-audit").disabled, false);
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

function parsedTokenAccount(owner, amount, program = SPL_TOKEN_PROGRAM) {
  return { owner: program, data: { parsed: { type: "account", info: { mint: JUP_MINT, owner, tokenAmount: { amount } } } } };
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

test("1. scoreTokenRisk awards SAFE only when fully verified and strictly fails closed to UNKNOWN on missing holders or liquidity", () => {
  const safe = scoreTokenRisk({
    pool: { reserveUsd: 2_500_000, fdvUsd: 50_000_000, volumeUsd: { h24: 1_200_000 }, priceChange: { h1: 1.5, h24: 8 }, txns: { h24Buys: 500, h24Sells: 480 } },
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
  });
  assert.equal(safe.verdict, "SAFE");
  assert.equal(safe.failClosed, false);
  assert.ok(safe.score >= 90);
  assert.equal(safe.maxSafeTradeUsd, 12500);

  // Fail-closed: missing holder concentration MUST yield UNKNOWN / UNVERIFIED, NEVER SAFE or Grade A!
  const missingHolders = scoreTokenRisk({
    pool: { reserveUsd: 2_500_000, fdvUsd: 50_000_000, volumeUsd: { h24: 1_200_000 }, priceChange: { h1: 1, h24: 3 }, txns: { h24Buys: 200, h24Sells: 180 } },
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
    pool: { reserveUsd: 4500, fdvUsd: 5_000_000, volumeUsd: { h24: 5000 }, priceChange: { h1: 80, h24: 350 }, txns: { h24Buys: 40, h24Sells: 0 } },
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
  assert.ok(html.includes('<option value="forensics">tools/call — inspect_pool_orderflow_forensics (JUP, 300 trades)</option>'));
  assert.doesNotMatch(html, /Devnet Blink/i);
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script && script.length > 500);
  assert.doesNotThrow(() => new Function(script));
});

test("5. Worker routes, MCP evidence bundles, Mainnet Blinks, fail-closed RPC handling, and 429/503 cooldowns", async (t) => {
  clearCoingeckoState();
  clearSolanaRpcState();

  let failLargestAccounts = false;
  let malformedSimulation;
  const oversizedSymbol = "A-._!".repeat(100);
  let memoForSimulation;
  let returnNonMint = false;
  let poolReserve = "5000000";
  let tokenDetailStatus;
  let holderChartStatus;
  let omitPools = false;

  t.mock.method(globalThis, "fetch", async (url, init = {}) => {
    const u = String(url);
    if (u.includes("coingecko.com") || u.includes("geckoterminal.com")) {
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
                dex: { data: { id: "raydium-cpmm" } },
              },
            },
          ],
        });
      }
    }

    // Solana RPC mock
    const rpcBody = JSON.parse(init.body || "{}");
    const { method, params } = rpcBody;
    if (method === "getGenesisHash") {
      return Response.json({ jsonrpc: "2.0", id: 1, result: SOLANA_MAINNET_GENESIS_HASH });
    }
    if (method === "getAccountInfo") {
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
          context: { slot: 481500000 },
          value: {
            owner: SPL_TOKEN_PROGRAM,
            data: {
              parsed: {
                type: "mint",
                info: {
                  decimals: 6,
                  isInitialized: true,
                  mintAuthority: null,
                  freezeAuthority: null,
                  supply: "1000000000000",
                },
              },
            },
          },
        },
      });
    }
    if (method === "getTokenLargestAccounts") {
      if (failLargestAccounts) {
        return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "RPC method disabled" } });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          context: { slot: 481500000 },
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
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: {
            context: { slot: 481500001 },
            value: addrs.map((a) =>
              a === addrs[0]
                ? parsedMintAccount()
                : a === ORCA_VAULT
                  ? parsedTokenAccount(ORCA_VAULT_OWNER, "800000000000")
                  : parsedTokenAccount(WHALE_OWNER, "200000000000")
            ),
          },
        });
      }
      assert.equal(params[1].encoding, "base64");
      if (!params[1].dataSlice) {
        assert.deepEqual(addrs, [ORCA_VAULT_OWNER]);
        return rpcResult({ value: [orcaPool()] });
      }
      return rpcResult({
        value: addrs.map((address) => ({ owner: address === ORCA_VAULT_OWNER ? ORCA_PROGRAM : SYSTEM_PROGRAM })),
      });
    }
    if (method === "getLatestBlockhash") {
      return Response.json({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: SYSTEM_PROGRAM, lastValidBlockHeight: 999999 } } });
    }
    if (method === "simulateTransaction") {
      memoForSimulation = Buffer.from(params[0], "base64").toString("ascii");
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
  const req = (path, method = "GET", body = undefined) =>
    worker.fetch(
      new Request(`${origin}${path}`, {
        method,
        ...(body !== undefined ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
      }),
      env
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

  // Blink GET + POST (Mainnet CAIP-2 + LinkedAction.type = transaction + unsigned-tx message)
  const blinkGet = await (await req(`/api/actions/guard?mint=${JUP_MINT}`)).json();
  assert.equal(blinkGet.links.actions[0].type, "transaction");
  const blinkPost = await (await req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", { account: SAMPLE_PAYER })).json();
  assert.match(blinkPost.message, /Unsigned Solana Mainnet transaction/);
  assert.equal(blinkPost.evidenceSha256, audit.evidenceBundle.evidenceSha256);
  assert.equal((await req(`/api/actions/guard?mint=${JUP_MINT}`, "POST", null)).status, 400);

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
  failLargestAccounts = true;
  const fcAudit = await (await req(`/api/audit/${JUP_MINT}`)).json();
  assert.equal(fcAudit.onchain.holderCheckStatus, "UNAVAILABLE");
  assert.equal(fcAudit.risk.verdict, "UNKNOWN");
  assert.equal(fcAudit.risk.grade, "UNVERIFIED");
  assert.equal(fcAudit.risk.failClosed, true);

  const rpcOutageRest = await req(`/api/simulate?mint=${JUP_MINT}&tradeUsd=1000`);
  assert.equal(rpcOutageRest.status, 502);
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
  const simulateRest = async () => (await req(`/api/simulate?mint=${JUP_MINT}`)).json();
  const simulateMcp = async () =>
    (await handleMcpJsonRpc(mcpToolCall("simulate_swap_guardrail", simulateArgs), env, origin)).result.structuredContent;

  assert.equal((await simulateRest()).guardrail.recommendedAction, "EXECUTE");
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
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, RPC_URL);
    const { method, params } = JSON.parse(init.body);
    if (method === "getGenesisHash") return rpcResult(SOLANA_MAINNET_GENESIS_HASH);
    if (method === "getAccountInfo") {
      return rpcResult({ context: { slot: 1 }, value: parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "1000" }) });
    }
    if (method === "getTokenLargestAccounts") {
      return rpcResult({ context: { slot: 2 }, value: [
        { address: SYSTEM_PROGRAM, amount: "980" }, { address: ORCA_VAULT, amount: "20" },
      ] });
    }
    assert.equal(method, "getMultipleAccounts");
    if (params[1].encoding === "jsonParsed") {
      assert.deepEqual(params[0], [JUP_MINT, SYSTEM_PROGRAM, ORCA_VAULT]);
      return rpcResult({ context: { slot: 5 }, value: [
        parsedMintAccount({ ...VERIFIED_MINT_INFO, supply: "1000" }),
        parsedTokenAccount(WHALE_OWNER, balances[1]),
        parsedTokenAccount(ORCA_VAULT_OWNER, balances[0]),
      ] });
    }
    return rpcResult({ value: params[0].map((owner) => owner === ORCA_VAULT_OWNER ? orcaPool() : { owner: SYSTEM_PROGRAM }) });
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

  for (balances of [["0", "1001"], ["20", "981"]]) {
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
  const pool = { reserveUsd: 500_000 };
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
