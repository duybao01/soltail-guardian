/**
 * Remote Model Context Protocol (MCP) JSON-RPC 2.0 Server (`2024-11-05`).
 * Every tool response carries a cryptographically hashed `evidenceBundle` grounded in
 * live CoinGecko On-Chain API telemetry and Solana Mainnet RPC verification.
 */

import {
  COINGECKO_ATTRIBUTION,
  UpstreamError,
  buildConfig,
  fetchPoolRecentTrades,
  getSolanaBenchmarks,
  getSolanaLongTailPools,
  getSolanaTokenDetail,
  getSolanaTokenPricesBatch,
  getTokenHoldersChart,
  getTokenOnchainInfo,
  getTokenTopHolders,
  parseObservedNumber,
} from "./coingecko.mjs";
import { inspectSolanaMintOnChain, inspectSolanaWalletHoldings, isValidSolanaAddress } from "./solana.mjs";
import {
  OWNERSHIP_DISCLOSURE,
  canonicalizeJson,
  analyzePoolOrderflowForensics,
  resolveReserveUsd,
  runAutonomousPolicyTriage,
  scoreTokenRisk,
  sha256Hex,
  simulateSwapGuardrail,
  validateTriagePolicy,
} from "./risk-engine.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const SERVICE_VERSION = "6.1.0";

export const MCP_TOOLS = [
  {
    name: "scan_solana_trending_longtail",
    description:
      "Autonomously scans live trending or newly launched Solana DEX pools via CoinGecko On-Chain API, verifies SPL mint/freeze authorities and owner-grouped non-LP holder concentration via Solana Mainnet RPC, and returns a hashed evidenceBundle per token (fail-closed on missing data).",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["trending", "new"], default: "trending", description: "trending or newly created Solana pools" },
        limit: { type: "number", minimum: 1, maximum: 10, default: 6, description: "Number of pools to audit in parallel (1..10)" },
      },
    },
  },
  {
    name: "audit_solana_token",
    description:
      "Performs a deep fail-closed risk & liquidity audit of any Solana SPL token mint combining CoinGecko Analyst+ On-Chain telemetry (pool liquidity, token info, top_holders, holders_chart) with direct Solana Mainnet RPC mint authority, owner-grouped holder aggregation, and on-chain DEX LP vault verification.",
    inputSchema: {
      type: "object",
      required: ["mint"],
      properties: {
        mint: { type: "string", description: "Solana SPL token mint address (Base58)" },
      },
    },
  },
  {
    name: "autonomous_watchlist_triage",
    description:
      "Runs SolTail Guardian's fail-closed autonomous policy loop over live Solana long-tail pools and outputs a PASS / WATCH / REJECT execution ledger backed by hashed per-token evidence bundles.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["trending", "new"], default: "trending" },
        limit: { type: "number", minimum: 1, maximum: 8, default: 5 },
        minScore: { type: "number", minimum: 0, maximum: 100, default: 70 },
        minLiquidityUsd: { type: "number", minimum: 0, default: 50000 },
        maxTop10Pct: { type: "number", minimum: 0, maximum: 100, default: 60 },
        requireRevokedAuthorities: { type: "boolean", default: true },
      },
    },
  },
  {
    name: "simulate_swap_guardrail",
    description:
      "Simulates constant-product AMM price impact and fail-closed safety guardrails for a proposed USD trade size against a live Solana SPL token's deepest CoinGecko pool, returning EXECUTE, SPLIT_ORDERS, REQUIRE_MANUAL_REVIEW, or ABORT plus full evidenceBundle.",
    inputSchema: {
      type: "object",
      required: ["mint", "tradeUsd"],
      properties: {
        mint: { type: "string", description: "Solana SPL token mint address" },
        tradeUsd: { type: "number", minimum: 0.01, description: "Proposed swap size in USD" },
        maxAllowedSlippagePct: { type: "number", minimum: 0.05, maximum: 50, default: 2.0 },
      },
    },
  },
  {
    name: "audit_solana_wallet_exposure",
    description:
      "Read-only Solana Mainnet wallet risk scanner: queries SOL, SPL Token, and Token-2022 holdings on Solana RPC, enriches prices via CoinGecko On-Chain API, flags unpriced long-tail exposure, and emits a hashed evidenceBundle.",
    inputSchema: {
      type: "object",
      required: ["wallet"],
      properties: {
        wallet: { type: "string", description: "Public Solana wallet address (Base58)" },
      },
    },
  },
  {
    name: "inspect_pool_orderflow_forensics",
    description: "Analyzes live CoinGecko Solana pool trades for deterministic wash-trade and orderflow signals, with hashed evidence.",
    inputSchema: { type: "object", properties: { mint: { type: "string" }, poolAddress: { type: "string" } }, additionalProperties: false },
  },
];

export async function executePoolOrderflowForensics({ mint, poolAddress } = {}, env = {}) {
  if (mint !== undefined && !isValidSolanaAddress(mint)) throw new UpstreamError("Invalid Solana mint address", { status: 400, code: "INVALID_ADDRESS" });
  if (poolAddress !== undefined && !isValidSolanaAddress(poolAddress)) throw new UpstreamError("Invalid Solana pool address", { status: 400, code: "INVALID_ADDRESS" });
  if (!mint && !poolAddress) throw new UpstreamError("Provide mint or poolAddress", { status: 400, code: "INVALID_PARAM" });
  let resolvedMint = mint || null;
  let pool = poolAddress || null;
  let tokenDetail = null;
  if (!pool || mint) {
    tokenDetail = await getSolanaTokenDetail(mint, env);
    if (pool) {
      const matchingPool = tokenDetail.topPools?.find((candidate) => candidate.poolAddress === pool);
      if (!matchingPool) throw new UpstreamError("Pool is not listed for the supplied mint", { status: 400, code: "POOL_MINT_MISMATCH" });
    } else {
      pool = tokenDetail.topPools?.[0]?.poolAddress || null;
    }
    if (!pool || !isValidSolanaAddress(pool)) throw new UpstreamError("No verified primary pool found for mint", { status: 404, code: "PRIMARY_POOL_NOT_FOUND" });
  }
  const tradeResult = await fetchPoolRecentTrades(pool, env);
  const forensics = analyzePoolOrderflowForensics(tradeResult);
  const evidencePayload = { schema: "soltail-orderflow-forensics-v1", mint: resolvedMint, poolAddress: pool, source: tradeResult.source, tier: tradeResult.tier, endpoint: tradeResult.endpoint, trades: tradeResult.trades, malformedTradeIndexes: tradeResult.malformedTradeIndexes || [], forensics };
  const evidenceSha256 = await sha256Hex(canonicalizeJson(evidencePayload));
  return { ...evidencePayload, tradeStatus: tradeResult.status, reason: tradeResult.reason || null, evidenceSha256, ownershipDisclosure: OWNERSHIP_DISCLOSURE, attribution: COINGECKO_ATTRIBUTION };
}

export async function buildEvidenceBundle({
  checkedAt,
  mint,
  symbol,
  coingeckoTier,
  coingeckoEndpoints,
  primaryPool = null,
  token = null,
  tokenInfo = null,
  coingeckoTopHolders = null,
  holdersChart7d = null,
  onchain = null,
  risk = null,
}) {
  const deterministicPayload = {
    schema: "soltail-evidence-v2",
    mint,
    symbol: symbol || token?.symbol || primaryPool?.baseSymbol || "UNKNOWN",
    slot: onchain?.slot ?? null,
    coingeckoTier,
    coingeckoEndpoints,
    rpcVerified: Boolean(onchain?.found === true && onchain?.isMintAccount !== false),
    tokenStandard: onchain?.tokenStandard ?? null,
    mintAuthority: onchain?.mintAuthority ?? null,
    freezeAuthority: onchain?.freezeAuthority ?? null,
    mintAuthorityRevoked: onchain?.found ? Boolean(onchain.mintAuthorityRevoked) : null,
    freezeAuthorityRevoked: onchain?.found ? Boolean(onchain.freezeAuthorityRevoked) : null,
    extensions: Array.isArray(onchain?.extensions) ? [...onchain.extensions].sort() : [],
    extensionsVerified: onchain?.extensionsVerified ?? null,
    largestAccountsSlot: onchain?.largestAccountsSlot ?? null,
    holderSnapshotSlot: onchain?.holderSnapshotSlot ?? null,
    ...(onchain?.mintPaused === true ? { mintPaused: true } : {}),
    ...(onchain?.nonTransferable === true ? { nonTransferable: true } : {}),
    holderCheckStatus: onchain?.holderCheckStatus || "UNAVAILABLE",
    holderCheckError: onchain?.holderCheckError || null,
    rawTop10AccountsPct: onchain?.rawTop10AccountsPct ?? null,
    ownerGroupedTop10Pct: onchain?.ownerGroupedTop10Pct ?? null,
    nonLpTop10OwnersPct: onchain?.nonLpTop10OwnersPct ?? null,
    sampledTop20SupplyPct: onchain?.sampledTop20SupplyPct ?? null,
    unsampledSupplyPct: onchain?.unsampledSupplyPct ?? null,
    minSampledAccountPct: onchain?.minSampledAccountPct ?? null,
    nonLpTop10OwnersPctIsLowerBound: onchain?.nonLpTop10OwnersPctIsLowerBound === true,
    nonLpTop10OwnersUpperBoundPct: onchain?.nonLpTop10OwnersUpperBoundPct ?? null,
    holderSampleTruncated: onchain?.holderSampleTruncated === true,
    holderCoverageComplete: onchain?.holderCoverageComplete ?? null,
    maxPossibleNonLpTop10Pct: onchain?.maxPossibleNonLpTop10Pct ?? null,
    lpVaultSupplyPct: onchain?.lpVaultSupplyPct ?? null,
    lpVaultProofs: (onchain?.lpVaultProofs || []).map((v) => ({
      owner: v.owner,
      ownerProgram: v.ownerProgram,
      dexProgram: v.dexProgram,
      dexLabel: v.dexLabel,
      verificationMethod: v.verificationMethod,
      tokenAccounts: v.tokenAccounts,
      amountRaw: v.amountRaw,
      pctOfSupply: v.pctOfSupply,
    })),
    ownerGroupedTopHolders: (onchain?.ownerGroupedTopHolders || []).slice(0, 10).map((h) => ({
      owner: h.owner,
      ownerProgram: h.ownerProgram,
      isVerifiedLpVault: h.isVerifiedLpVault,
      dexLabel: h.dexLabel,
      tokenAccountCount: h.tokenAccountCount,
      amountRaw: h.amountRaw,
      pctOfSupply: h.pctOfSupply,
    })),
    coingeckoTopHolders: coingeckoTopHolders
      ? {
          status: coingeckoTopHolders.status,
          source: coingeckoTopHolders.source,
          top10Pct: coingeckoTopHolders.top10Pct,
          holdersCount: coingeckoTopHolders.holdersCount,
          lastUpdatedAt: coingeckoTopHolders.lastUpdatedAt,
          reason: coingeckoTopHolders.reason || null,
        }
      : { status: "NOT_REQUESTED", source: null, top10Pct: null, holdersCount: 0, lastUpdatedAt: null, reason: null },
    holdersChart7d: holdersChart7d
      ? {
          status: holdersChart7d.status,
          days: holdersChart7d.days,
          startCount: holdersChart7d.startCount,
          latestCount: holdersChart7d.latestCount,
          deltaCount: holdersChart7d.deltaCount,
          deltaPct: holdersChart7d.deltaPct,
          reason: holdersChart7d.reason || null,
        }
      : { status: "NOT_REQUESTED", days: 7, startCount: null, latestCount: null, deltaCount: null, deltaPct: null, reason: null },
    gtScore: tokenInfo?.gtScore ?? token?.gtScore ?? null,
    primaryPoolAddress: primaryPool?.poolAddress ?? null,
    reserveUsd: resolveReserveUsd(primaryPool),
    score: risk?.score ?? null,
    grade: risk?.grade ?? null,
    verdict: risk?.verdict ?? null,
    failClosed: Boolean(risk?.failClosed),
    unverifiedReasons: risk?.unverifiedReasons || [],
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION.text,
  };

  const canonicalEvidenceJson = canonicalizeJson(deterministicPayload);
  const evidenceSha256 = await sha256Hex(canonicalEvidenceJson);

  return {
    ...deterministicPayload,
    checkedAt,
    evidenceSha256,
  };
}

export async function executeScan(mode = "trending", limit = 6, env = {}) {
  if (mode !== "trending" && mode !== "new") {
    throw new UpstreamError("Invalid mode: expected 'trending' or 'new'", { status: 400, code: "INVALID_PARAM" });
  }
  const parsedLimit = parseObservedNumber(limit);
  if (parsedLimit === null || !Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 10) {
    throw new UpstreamError("Invalid limit: expected integer between 1 and 10", { status: 400, code: "INVALID_PARAM" });
  }

  const checkedAt = new Date().toISOString();
  const poolRes = await getSolanaLongTailPools(mode, parsedLimit, env);
  const { proKeyMissing } = buildConfig(env);

  const audited = await Promise.all(
    poolRes.pools.map(async (pool) => {
      const onchain = pool.baseMint && isValidSolanaAddress(pool.baseMint)
        ? await inspectSolanaMintOnChain(pool.baseMint, env).catch((err) => ({
            found: false,
            isMintAccount: null,
            mint: pool.baseMint,
            holderCheckStatus: "UNAVAILABLE",
            holderCheckError: err.message,
            error: err.message,
          }))
        : {
            found: false,
            isMintAccount: false,
            mint: pool.baseMint || "",
            holderCheckStatus: "UNAVAILABLE",
            holderCheckError: "Missing or invalid base mint address",
            error: "Missing or invalid base mint address",
          };
      const holdersChart7d = proKeyMissing ? await getTokenHoldersChart(pool.baseMint, 7, env) : null;
      const risk = scoreTokenRisk({ pool, onchain, holdersChart7d });
      const evidenceBundle = await buildEvidenceBundle({
        checkedAt,
        mint: pool.baseMint || "",
        symbol: pool.baseSymbol,
        coingeckoTier: poolRes.tier,
        coingeckoEndpoints: [poolRes.endpoint],
        primaryPool: pool,
        holdersChart7d,
        onchain,
        risk,
      });
      return { pool, onchain, risk, evidenceBundle };
    })
  );

  return {
    checkedAt,
    source: poolRes.source,
    coingeckoTier: poolRes.tier,
    mode,
    count: audited.length,
    items: audited,
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

function swapUpstreamFailure(rationale = "Upstream data is unavailable; liquidity and trade safety could not be verified.") {
  return {
    guardrail: { recommendedAction: "ABORT", failClosed: true, rationale },
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

export async function executeTokenAudit(
  mint,
  env = {},
  origin = "https://soltail-guardian.tranduybaocloud2026.workers.dev",
  { throwOnRpcError = false } = {}
) {
  const cleanMint = String(mint || "").trim();
  if (!isValidSolanaAddress(cleanMint)) {
    throw new UpstreamError("Invalid Solana SPL mint address", { status: 400, code: "INVALID_ADDRESS" });
  }

  const checkedAt = new Date().toISOString();
  const cfg = buildConfig(env);

  const [cgRes, onchain, tokenInfo, coingeckoTopHolders, holdersChart7d] = await Promise.all([
    getSolanaTokenDetail(cleanMint, env).catch((err) => {
      if (err?.status === 404) {
        return {
          source: "coingecko-onchain-not-indexed",
          tier: cfg.tier,
          endpoint: "/onchain/networks/solana/tokens/{mint}?include=top_pools",
          marketDataStatus: "UNAVAILABLE",
          token: {
            mint: cleanMint,
            name: "Unindexed SPL Mint",
            symbol: "UNKNOWN",
            decimals: null,
            imageUrl: null,
            coingeckoCoinId: null,
            priceUsd: null,
            fdvUsd: null,
            marketCapUsd: null,
            totalReserveUsd: null,
            volume24hUsd: null,
            gtScore: null,
          },
          topPools: [],
          attribution: COINGECKO_ATTRIBUTION,
        };
      }
      if (err instanceof UpstreamError) {
        err.details = swapUpstreamFailure(`CoinGecko token detail is unavailable (HTTP ${err.status}); liquidity and trade safety could not be verified.`);
      }
      throw err;
    }),
    inspectSolanaMintOnChain(cleanMint, env, { throwOnHolderError: throwOnRpcError }).catch((err) => {
      if (throwOnRpcError) throw err;
      const error = String(err?.message || err);
      return {
        found: false,
        isMintAccount: null,
        mint: cleanMint,
        holderCheckStatus: "UNAVAILABLE",
        holderCheckError: error,
        error,
      };
    }),
    getTokenOnchainInfo(cleanMint, env),
    getTokenTopHolders(cleanMint, env),
    getTokenHoldersChart(cleanMint, 7, env),
  ]);

  const primaryPool = cgRes.topPools[0]?.poolAddress ? cgRes.topPools[0] : null;
  const risk = scoreTokenRisk({ pool: primaryPool, token: cgRes.token, onchain, holdersChart7d });
  const blinkUrl = `${origin}/api/actions/guard?mint=${encodeURIComponent(cleanMint)}`;

  const coingeckoEndpoints = [
    cgRes.endpoint,
    tokenInfo.endpoint,
    coingeckoTopHolders.endpoint,
    holdersChart7d.endpoint,
  ].filter(Boolean);

  const evidenceBundle = await buildEvidenceBundle({
    checkedAt,
    mint: cleanMint,
    symbol: cgRes.token.symbol,
    coingeckoTier: cgRes.tier || cfg.tier,
    coingeckoEndpoints,
    primaryPool,
    token: cgRes.token,
    tokenInfo,
    coingeckoTopHolders,
    holdersChart7d,
    onchain,
    risk,
  });

  return {
    checkedAt,
    source: cgRes.source,
    marketDataStatus: cgRes.marketDataStatus || "AVAILABLE",
    token: {
      ...cgRes.token,
      gtScore: tokenInfo?.gtScore ?? cgRes.token.gtScore ?? null,
    },
    tokenInfo,
    coingeckoTopHolders,
    holdersChart7d,
    holderChartStatus: holdersChart7d.holderChartStatus,
    holderChartError: holdersChart7d.holderChartError,
    primaryPool,
    topPools: cgRes.topPools.slice(0, 5),
    onchain,
    risk,
    evidenceBundle,
    solanaBlink: {
      network: "solana-mainnet-beta",
      actionUrl: blinkUrl,
      dialToPreview: `https://dial.to/?action=solana-action:${encodeURIComponent(blinkUrl)}`,
    },
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

export async function executeSwapAudit(mint, env, origin) {
  try {
    return await executeTokenAudit(mint, env, origin, { throwOnRpcError: true });
  } catch (err) {
    if (err instanceof UpstreamError && err.code === "INVALID_ADDRESS") throw err;
    const failure = err instanceof UpstreamError ? err : new UpstreamError(String(err?.message || err));
    failure.details = { ...swapUpstreamFailure(), ...failure.details };
    throw failure;
  }
}

export async function executeWalletExposure(wallet, env = {}) {
  const cleanWallet = String(wallet || "").trim();
  if (!isValidSolanaAddress(cleanWallet)) {
    throw new UpstreamError("Invalid Solana wallet address", { status: 400, code: "INVALID_ADDRESS" });
  }

  const checkedAt = new Date().toISOString();
  const cfg = buildConfig(env);
  const [holdingsRes, benchRes] = await Promise.all([
    inspectSolanaWalletHoldings(cleanWallet, env),
    getSolanaBenchmarks(env),
  ]);

  const mints = holdingsRes.holdings.map((h) => h.mint);
  const priceRes = await getSolanaTokenPricesBatch(mints, env);
  const solUsdPrice = parseObservedNumber(benchRes?.prices?.solana?.usd);
  const solValueUsd = solUsdPrice !== null ? Number((holdingsRes.solBalance * solUsdPrice).toFixed(2)) : null;

  const enrichedHoldings = holdingsRes.holdings.map((h) => {
    const unitUsd = parseObservedNumber(priceRes.prices?.[h.mint]);
    const priced = unitUsd !== null && unitUsd > 0;
    return {
      ...h,
      priceUsd: priced ? unitUsd : null,
      valueUsd: priced ? Number((h.uiAmount * unitUsd).toFixed(2)) : null,
      pricedByCoinGecko: priced,
    };
  });
  enrichedHoldings.sort((a, b) => (b.valueUsd ?? -1) - (a.valueUsd ?? -1));

  const splTotalUsd = Number(enrichedHoldings.reduce((s, h) => s + (h.valueUsd ?? 0), 0).toFixed(2));
  const totalPortfolioUsd = solValueUsd !== null ? Number((solValueUsd + splTotalUsd).toFixed(2)) : null;
  const unpricedTokenCount = enrichedHoldings.filter((h) => !h.pricedByCoinGecko).length;
  const valuationComplete = unpricedTokenCount === 0;

  const evidencePayload = {
    schema: "soltail-wallet-evidence-v2",
    wallet: holdingsRes.wallet,
    slot: holdingsRes.slot,
    rpcVerified: true,
    splAccountsVerified: holdingsRes.splAccountsVerified,
    token2022AccountsVerified: holdingsRes.token2022AccountsVerified,
    coingeckoTier: cfg.tier,
    coingeckoEndpoints: ["/simple/price", priceRes.endpoint].filter(Boolean),
    solBalance: holdingsRes.solBalance,
    tokenCount: holdingsRes.tokenCount,
    unpricedLongTailCount: unpricedTokenCount,
    unpricedTokenCount,
    valuationComplete,
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION.text,
  };
  const evidenceSha256 = await sha256Hex(canonicalizeJson(evidencePayload));

  return {
    checkedAt,
    wallet: holdingsRes.wallet,
    slot: holdingsRes.slot,
    solBalance: holdingsRes.solBalance,
    solPriceUsd: solUsdPrice,
    solValueUsd,
    splTotalUsd,
    totalPortfolioUsd,
    tokenCount: holdingsRes.tokenCount,
    unpricedLongTailCount: unpricedTokenCount,
    unpricedTokenCount,
    valuationComplete,
    holdings: enrichedHoldings,
    evidenceBundle: {
      ...evidencePayload,
      checkedAt,
      evidenceSha256,
    },
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

export async function handleMcpJsonRpc(body, env = {}, origin = "https://soltail-guardian.tranduybaocloud2026.workers.dev") {
  const id = body?.id ?? null;
  const method = body?.method;
  const params = body?.params || {};

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: {
          name: "soltail-guardian-mcp",
          version: SERVICE_VERSION,
        },
      },
    };
  }

  if (method === "notifications/initialized") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments;
    if (args !== undefined && (typeof args !== "object" || args === null || Array.isArray(args))) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid params: arguments must be a JSON object" },
      };
    }
    const toolArgs = args ?? {};
    const tool = MCP_TOOLS.find(({ name }) => name === toolName);
    if (toolName === "inspect_pool_orderflow_forensics") {
      const allowed = new Set(["mint", "poolAddress"]);
      if (Object.keys(toolArgs).some((key) => !allowed.has(key)) || Object.keys(toolArgs).some((key) => typeof toolArgs[key] !== "string") || (!toolArgs.mint && !toolArgs.poolAddress)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: provide mint and/or poolAddress as strings; unknown arguments are rejected" } };
      }
    }
    const properties = {
      mint: { type: "string" },
      wallet: { type: "string" },
      payer: { type: "string" },
      mints: { type: "array" },
      tradeUsd: { type: "number" },
      maxSlippagePct: { type: "number", minimum: 0.05, maximum: 50 },
      maxTop10Pct: { type: "number" },
      minLiquidityUsd: { type: "number" },
      maxRiskScore: { type: "number", minimum: 0, maximum: 100 },
      requireMintRevoked: { type: "boolean" },
      requireFreezeRevoked: { type: "boolean" },
      simulate: { type: "boolean" },
      ...tool?.inputSchema.properties,
    };
    for (const [name, value] of Object.entries(toolArgs)) {
      if (!Object.hasOwn(properties, name)) continue;
      const { type, minimum, maximum } = properties[name];
      const valid = type === "array"
        ? Array.isArray(value) && value.every((item) => typeof item === "string")
        : typeof value === type && (type !== "number" || Number.isFinite(value));
      if (!valid) {
        return {
          jsonrpc: "2.0", id,
          error: { code: -32602, message: `Invalid params: ${name} must be ${type === "array" ? "an array of strings" : `of type ${type}`}` },
        };
      }
      if (minimum !== undefined && value < minimum) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: `Invalid params: ${name} must be at least ${minimum}` } };
      }
      if (maximum !== undefined && value > maximum) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: `Invalid params: ${name} must be at most ${maximum}` } };
      }
    }
    try {
      let data;
      if (toolName === "scan_solana_trending_longtail") {
        const mode = toolArgs.mode ?? "trending";
        const limit = toolArgs.limit ?? 6;
        data = await executeScan(mode, limit, env);
      } else if (toolName === "audit_solana_token") {
        if (!toolArgs.mint) throw new Error("Missing required argument: mint");
        data = await executeTokenAudit(toolArgs.mint, env, origin);
      } else if (toolName === "autonomous_watchlist_triage") {
        const mode = toolArgs.mode ?? "trending";
        const limit = toolArgs.limit ?? 5;
        const policy = validateTriagePolicy(toolArgs);
        const scan = await executeScan(mode, limit, env);
        const triage = runAutonomousPolicyTriage(scan.items, policy);
        data = {
          checkedAt: scan.checkedAt,
          source: scan.source,
          triage,
          evidenceBundles: scan.items.map((i) => i.evidenceBundle),
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
        };
      } else if (toolName === "simulate_swap_guardrail") {
        if (!toolArgs.mint || toolArgs.tradeUsd === undefined) throw new Error("Missing required arguments: mint, tradeUsd");
        const tradeUsd = parseObservedNumber(toolArgs.tradeUsd);
        const maxSlip = parseObservedNumber(toolArgs.maxAllowedSlippagePct ?? 2.0);
        if (tradeUsd === null || tradeUsd <= 0) throw new Error("Invalid tradeUsd: expected positive finite number");
        if (maxSlip === null || maxSlip <= 0 || maxSlip > 50) throw new Error("Invalid maxAllowedSlippagePct: expected number in (0, 50]");
        const audit = await executeSwapAudit(toolArgs.mint, env, origin);
        const guardrail = simulateSwapGuardrail({ audit, tradeUsd, maxAllowedSlippagePct: maxSlip });
        data = {
          mint: toolArgs.mint,
          symbol: audit.token.symbol,
          riskScore: audit.risk.score,
          riskGrade: audit.risk.grade,
          riskVerdict: audit.risk.verdict,
          failClosed: guardrail.failClosed,
          guardrail,
          evidenceBundle: audit.evidenceBundle,
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
        };
      } else if (toolName === "audit_solana_wallet_exposure") {
        if (!toolArgs.wallet) throw new Error("Missing required argument: wallet");
        data = await executeWalletExposure(toolArgs.wallet, env);
      } else if (toolName === "inspect_pool_orderflow_forensics") {
        data = await executePoolOrderflowForensics(toolArgs, env);
      } else {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown MCP tool: ${toolName}` },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        },
      };
    } catch (err) {
      const structuredContent = err instanceof UpstreamError
        ? {
            error: err.message,
            code: err.code,
            status: err.status,
            ...(err.retryAfter != null ? { retryAfter: err.retryAfter } : {}),
            ...err.details,
          }
        : null;
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{
            type: "text",
            text: structuredContent ? JSON.stringify(structuredContent) : `Tool error (${toolName}): ${err.message}`,
          }],
          ...(structuredContent ? { structuredContent } : {}),
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Unsupported JSON-RPC method: ${method}` },
  };
}
