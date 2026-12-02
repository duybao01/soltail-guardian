/**
 * Remote Model Context Protocol (MCP) JSON-RPC 2.0 Server (`2024-11-05`).
 * Lets Claude, Cursor, Windsurf, or any autonomous AI agent call SolTail Guardian's
 * CoinGecko + Solana RPC risk intelligence and Solana Blink generator directly.
 */

import {
  COINGECKO_ATTRIBUTION,
  getSolanaBenchmarks,
  getSolanaLongTailPools,
  getSolanaTokenDetail,
  getSolanaTokenPricesBatch,
} from "./coingecko.mjs";
import { inspectSolanaMintOnChain, inspectSolanaWalletHoldings } from "./solana.mjs";
import { scoreTokenRisk, simulateSwapGuardrail, runAutonomousPolicyTriage } from "./risk-engine.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";

export const MCP_TOOLS = [
  {
    name: "scan_solana_trending_longtail",
    description:
      "Autonomously scans live trending or newly launched Solana DEX pools via CoinGecko On-Chain API, verifies SPL mint/freeze authorities and top-10 whale concentration via live Solana RPC, and ranks them by safety score and max safe trade size.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["trending", "new"], default: "trending", description: "trending or newly created Solana pools" },
        limit: { type: "number", minimum: 1, maximum: 10, default: 6, description: "Number of pools to audit in parallel (max 10)" },
      },
    },
  },
  {
    name: "audit_solana_token",
    description:
      "Performs a deep grounded risk & liquidity audit of any Solana SPL token mint by combining CoinGecko On-Chain pool telemetry with direct Solana RPC mint/freeze authority and top-holder inspection.",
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
      "Runs SolTail Guardian's autonomous risk policy loop over live Solana long-tail pools and outputs a PASS / WATCH / REJECT execution ledger grounded in CoinGecko liquidity and Solana RPC authority proofs.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["trending", "new"], default: "trending" },
        limit: { type: "number", minimum: 1, maximum: 8, default: 5 },
        minScore: { type: "number", default: 70 },
        minLiquidityUsd: { type: "number", default: 50000 },
        maxTop10Pct: { type: "number", default: 60 },
        requireRevokedAuthorities: { type: "boolean", default: true },
      },
    },
  },
  {
    name: "simulate_swap_guardrail",
    description:
      "Simulates constant-product AMM price impact and risk guardrails for a proposed USD trade size against a live Solana SPL token's deepest CoinGecko pool, returning EXECUTE, SPLIT_ORDERS, or ABORT.",
    inputSchema: {
      type: "object",
      required: ["mint", "tradeUsd"],
      properties: {
        mint: { type: "string", description: "Solana SPL token mint address" },
        tradeUsd: { type: "number", description: "Proposed swap size in USD" },
        maxAllowedSlippagePct: { type: "number", default: 2.0 },
      },
    },
  },
  {
    name: "audit_solana_wallet_exposure",
    description:
      "Read-only Solana wallet risk scanner: queries SOL & SPL holdings on Solana RPC, enriches prices via CoinGecko On-Chain API, and flags long-tail token exposure.",
    inputSchema: {
      type: "object",
      required: ["wallet"],
      properties: {
        wallet: { type: "string", description: "Public Solana wallet address (Base58)" },
      },
    },
  },
];

export async function executeScan(mode = "trending", limit = 6, env = {}) {
  const safeLimit = Math.max(1, Math.min(10, Number(limit) || 6));
  const poolRes = await getSolanaLongTailPools(mode, safeLimit, env);

  const audited = await Promise.all(
    poolRes.pools.map(async (pool) => {
      const onchain = pool.baseMint
        ? await inspectSolanaMintOnChain(pool.baseMint, env).catch((err) => ({ found: false, mint: pool.baseMint, error: err.message }))
        : { found: false, error: "Missing base mint" };
      const risk = scoreTokenRisk({ pool, onchain });
      return { pool, onchain, risk };
    })
  );

  return {
    checkedAt: new Date().toISOString(),
    source: poolRes.source,
    mode,
    count: audited.length,
    items: audited,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

export async function executeTokenAudit(mint, env = {}, origin = "https://soltail-guardian.tranduybaocloud2026.workers.dev") {
  const [cgRes, onchain] = await Promise.all([
    getSolanaTokenDetail(mint, env),
    inspectSolanaMintOnChain(mint, env).catch((err) => ({ found: false, mint, error: err.message })),
  ]);
  const primaryPool = cgRes.topPools[0] || null;
  const risk = scoreTokenRisk({ pool: primaryPool, token: cgRes.token, onchain });
  const blinkUrl = `${origin}/api/actions/guard?mint=${encodeURIComponent(mint)}`;

  return {
    checkedAt: new Date().toISOString(),
    source: cgRes.source,
    token: cgRes.token,
    primaryPool,
    topPools: cgRes.topPools.slice(0, 5),
    onchain,
    risk,
    solanaBlink: {
      actionUrl: blinkUrl,
      dialToPreview: `https://dial.to/?action=solana-action:${encodeURIComponent(blinkUrl)}`,
    },
    attribution: COINGECKO_ATTRIBUTION,
  };
}

export async function executeWalletExposure(wallet, env = {}) {
  const [holdingsRes, benchRes] = await Promise.all([
    inspectSolanaWalletHoldings(wallet, env),
    getSolanaBenchmarks(env).catch(() => ({ prices: { solana: { usd: 0 } } })),
  ]);

  const mints = holdingsRes.holdings.map((h) => h.mint);
  const priceRes = await getSolanaTokenPricesBatch(mints, env).catch(() => ({ prices: {} }));
  const solUsdPrice = Number(benchRes?.prices?.solana?.usd || 0);
  const solValueUsd = Number((holdingsRes.solBalance * solUsdPrice).toFixed(2));

  const enrichedHoldings = holdingsRes.holdings.map((h) => {
    const unitUsd = Number(priceRes.prices?.[h.mint] || 0);
    return {
      ...h,
      priceUsd: unitUsd,
      valueUsd: Number((h.uiAmount * unitUsd).toFixed(2)),
      pricedByCoinGecko: unitUsd > 0,
    };
  });
  enrichedHoldings.sort((a, b) => b.valueUsd - a.valueUsd);

  const splTotalUsd = Number(enrichedHoldings.reduce((s, h) => s + h.valueUsd, 0).toFixed(2));
  const totalPortfolioUsd = Number((solValueUsd + splTotalUsd).toFixed(2));

  return {
    checkedAt: new Date().toISOString(),
    wallet: holdingsRes.wallet,
    slot: holdingsRes.slot,
    solBalance: holdingsRes.solBalance,
    solPriceUsd: solUsdPrice,
    solValueUsd,
    splTotalUsd,
    totalPortfolioUsd,
    tokenCount: holdingsRes.tokenCount,
    unpricedLongTailCount: enrichedHoldings.filter((h) => !h.pricedByCoinGecko).length,
    holdings: enrichedHoldings,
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
          version: "1.0.0",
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
    const args = params.arguments || {};
    try {
      let data;
      if (toolName === "scan_solana_trending_longtail") {
        data = await executeScan(args.mode || "trending", args.limit || 6, env);
      } else if (toolName === "audit_solana_token") {
        if (!args.mint) throw new Error("Missing required argument: mint");
        data = await executeTokenAudit(args.mint, env, origin);
      } else if (toolName === "autonomous_watchlist_triage") {
        const scan = await executeScan(args.mode || "trending", args.limit || 5, env);
        data = {
          checkedAt: scan.checkedAt,
          source: scan.source,
          triage: runAutonomousPolicyTriage(scan.items, args),
          attribution: COINGECKO_ATTRIBUTION,
        };
      } else if (toolName === "simulate_swap_guardrail") {
        if (!args.mint || !args.tradeUsd) throw new Error("Missing required arguments: mint, tradeUsd");
        const audit = await executeTokenAudit(args.mint, env, origin);
        const reserveUsd = audit.primaryPool?.reserveUsd ?? audit.token?.totalReserveUsd ?? 0;
        data = {
          mint: args.mint,
          symbol: audit.token.symbol,
          guardrail: simulateSwapGuardrail({
            tradeUsd: args.tradeUsd,
            reserveUsd,
            riskScore: audit.risk.score,
            maxAllowedSlippagePct: args.maxAllowedSlippagePct ?? 2.0,
          }),
          riskVerdict: audit.risk.verdict,
          attribution: COINGECKO_ATTRIBUTION,
        };
      } else if (toolName === "audit_solana_wallet_exposure") {
        if (!args.wallet) throw new Error("Missing required argument: wallet");
        data = await executeWalletExposure(args.wallet, env);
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
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Tool error (${toolName}): ${err.message}` }],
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
