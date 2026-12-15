/**
 * SolTail Guardian v6.1 — Cloudflare Worker Entrypoint.
 * Exposes Fail-Closed REST API, Interactive Dashboard, Remote MCP Server (/mcp),
 * and Solana Mainnet Actions / Blinks v2.1.3 (/actions.json + /api/actions/guard).
 */

import {
  COINGECKO_ATTRIBUTION,
  UpstreamError,
  getSolanaBenchmarks,
  getTokenOnchainInfo,
  parseObservedNumber,
} from "./coingecko.mjs";
import {
  SOLANA_MAINNET_CAIP2,
  buildUnsignedMemoTransaction,
  buildVerifiedMainnetAttestationTx,
  checkObservedMintSlotStaleness,
  createObservedMintSlotChecker,
  isValidSolanaAddress,
  withObservedMintSlotPin,
} from "./solana.mjs";
import {
  OWNERSHIP_DISCLOSURE,
  isConstantProductPool,
  resolveReserveUsd,
  runAutonomousPolicyTriage,
} from "./risk-engine.mjs";
import {
  MCP_PROTOCOL_VERSION,
  MCP_TOOLS,
  SERVICE_VERSION,
  executeScan,
  executeSwapSimulation,
  executeTokenAudit,
  executePoolOrderflowForensics,
  executeWalletExposure,
  handleMcpJsonRpc,
  mapWithConcurrency,
  rebuildSupersededMintResult,
  refreshSupersededMintResults,
  shouldDowngradeMintResult,
} from "./mcp.mjs";
import { renderDashboardHtml } from "./ui.mjs";

const SOLANA_ACTIONS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Content-Encoding, Accept-Encoding, X-Accept-Action-Version, X-Accept-Blockchain-Ids",
  "X-Action-Version": "2.1.3",
  "X-Blockchain-Ids": SOLANA_MAINNET_CAIP2,
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function errorResponse(err, extraHeaders = {}, details = {}) {
  const status = err instanceof UpstreamError && Number.isInteger(err.status) ? err.status : 500;
  const headers = { ...extraHeaders };
  if (err?.retryAfter != null) headers["Retry-After"] = String(err.retryAfter);
  return jsonRes(
    {
      error: String(err?.message || err),
      code: err?.code || "INTERNAL_ERROR",
      ...(err?.retryAfter != null ? { retryAfter: err.retryAfter } : {}),
      ...err?.details,
      ...details,
    },
    status,
    headers
  );
}

function parseIntParam(raw, fallback, min, max, name) {
  if (raw === null || raw === undefined || raw === "") return fallback;
  const n = parseObservedNumber(raw);
  if (n === null || !Number.isInteger(n) || n < min || n > max) {
    throw new UpstreamError(`Invalid ${name}: expected integer in [${min}, ${max}]`, { status: 400, code: "INVALID_PARAM" });
  }
  return n;
}

function parseFloatParam(raw, fallback, min, max, name, { strictMin = false } = {}) {
  if (raw === null || raw === undefined || raw === "") return fallback;
  const n = parseObservedNumber(raw);
  const badMin = strictMin ? n <= min : n < min;
  if (n === null || badMin || n > max) {
    throw new UpstreamError(`Invalid ${name}: expected number in ${strictMin ? "(" : "["}${min}, ${max}]`, { status: 400, code: "INVALID_PARAM" });
  }
  return n;
}

function parseModeParam(raw) {
  if (raw === null || raw === undefined || raw === "") return "trending";
  if (raw === "trending" || raw === "new") return raw;
  throw new UpstreamError("Invalid mode: expected 'trending' or 'new'", { status: 400, code: "INVALID_PARAM" });
}

const DEFAULT_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
// Read-only Mainnet sample fee-payer for simulation previews (zero funds moved)
const SIM_SAMPLE_ACCOUNT = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg";

function buildGuardMemoText(audit) {
  const liqStr = resolveReserveUsd(audit.primaryPool);
  const liqTag = liqStr !== null && liqStr !== undefined ? Math.round(liqStr) : "unverified";
  const symbol = String(audit.token.symbol || "UNKNOWN").replace(/[^A-Za-z0-9._-]/g, "").slice(0, 24);
  return `SOLTAIL_GUARD_V2|mint=${audit.token.mint}|sym=${symbol}|score=${audit.risk.score}|verdict=${audit.risk.verdict}|liqUsd=${liqTag}|sha256=${audit.evidenceBundle.evidenceSha256}`;
}

function confirmedActionRisk(audit) {
  return audit.risk.verdict === "DANGER" ? {
    verdict: audit.risk.verdict,
    risk: audit.risk,
    evidenceSha256: audit.evidenceBundle.evidenceSha256,
  } : {};
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const origin = url.origin;
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: SOLANA_ACTIONS_HEADERS });
    }

    try {
      // 1. Web Console
      if (path === "/favicon.ico" && request.method === "GET") {
        return new Response(null, { status: 204 });
      }

      if (path === "/" && request.method === "GET") {
        return new Response(renderDashboardHtml(origin), {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

      if (path === "/health" && request.method === "GET") {
        return jsonRes({
          ok: true,
          service: "soltail-guardian",
          version: SERVICE_VERSION,
          failClosed: true,
          buildCommit: env.BUILD_COMMIT || "dev",
          solanaNetwork: "mainnet-beta",
          caip2: SOLANA_MAINNET_CAIP2,
          rpcProvider: env.HELIUS_MAINNET_RPC ? "helius-mainnet" : "public-mainnet-rpc",
          mcpProtocol: MCP_PROTOCOL_VERSION,
          toolsCount: MCP_TOOLS.length,
          coingeckoTier: env.COINGECKO_API_KEY ? (env.COINGECKO_API_TIER || "pro") : "public-fallback",
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
          features: [
            "fail-closed-unknown-verdict",
            "owner-grouped-bigint-concentration",
            "onchain-dex-lp-vault-verification",
            "coingecko-analyst-top-holders-and-chart",
            "hashed-mcp-evidence-bundles",
            "solana-mainnet-blinks-v2.1.3",
          ],
          ts: new Date().toISOString(),
        });
      }

      if (path === "/api/batch-audit" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== "object" || Array.isArray(body) || !Array.isArray(body.mints)) {
          return jsonRes({ error: "Expected JSON object with `mints` array (1-2 valid Solana SPL mint addresses)." }, 400);
        }
        const rawMints = body.mints;
        if (rawMints.length === 0 || rawMints.length > 2
          || !rawMints.every((m) => typeof m === "string" && isValidSolanaAddress(m.trim()))) {
          return jsonRes({ error: "Provide 1-2 valid Solana SPL mint addresses in `mints` array." }, 400);
        }
        const mints = rawMints.map((m) => m.trim());
        const uniqueMints = [...new Set(mints)];
        const checkStaleness = await createObservedMintSlotChecker(env);
        // Market lookups use up to five fetches per mint, including the token detail fallback.
        const rpcRequestBudget = { remaining: 49 - 5 * uniqueMints.length };
        const audits = await mapWithConcurrency(uniqueMints, 2, (mint) =>
          executeTokenAudit(mint, env, origin, { rpcRequestBudget })
            .catch((e) => ({ mint, error: String(e?.message || e), ...e?.details }))
        );
        await refreshSupersededMintResults(audits, checkStaleness);
        const byMint = new Map(uniqueMints.map((mint, index) => {
          const audit = audits[index];
          if (audit.error !== undefined) {
            return [mint, {
              ...audit,
              mint,
              verdict: audit.verdict ?? "UNKNOWN",
              score: audit.risk?.score ?? null,
              grade: audit.risk?.grade ?? null,
              failClosed: true,
            }];
          }
          if (!audit.risk) return [mint, audit];
          return [mint, {
            mint,
            symbol: audit.token.symbol,
            name: audit.token.name,
            priceUsd: audit.token.priceUsd,
            reserveUsd: resolveReserveUsd(audit.primaryPool),
            score: audit.risk.score,
            grade: audit.risk.grade,
            verdict: audit.risk.verdict,
            failClosed: audit.risk.failClosed,
            mintRevoked: audit.onchain?.found ? audit.onchain.mintAuthorityRevoked : null,
            freezeRevoked: audit.onchain?.found ? audit.onchain.freezeAuthorityRevoked : null,
            holderCheckStatus: audit.onchain?.holderCheckStatus || "UNAVAILABLE",
            nonLpTop10OwnersPct: audit.onchain?.nonLpTop10OwnersPct ?? null,
            lpVaultsExcludedCount: audit.onchain?.lpVaultProofs?.length ?? 0,
            evidenceSha256: audit.evidenceBundle?.evidenceSha256 || null,
            evidenceBundle: audit.evidenceBundle,
          }];
        }));
        const results = mints.map((mint) => structuredClone(byMint.get(mint)));
        return jsonRes({
          count: results.length,
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
          results,
        });
      }

      if (path === "/api/token-intel" && request.method === "GET") {
        const mint = (url.searchParams.get("mint") || DEFAULT_MINT).trim();
        if (!isValidSolanaAddress(mint)) {
          return jsonRes({ error: "Invalid Solana SPL mint address" }, 400);
        }
        return jsonRes(await getTokenOnchainInfo(mint, env));
      }

      // 2. Solana Actions Manifest (/actions.json) & Blink Icon SVG
      if (path === "/actions.json") {
        return jsonRes(
          {
            rules: [
              { pathPattern: "/api/actions/guard", apiPath: "/api/actions/guard" },
              { pathPattern: "/guard/**", apiPath: "/api/actions/guard" },
            ],
          },
          200,
          SOLANA_ACTIONS_HEADERS
        );
      }

      if (path === "/icon.svg") {
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#14f195"/><stop offset="55%" stop-color="#9945ff"/><stop offset="100%" stop-color="#8dc63f"/></linearGradient></defs><rect width="256" height="256" rx="48" fill="#070b14"/><rect x="14" y="14" width="228" height="228" rx="38" fill="none" stroke="url(#g)" stroke-width="10"/><text x="128" y="146" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-weight="900" font-size="88" fill="url(#g)">ST</text><text x="128" y="205" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-weight="700" font-size="20" fill="#cbd5e1">SOLTAIL GUARD</text></svg>`;
        return new Response(svg, { headers: { "Content-Type": "image/svg+xml", ...SOLANA_ACTIONS_HEADERS } });
      }

      // 3. Spec-Compliant Solana Mainnet Action / Blink: GET metadata + POST unsigned SPL Memo v2 TX
      if (path === "/api/actions/guard" && (request.method === "GET" || request.method === "POST")) {
        const mint = (url.searchParams.get("mint") || DEFAULT_MINT).trim();
        if (!isValidSolanaAddress(mint)) {
          return jsonRes({ message: "Invalid Solana SPL mint address" }, 400, SOLANA_ACTIONS_HEADERS);
        }
        return await withObservedMintSlotPin(mint, env, async () => {
          if (request.method === "GET") {
            let audit = await executeTokenAudit(mint, env, origin);
            const staleness = await checkObservedMintSlotStaleness(mint, audit.onchain?.slot, env);
            if (shouldDowngradeMintResult(audit, staleness)) {
              audit = await rebuildSupersededMintResult(audit, staleness);
            }
            const reserveVal = resolveReserveUsd(audit.primaryPool);
            const liqLabel = reserveVal !== null && reserveVal !== undefined ? `$${Math.round(reserveVal).toLocaleString("en-US")}` : "Unavailable";
            const safeSwapLabel = audit.risk.maxSafeTradeUsd !== null
              ? `$${audit.risk.maxSafeTradeUsd}`
              : isConstantProductPool(audit.primaryPool) ? "Unavailable" : "Unverified / Quote Required";
            const top10Label = audit.onchain?.nonLpTop10OwnersPct != null
              ? `${audit.onchain.nonLpTop10OwnersPct}%${audit.onchain.nonLpTop10OwnersPctIsLowerBound ? " (sampled lower bound)" : ""}`
              : "Unverified";
            return jsonRes(
              {
                type: "action",
                icon: `${origin}/icon.svg`,
                title: `SolTail Guard: ${audit.token.symbol} — ${audit.risk.score}/100 (${audit.risk.verdict})`,
                description: `Fail-closed Solana Mainnet RPC + CoinGecko Audit for ${audit.token.name} (${mint.slice(0, 6)}...${mint.slice(-4)}). Liquidity: ${liqLabel} | Non-LP Top-10: ${top10Label} | Max Safe Swap: ${safeSwapLabel} | Mint Revoked: ${audit.onchain?.found ? (audit.onchain.mintAuthorityRevoked ? "Yes" : "No") : "Unverified"} | Freeze Revoked: ${audit.onchain?.found ? (audit.onchain.freezeAuthorityRevoked ? "Yes" : "No") : "Unverified"}. Returns an unsigned Solana Mainnet SPL Memo v2 transaction (zero funds transferred). ${OWNERSHIP_DISCLOSURE} Data provided by CoinGecko.`,
                label: `Attest ${audit.token.symbol} Audit (${audit.risk.verdict})`,
                links: {
                  actions: [
                    {
                      type: "transaction",
                      label: `Build Mainnet Audit Memo (${audit.risk.grade})`,
                      href: `${origin}/api/actions/guard?mint=${encodeURIComponent(mint)}`,
                    },
                  ],
                },
              },
              200,
              SOLANA_ACTIONS_HEADERS
            );
          }

          const body = await request.json().catch(() => null);
          if (!body || typeof body !== "object" || Array.isArray(body)) {
            return jsonRes({ message: "Expected JSON body with Solana signer 'account'" }, 400, SOLANA_ACTIONS_HEADERS);
          }
          const account = String(body.account || "").trim();
          if (!isValidSolanaAddress(account)) {
            return jsonRes({ message: "Missing or invalid Solana signer 'account' in POST body" }, 400, SOLANA_ACTIONS_HEADERS);
          }
          let audit = await executeTokenAudit(mint, env, origin, { throwOnRpcError: true, throwOnHolderError: false });
          let supersededDuringPreparation = false;
          let built;
          try {
            built = await buildVerifiedMainnetAttestationTx({
              feePayerBase58: account,
              prepareMemoText: async () => {
                const staleness = await checkObservedMintSlotStaleness(mint, audit.onchain?.slot, env);
                if (shouldDowngradeMintResult(audit, staleness)) {
                  audit = await rebuildSupersededMintResult(audit, staleness);
                  supersededDuringPreparation = true;
                }
                return buildGuardMemoText(audit);
              },
              simulate: false,
              env,
            });
          } catch (err) {
            return errorResponse(err, SOLANA_ACTIONS_HEADERS, confirmedActionRisk(audit));
          }
          return jsonRes(
            {
              transaction: built.transactionBase64,
              memoText: built.memoText,
              verdict: audit.risk.verdict,
              evidenceSha256: audit.evidenceBundle.evidenceSha256,
              network: built.network,
              message: (supersededDuringPreparation
                ? "Mint snapshot superseded during transaction preparation; verdict downgraded to UNKNOWN. "
                : "") + `Unsigned Solana Mainnet transaction built for ${audit.token.symbol} (${audit.risk.score}/100 ${audit.risk.verdict}). Sign and submit in your wallet to attest this SHA-256 evidence digest via SPL Memo v2. Zero funds transferred.`,
            },
            200,
            SOLANA_ACTIONS_HEADERS
          );
        });
      }

      // Live Solana Mainnet simulation verifier (proves pure-JS Blink TX executes cleanly on Mainnet!)
      if (path === "/api/actions/simulate" && request.method === "GET") {
        const mint = (url.searchParams.get("mint") || DEFAULT_MINT).trim();
        const account = (url.searchParams.get("account") || SIM_SAMPLE_ACCOUNT).trim();
        if (!isValidSolanaAddress(mint)) {
          return jsonRes({ error: "Invalid Solana SPL mint address" }, 400);
        }
        if (!isValidSolanaAddress(account)) {
          return jsonRes({ error: "Invalid Solana account address" }, 400);
        }
        return await withObservedMintSlotPin(mint, env, async () => {
          let audit = await executeTokenAudit(mint, env, origin, { throwOnRpcError: true, throwOnHolderError: false });
          let built;
          try {
            built = await buildVerifiedMainnetAttestationTx({
              feePayerBase58: account,
              prepareMemoText: async () => {
                const staleness = await checkObservedMintSlotStaleness(mint, audit.onchain?.slot, env);
                if (shouldDowngradeMintResult(audit, staleness)) {
                  audit = await rebuildSupersededMintResult(audit, staleness);
                }
                return buildGuardMemoText(audit);
              },
              simulate: true,
              env,
            });
          } catch (err) {
            return errorResponse(err, {}, confirmedActionRisk(audit));
          }
          const postSimStaleness = await checkObservedMintSlotStaleness(mint, audit.onchain?.slot, env);
          if (shouldDowngradeMintResult(audit, postSimStaleness)) {
            audit = await rebuildSupersededMintResult(audit, postSimStaleness);
            const memoText = buildGuardMemoText(audit);
            Object.assign(built, buildUnsignedMemoTransaction({
              feePayerBase58: account,
              recentBlockhashBase58: built.recentBlockhash,
              memoText,
            }), {
              simulation: {
                ok: false,
                slotSuperseded: true,
                reason: "Mint snapshot superseded during transaction simulation",
              },
            });
          } else if (!built.simulation || built.simulation.err !== null) {
            return jsonRes(
              {
                ok: false,
                error: "Solana Mainnet simulation returned an error",
                simulation: built.simulation,
                ...confirmedActionRisk(audit),
              },
              503
            );
          }
          return jsonRes({
            ok: built.simulation.ok,
            network: built.network,
            caip2: built.caip2,
            mint,
            symbol: audit.token.symbol,
            score: audit.risk.score,
            grade: audit.risk.grade,
            verdict: audit.risk.verdict,
            evidenceSha256: audit.evidenceBundle.evidenceSha256,
            blinkActionUrl: `${origin}/api/actions/guard?mint=${encodeURIComponent(mint)}`,
            mainnetTransaction: built,
            ownershipDisclosure: OWNERSHIP_DISCLOSURE,
            attribution: COINGECKO_ATTRIBUTION,
          });
        });
      }

      // 4. Discovery & Remote MCP Server (/mcp & /.well-known/mcp/server-card.json)
      if (path === "/.well-known/mcp/server-card.json") {
        return jsonRes({
          name: "SolTail Guardian MCP Server",
          version: SERVICE_VERSION,
          protocolVersion: MCP_PROTOCOL_VERSION,
          failClosed: true,
          endpoint: `${origin}/mcp`,
          transport: "http-jsonrpc",
          description: "Fail-closed Solana long-tail token risk, owner-grouped non-LP holder concentration, swap guardrail, and wallet exposure intelligence grounded in CoinGecko Analyst+ On-Chain API and Solana Mainnet RPC.",
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          tools: MCP_TOOLS,
          attribution: COINGECKO_ATTRIBUTION,
        });
      }

      if (path === "/mcp") {
        if (request.method === "GET") {
          return jsonRes({
            server: "soltail-guardian-mcp",
            version: SERVICE_VERSION,
            protocolVersion: MCP_PROTOCOL_VERSION,
            failClosed: true,
            endpoint: `${origin}/mcp`,
            ownershipDisclosure: OWNERSHIP_DISCLOSURE,
            tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
            attribution: COINGECKO_ATTRIBUTION,
          });
        }
        if (request.method === "POST") {
          const body = await request.json().catch(() => null);
          if (!body || typeof body !== "object" || Array.isArray(body)) {
            return jsonRes({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON payload" } }, 400);
          }
          const rpcRes = await handleMcpJsonRpc(body, env, origin);
          const upstream = rpcRes.result?.structuredContent;
          if (rpcRes.result?.isError && upstream?.guardrail?.failClosed) {
            const headers = upstream.retryAfter != null ? { "Retry-After": String(upstream.retryAfter) } : {};
            return jsonRes(rpcRes, upstream.status, headers);
          }
          return jsonRes(rpcRes, 200);
        }
      }

      // 5. Core REST APIs
      if (path === "/api/benchmarks" && request.method === "GET") {
        const res = await getSolanaBenchmarks(env);
        return jsonRes({ ...res, attribution: COINGECKO_ATTRIBUTION });
      }

      if (path === "/api/scan" && request.method === "GET") {
        const mode = parseModeParam(url.searchParams.get("mode"));
        const limit = parseIntParam(url.searchParams.get("limit"), 6, 1, 10, "limit");
        return jsonRes(await executeScan(mode, limit, env));
      }

      if (path === "/api/triage" && request.method === "GET") {
        const mode = parseModeParam(url.searchParams.get("mode"));
        const limit = parseIntParam(url.searchParams.get("limit"), 5, 1, 8, "limit");
        const minScore = parseFloatParam(url.searchParams.get("minScore"), 65, 0, 100, "minScore");
        const minLiquidityUsd = parseFloatParam(url.searchParams.get("minLiquidityUsd"), 50000, 0, Infinity, "minLiquidityUsd");
        const maxTop10Pct = parseFloatParam(url.searchParams.get("maxTop10Pct"), 60, 0, 100, "maxTop10Pct");

        const scan = await executeScan(mode, limit, env);
        const triage = runAutonomousPolicyTriage(scan.items, {
          minScore,
          minLiquidityUsd,
          maxTop10Pct,
        });
        return jsonRes({
          checkedAt: scan.checkedAt,
          source: scan.source,
          mode,
          triage,
          items: scan.items,
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
        });
      }

      if (path.startsWith("/api/audit/") && request.method === "GET") {
        const mint = decodeURIComponent(path.slice("/api/audit/".length)).trim();
        if (!isValidSolanaAddress(mint)) {
          return jsonRes({ error: "Invalid Solana SPL mint address" }, 400);
        }
        return jsonRes(await executeTokenAudit(mint, env, origin));
      }

      if (path.startsWith("/api/forensics/") && request.method === "GET") {
        const mint = decodeURIComponent(path.slice("/api/forensics/".length)).trim();
        const poolAddress = url.searchParams.get("pool") || undefined;
        if (!isValidSolanaAddress(mint) || (poolAddress && !isValidSolanaAddress(poolAddress))) return jsonRes({ error: "Invalid Solana mint or pool address" }, 400);
        return jsonRes(await executePoolOrderflowForensics({ mint, poolAddress }, env));
      }

      if (path === "/api/simulate" && request.method === "GET") {
        const mint = (url.searchParams.get("mint") || DEFAULT_MINT).trim();
        if (!isValidSolanaAddress(mint)) {
          return jsonRes({ error: "Invalid Solana SPL mint address" }, 400);
        }
        const tradeUsd = parseFloatParam(url.searchParams.get("tradeUsd"), 1000, 0, 1e10, "tradeUsd", { strictMin: true });
        const maxSlip = parseFloatParam(url.searchParams.get("maxSlippagePct"), 2.0, 0, 50, "maxSlippagePct", { strictMin: true });
        const { audit, guardrail } = await executeSwapSimulation(
          mint, { tradeUsd, maxAllowedSlippagePct: maxSlip }, env, origin
        );
        return jsonRes({
          mint,
          symbol: audit.token.symbol,
          riskScore: audit.risk.score,
          riskGrade: guardrail.slotSuperseded === true && audit.risk.verdict !== "DANGER" ? "UNVERIFIED" : audit.risk.grade,
          verdict: guardrail.slotSuperseded === true ? guardrail.riskVerdict : audit.risk.verdict,
          failClosed: guardrail.failClosed,
          guardrail,
          evidenceBundle: audit.evidenceBundle,
          ownershipDisclosure: OWNERSHIP_DISCLOSURE,
          attribution: COINGECKO_ATTRIBUTION,
        });
      }

      if (path.startsWith("/api/wallet/") && request.method === "GET") {
        const wallet = decodeURIComponent(path.slice("/api/wallet/".length)).trim();
        if (!isValidSolanaAddress(wallet)) {
          return jsonRes({ error: "Invalid Solana wallet address" }, 400);
        }
        return jsonRes(await executeWalletExposure(wallet, env));
      }

      return jsonRes(
        {
          error: "Not found",
          endpoints: [
            "/",
            "/health",
            "/mcp",
            "/.well-known/mcp/server-card.json",
            "/actions.json",
            "/api/benchmarks",
            "/api/scan",
            "/api/triage",
            "/api/audit/:mint",
            "/api/forensics/:mint",
            "/api/batch-audit",
            "/api/token-intel",
            "/api/simulate",
            "/api/wallet/:address",
            "/api/actions/guard",
            "/api/actions/simulate",
          ],
        },
        404
      );
    } catch (err) {
      return errorResponse(err, path.startsWith("/api/actions/guard") ? SOLANA_ACTIONS_HEADERS : {});
    }
  },
};
