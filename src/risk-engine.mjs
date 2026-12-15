/**
 * Deterministic Fail-Closed Risk Scoring Engine, AMM Execution Guardrails,
 * Autonomous Policy Triage, and Cryptographic Evidence Hashing.
 * Combines CoinGecko On-Chain market telemetry with Solana Mainnet RPC mint & owner-grouped holder proofs.
 */

import { UpstreamError, finiteNonNegative, parseObservedNumber } from "./coingecko.mjs";
import { hasValidJupiterRoutePlan, hasValidOtherAmountThreshold, isValidContextSlot, MAX_QUOTE_SLOT_SKEW, parseJupiterPriceImpact, USDC_MINT } from "./jupiter.mjs";

export const OWNERSHIP_DISCLOSURE =
  "All safety scores, grades, verdicts, swap guardrails, and autonomous triage decisions are computed independently by SolTail Guardian, not CoinGecko fields.";

export function analyzePoolOrderflowForensics(tradeResult) {
  const unavailable = !tradeResult || tradeResult.status !== "AVAILABLE" || !Array.isArray(tradeResult.trades) || tradeResult.trades.length === 0;
  if (unavailable) return { forensicsStatus: "UNVERIFIED", verdict: "UNVERIFIED", failClosed: true, reason: tradeResult?.reason || "Trade tape is unavailable or empty", findings: [{ severity: "HIGH", code: "ORDERFLOW_UNVERIFIED", detail: tradeResult?.reason || "Trade tape is unavailable or empty" }], ownershipDisclosure: OWNERSHIP_DISCLOSURE };
  const trades = tradeResult.trades;
  const byTrader = new Map();
  let buyCount = 0, sellCount = 0, buyVolumeUsd = 0, sellVolumeUsd = 0;
  const numericOverflow = () => ({ forensicsStatus: "UNVERIFIED", verdict: "UNVERIFIED", failClosed: true, reason: "Observed trade volume overflowed finite arithmetic", findings: [{ severity: "HIGH", code: "ORDERFLOW_NUMERIC_OVERFLOW", detail: "Observed trade volume totals, trader volumes, or derived percentages exceeded finite numeric arithmetic." }], ownershipDisclosure: OWNERSHIP_DISCLOSURE });
  for (const trade of trades) {
    if (!trade || typeof trade.trader !== "string" || !["buy", "sell"].includes(trade.kind) || !Number.isFinite(trade.volumeUsd) || trade.volumeUsd <= 0) continue;
    const entry = byTrader.get(trade.trader) || { buy: 0, sell: 0, volume: 0 };
    entry[trade.kind]++; entry.volume += trade.volumeUsd; byTrader.set(trade.trader, entry);
    if (trade.kind === "buy") { buyCount++; buyVolumeUsd += trade.volumeUsd; } else { sellCount++; sellVolumeUsd += trade.volumeUsd; }
    if (!Number.isFinite(entry.volume) || !Number.isFinite(buyVolumeUsd) || !Number.isFinite(sellVolumeUsd)) return numericOverflow();
  }
  const totalVolumeUsd = buyVolumeUsd + sellVolumeUsd;
  const ranked = [...byTrader.entries()].sort((a, b) => b[1].volume - a[1].volume || a[0].localeCompare(b[0]));
  const twoWay = ranked.filter(([, v]) => v.buy > 0 && v.sell > 0);
  const flipVolume = twoWay.reduce((sum, [, v]) => sum + v.volume, 0);
  if (![totalVolumeUsd, flipVolume, ...[...byTrader.values()].map((v) => v.volume)].every(Number.isFinite)) return numericOverflow();
  const tradeCount = buyCount + sellCount;
  const pct = (n) => totalVolumeUsd ? Number((n / totalVolumeUsd * 100).toFixed(4)) : 0;
  const metrics = { tradeCount, uniqueTraders: byTrader.size, totalVolumeUsd, buyCount, sellCount, buyVolumeUsd, sellVolumeUsd, buyVolumePct: pct(buyVolumeUsd), topTraderAddress: ranked[0]?.[0] || null, topTraderVolumeSharePct: pct(ranked[0]?.[1].volume || 0), twoWayFlipTradersCount: twoWay.length, flipVolumeSharePct: pct(flipVolume) };
  if (![metrics.buyVolumePct, metrics.topTraderVolumeSharePct, metrics.flipVolumeSharePct].every(Number.isFinite)) return numericOverflow();
  const findings = [];
  if (tradeCount >= 10 && sellCount === 0) findings.push({ severity: "CRITICAL", code: "ONE_SIDED_BUY_TRAP", detail: "Observed sample contains buys only." });
  if (tradeCount >= 10 && buyCount === 0) findings.push({ severity: "CRITICAL", code: "ONE_SIDED_SELL_PRESSURE", detail: "Observed sample contains sells only." });
  if (tradeCount >= 10 && metrics.topTraderVolumeSharePct >= 45) findings.push({ severity: "HIGH", code: "WASH_TRADE_SINGLE_WALLET_DOMINANCE", detail: "One trader accounts for at least 45% of observed volume." });
  if (tradeCount >= 10 && metrics.flipVolumeSharePct >= 40) findings.push({ severity: "HIGH", code: "ROUND_TRIP_WASH_SIGNAL", detail: "Traders buying and selling within the sample account for at least 40% of volume." });
  if (tradeCount >= 10 && metrics.uniqueTraders <= 3) findings.push({ severity: "MEDIUM", code: "THIN_TRADER_DIVERSITY", detail: "Three or fewer unique traders appear in the sample." });
  if (tradeCount < 10) findings.push({ severity: "MEDIUM", code: "INSUFFICIENT_TRADE_SAMPLE", detail: "At least 10 valid observed trades are required." });
  const high = findings.some((f) => f.severity === "HIGH" || f.severity === "CRITICAL");
  const low = tradeCount < 10;
  return { ...metrics, tradeDataSource: "coingecko-onchain-trade-tape", rpcSettlementVerified: false, tradeDataNote: "CoinGecko OnChain indexed trade tape validated for Solana Base58 signature/address format; rows are not individually re-queried via getTransaction.", forensicsStatus: low ? "LOW_SAMPLE" : "AVAILABLE", verdict: low ? "UNVERIFIED" : high ? "MANIPULATION_RISK" : findings.length ? "CAUTION" : "CLEAN", failClosed: low, findings, ownershipDisclosure: OWNERSHIP_DISCLOSURE };
}

export const AUDITED_TOKEN2022_EXTENSIONS = Object.freeze([
  "pausableConfig", "pausable", "nonTransferable", "permanentDelegate",
  "defaultAccountState", "transferHook", "transferFeeConfig", "metadataPointer", "tokenMetadata",
  "groupPointer", "tokenGroup", "groupMemberPointer", "tokenGroupMember",
]);
const AUDITED_TOKEN2022_EXTENSION_SET = new Set(AUDITED_TOKEN2022_EXTENSIONS);

export function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return `[${Array.from(value, (item) => canonicalizeJson(item) ?? "null").join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const entries = [];
    for (const key of Object.keys(value).sort()) {
      const serialized = canonicalizeJson(value[key]);
      if (serialized !== undefined) entries.push(`${JSON.stringify(key)}:${serialized}`);
    }
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value);
}

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input ?? ""));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function resolveReserveUsd(pool) {
  return finiteNonNegative(pool?.reserveUsd);
}

/**
 * Deterministic fail-closed risk scoring.
 * Never awards SAFE, Grade A+/A/B/C, or positive safe trade sizing when on-chain mint status,
 * owner-grouped holder concentration, or CoinGecko liquidity reserve is unverified.
 */
export function scoreTokenRisk({
  pool = null, token = null, onchain = null, holdersChart7d = null,
  holderChartStatus = holdersChart7d?.holderChartStatus ?? holdersChart7d?.status,
  holderChartError = holdersChart7d?.holderChartError ?? holdersChart7d?.reason,
} = {}) {
  let rawScore = 100;
  const findings = [];
  const unverifiedReasons = [];

  const reserveUsd = resolveReserveUsd(pool);
  const liquidityVerified = reserveUsd !== null;
  const vol24hUsd = finiteNonNegative(pool?.volumeUsd?.h24) ?? finiteNonNegative(token?.volume24hUsd);
  const fdvUsd = finiteNonNegative(pool?.fdvUsd) ?? finiteNonNegative(token?.fdvUsd);
  const change24h = parseObservedNumber(pool?.priceChange?.h24);
  const change1h = parseObservedNumber(pool?.priceChange?.h1);
  const buys24h = finiteNonNegative(pool?.txns?.h24Buys);
  const sells24h = finiteNonNegative(pool?.txns?.h24Sells);
  const totalTx24h = buys24h !== null && sells24h !== null ? buys24h + sells24h : null;

  const onchainVerified = Boolean(onchain?.found === true && onchain?.isMintAccount !== false);
  const effectiveTop10Pct = finiteNonNegative(onchain?.nonLpTop10OwnersPct) ?? finiteNonNegative(onchain?.top10HoldersPct);
  const effectiveTop1Pct = finiteNonNegative(onchain?.nonLpTop1OwnerPct) ?? finiteNonNegative(onchain?.top1HolderPct);
  const holderCheckStatus = onchain?.holderCheckStatus || "UNAVAILABLE";
  const holderVerified = Boolean(
    onchainVerified && holderCheckStatus === "VERIFIED" && !onchain.holderSampleTruncated && effectiveTop10Pct !== null
  );

  const holderSampleTruncated = onchain?.holderSampleTruncated === true;
  let criticalConfirmedDanger = false;
  const extensionNames = Array.isArray(onchain?.extensions)
    ? onchain.extensions.map((extension) => typeof extension === "string" ? extension.trim() : "")
    : [];
  const unsupportedToken2022Extensions = extensionNames.filter((extension) => !AUDITED_TOKEN2022_EXTENSION_SET.has(extension));
  const hasTransferFeeConfig = extensionNames.includes("transferFeeConfig");
  const transferFeeBps = onchain?.transferFeeBps;
  const transferFeeVerified = Number.isInteger(transferFeeBps) && transferFeeBps >= 0 && transferFeeBps <= 10_000;
  const token2022ExtensionsUnverified = (hasTransferFeeConfig && !transferFeeVerified) || (onchain?.isToken2022 === true &&
    (onchain.extensionsVerified === false || (onchain.extensionsVerified !== true && !Array.isArray(onchain.extensions)) ||
      unsupportedToken2022Extensions.length > 0));

  // 1. Solana Mainnet On-Chain Mint & Holder Verification (highest weight, strictly fail-closed)
  if (onchainVerified) {
    if (token2022ExtensionsUnverified) {
      const reason = onchain.extensionsError || (unsupportedToken2022Extensions.length > 0
        ? `Unsupported or unverified Token-2022 extension(s): ${[...new Set(unsupportedToken2022Extensions)].join(", ")}`
        : "Token-2022 extensions could not be verified from parsed mint data.");
      unverifiedReasons.push(`Token-2022 extensions unverified: ${reason}`);
      findings.push({ severity: "HIGH", code: "TOKEN2022_EXTENSIONS_UNVERIFIED", detail: `Fail-closed: ${reason}` });
    }
    if (onchain.mintPaused === true) {
      rawScore -= 70;
      criticalConfirmedDanger = true;
      findings.push({
        severity: "CRITICAL",
        code: "TOKEN_2022_PAUSED",
        detail: "The Token-2022 mint is paused on Solana Mainnet. Transfers are blocked.",
      });
    }

    if (onchain.nonTransferable === true) {
      rawScore -= 70;
      criticalConfirmedDanger = true;
      findings.push({
        severity: "CRITICAL",
        code: "TOKEN_2022_NON_TRANSFERABLE",
        detail: "The Token-2022 mint has the NonTransferable extension. Transfers are blocked.",
      });
    }

    if (!onchain.mintAuthorityRevoked) {
      rawScore -= 28;
      findings.push({
        severity: "CRITICAL",
        code: "ACTIVE_MINT_AUTHORITY",
        detail: `Mint authority is active (${onchain.mintAuthority}) — issuer can mint unlimited supply.`,
      });
    } else {
      findings.push({
        severity: "PASS",
        code: "MINT_REVOKED",
        detail: "SPL Mint authority is permanently revoked on Solana Mainnet.",
      });
    }

    if (!onchain.freezeAuthorityRevoked) {
      rawScore -= 22;
      findings.push({
        severity: "HIGH",
        code: "ACTIVE_FREEZE_AUTHORITY",
        detail: `Freeze authority is active (${onchain.freezeAuthority}) — holder accounts can be frozen.`,
      });
    } else {
      findings.push({
        severity: "PASS",
        code: "FREEZE_REVOKED",
        detail: "SPL Freeze authority is permanently revoked.",
      });
    }

    if (!onchain.mintAuthorityRevoked && !onchain.freezeAuthorityRevoked) {
      criticalConfirmedDanger = true;
    }

    if (onchain.extensions?.includes("permanentDelegate")) {
      rawScore -= 25;
      criticalConfirmedDanger = true;
      findings.push({
        severity: "CRITICAL",
        code: "TOKEN2022_PERMANENT_DELEGATE",
        detail: "Token-2022 Permanent Delegate extension detected — delegate can transfer/burn tokens from any holder.",
      });
    }

    if (onchain.defaultAccountStateFrozen) {
      rawScore -= 18;
      findings.push({
        severity: "HIGH",
        code: "TOKEN2022_DEFAULT_FROZEN",
        detail: "Token-2022 DefaultAccountState is frozen — new holder accounts require issuer thaw to move funds.",
      });
    }

    if (onchain.extensions?.includes("transferHook")) {
      rawScore -= 10;
      findings.push({
        severity: "MEDIUM",
        code: "TOKEN2022_TRANSFER_HOOK",
        detail: "Token-2022 TransferHook program attached — external program executes on every transfer.",
      });
    }

    if (hasTransferFeeConfig && transferFeeVerified) {
      const detail = `Transfer fee of ${(transferFeeBps / 100).toFixed(2)}%`;
      if (transferFeeBps >= 1_000) {
        rawScore -= 30;
        criticalConfirmedDanger = true;
        findings.push({ severity: "CRITICAL", code: "TOKEN2022_HIGH_TRANSFER_FEE", detail });
      } else if (transferFeeBps > 0) {
        rawScore -= 8;
        findings.push({ severity: "MEDIUM", code: "TOKEN2022_TRANSFER_FEE", detail });
      } else {
        findings.push({ severity: "PASS", code: "TOKEN2022_ZERO_TRANSFER_FEE", detail });
      }
    }

    if (holderCheckStatus === "NO_SUPPLY") {
      rawScore -= 40;
      criticalConfirmedDanger = true;
      findings.push({
        severity: "CRITICAL",
        code: "ZERO_TOKEN_SUPPLY",
        detail: "On-chain SPL mint reports zero total supply.",
      });
    } else if (holderVerified) {
      const concentration = `${effectiveTop10Pct}%${onchain.nonLpTop10OwnersPctIsLowerBound ? " (sampled lower bound)" : ""}`;
      const lpNote = Number(onchain.lpVaultSupplyPct) > 0
        ? ` (after excluding ${onchain.lpVaultSupplyPct}% in ${onchain.lpVaultProofs?.length || 0} on-chain verified DEX LP vault(s); raw Top-10 accounts = ${onchain.rawTop10AccountsPct}%)`
        : "";
      if (effectiveTop10Pct >= 70) {
        rawScore -= 22;
        findings.push({
          severity: "HIGH",
          code: "EXTREME_WHALE_CONCENTRATION",
          detail: `Top 10 non-LP owners hold ${concentration} of total supply (Top 1 non-LP owner: ${effectiveTop1Pct ?? 0}%)${lpNote}.`,
        });
      } else if (effectiveTop10Pct >= 45) {
        rawScore -= 10;
        findings.push({
          severity: "MEDIUM",
          code: "MODERATE_WHALE_CONCENTRATION",
          detail: `Top 10 non-LP owners hold ${concentration} of total supply${lpNote}.`,
        });
      } else {
        findings.push({
          severity: "PASS",
          code: "HEALTHY_HOLDER_SPREAD",
          detail: `Top 10 non-LP owners hold ${concentration} of total supply${lpNote}.`,
        });
      }
    } else if (!holderSampleTruncated) {
      const reason = onchain?.holderCheckError || "Owner-grouped holder concentration check unavailable from Solana RPC.";
      unverifiedReasons.push(`Holder concentration unverified: ${reason}`);
      findings.push({
        severity: "HIGH",
        code: "HOLDER_CONCENTRATION_UNVERIFIED",
        detail: `Fail-closed: ${reason}`,
      });
    }
    const staleObservedPct = onchain.staleWhaleTop10Pct ?? onchain.staleExtremeWhaleTop10Pct;
    if (!holderVerified && !holderSampleTruncated && Number.isFinite(staleObservedPct) && staleObservedPct >= 45) {
      const extreme = staleObservedPct >= 70;
      rawScore -= extreme ? 22 : 10;
      findings.push({
        severity: extreme ? "HIGH" : "MEDIUM",
        code: extreme ? "EXTREME_WHALE_CONCENTRATION" : "MODERATE_WHALE_CONCENTRATION",
        detail: `Top 10 non-LP owners held ${staleObservedPct}% of total supply at superseded holder snapshot slot ${onchain.holderSnapshotSlot}.`,
      });
    }
  } else {
    const reason = onchain?.error || "On-chain SPL mint inspection unavailable from Solana RPC.";
    unverifiedReasons.push(`On-chain mint unverified: ${reason}`);
    findings.push({
      severity: "HIGH",
      code: "ONCHAIN_RPC_UNVERIFIED",
      detail: `Fail-closed: ${reason}`,
    });
  }

  // 2. CoinGecko On-Chain Liquidity Depth & Market Structure
  if (!liquidityVerified) {
    const reason = "CoinGecko On-Chain pool liquidity reserve is unavailable or missing.";
    unverifiedReasons.push(reason);
    findings.push({
      severity: "HIGH",
      code: "LIQUIDITY_UNVERIFIED",
      detail: `Fail-closed: ${reason}`,
    });
  } else if (reserveUsd < 10_000) {
    rawScore -= 28;
    criticalConfirmedDanger = true;
    findings.push({
      severity: "CRITICAL",
      code: "CRITICAL_THIN_LIQUIDITY",
      detail: `Pool liquidity is only $${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })} — extreme rug/slippage hazard.`,
    });
  } else if (reserveUsd < 50_000) {
    rawScore -= 16;
    findings.push({
      severity: "HIGH",
      code: "THIN_LIQUIDITY",
      detail: `Pool liquidity ($${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })}) is thin for trades above $500.`,
    });
  } else if (reserveUsd < 250_000) {
    rawScore -= 6;
    findings.push({
      severity: "MEDIUM",
      code: "MID_LIQUIDITY",
      detail: `Pool liquidity is $${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })} (moderate depth).`,
    });
  } else {
    findings.push({
      severity: "PASS",
      code: "DEEP_LIQUIDITY",
      detail: `Healthy CoinGecko pool reserve: $${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })}.`,
    });
  }

  // 3. FDV-to-Liquidity Ratio & Orderflow Heuristics (strictly on observed metrics)
  if (fdvUsd !== null && fdvUsd > 0 && liquidityVerified && reserveUsd > 0) {
    const fdvLiqRatio = fdvUsd / reserveUsd;
    if (fdvLiqRatio > 150) {
      rawScore -= 12;
      findings.push({
        severity: "HIGH",
        code: "FDV_LIQUIDITY_MISMATCH",
        detail: `FDV ($${Math.round(fdvUsd).toLocaleString("en-US")}) is ${fdvLiqRatio.toFixed(0)}x pool reserve — high exit-liquidity risk.`,
      });
    }
  }

  if (totalTx24h !== null && totalTx24h >= 20 && sells24h === 0) {
    rawScore -= 30;
    criticalConfirmedDanger = true;
    findings.push({
      severity: "CRITICAL",
      code: "ZERO_SELL_HONEYPOT_SIGNAL",
      detail: `${buys24h} buys and 0 sells in 24h — strong honeypot / sell-lock warning.`,
    });
  } else if (vol24hUsd !== null && vol24hUsd > 0 && liquidityVerified && reserveUsd > 0 && vol24hUsd / reserveUsd > 40) {
    rawScore -= 8;
    findings.push({
      severity: "MEDIUM",
      code: "ELEVATED_TURNOVER_VOLATILITY",
      detail: `24h volume/liquidity ratio is ${(vol24hUsd / reserveUsd).toFixed(1)}x — elevated churn or bot activity.`,
    });
  }

  if ((change1h !== null && Math.abs(change1h) >= 45) || (change24h !== null && Math.abs(change24h) >= 200)) {
    rawScore -= 8;
    findings.push({
      severity: "MEDIUM",
      code: "EXTREME_PRICE_VOLATILITY",
      detail: `Sharp move detected (1h: ${change1h !== null ? `${change1h.toFixed(1)}%` : "n/a"}, 24h: ${change24h !== null ? `${change24h.toFixed(1)}%` : "n/a"}).`,
    });
  }

  // 4. Pool Age check (brand-new pools < 24h carry launch risk)
  if (pool?.poolCreatedAt) {
    const ageHours = (Date.now() - Date.parse(pool.poolCreatedAt)) / 3_600_000;
    if (Number.isFinite(ageHours) && ageHours >= 0 && ageHours < 24) {
      rawScore -= 10;
      findings.push({
        severity: "MEDIUM",
        code: "FRESH_LAUNCH_POOL",
        detail: `Pool created only ${ageHours.toFixed(1)} hours ago — early launch volatility risk.`,
      });
    }
  }

  // 5. Optional CoinGecko Analyst+ 7D Holder Trend Warning
  if (holderChartStatus === "UNAVAILABLE") {
    const reason = holderChartError || "CoinGecko historical holder telemetry is unavailable.";
    unverifiedReasons.push(reason);
    findings.push({ severity: "HIGH", code: "HOLDER_CHART_UNVERIFIED", detail: reason });
  } else if (holdersChart7d?.status === "AVAILABLE" && typeof holdersChart7d.deltaPct === "number" && holdersChart7d.deltaPct <= -25) {
    rawScore -= 8;
    findings.push({
      severity: "MEDIUM",
      code: "HOLDER_EXODUS_7D",
      detail: `CoinGecko 7D holders chart dropped ${holdersChart7d.deltaPct}% (${holdersChart7d.startCount} -> ${holdersChart7d.latestCount}).`,
    });
  }

  const clampedRaw = Math.max(0, Math.min(100, Math.round(rawScore)));
  const confirmedDanger = criticalConfirmedDanger || (liquidityVerified && clampedRaw < 45);
  if (holderSampleTruncated && !confirmedDanger) {
    const detail = `Solana RPC top-20 sample verifies a non-LP top-10 owner lower bound of ${effectiveTop10Pct}% and an upper bound of ${onchain.maxPossibleNonLpTop10Pct}% of supply.`;
    unverifiedReasons.push(detail);
    findings.push({ severity: "HIGH", code: "HOLDER_TOP20_SAMPLE_INCOMPLETE", detail });
  }
  const failClosed = holderSampleTruncated || unverifiedReasons.length > 0;
  let score;
  let verdict;
  let grade;
  let verificationStatus;

  if (confirmedDanger) {
    score = Math.min(clampedRaw, 44);
    verdict = "DANGER";
    grade = score < 40 ? "F" : "D";
    verificationStatus = failClosed ? "PARTIAL_CONFIRMED_DANGER" : "VERIFIED";
  } else if (failClosed) {
    // Strictly fail closed: NEVER allow SAFE, Grade A/B/C, or score >= 65 when critical checks failed!
    score = Math.min(clampedRaw, 64);
    verdict = "UNKNOWN";
    grade = "UNVERIFIED";
    verificationStatus = "INCOMPLETE";
  } else {
    score = clampedRaw;
    verdict = score >= 75 ? "SAFE" : score >= 45 ? "CAUTION" : "DANGER";
    grade = score >= 90 ? "A+" : score >= 80 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
    verificationStatus = "VERIFIED";
  }

  // Conservative 1% max-slippage sizing rule on constant-product AMM: trade <= 0.5% of total pool USD reserve
  // Zero safe sizing for unsafe, unverified, or default-frozen mints with a verified CPMM reserve.
  const maxSafeTradeUsd = !isConstantProductPool(pool) || !liquidityVerified
    ? null
    : (verdict === "DANGER" || verdict === "UNKNOWN" || failClosed || onchain?.defaultAccountStateFrozen === true)
      ? 0
      : Number(Math.max(0, reserveUsd * 0.005).toFixed(2));

  return {
    score,
    grade,
    verdict,
    confirmedDanger,
    failClosed,
    verificationStatus,
    unverifiedReasons,
    liquidityVerified,
    maxSafeTradeUsd,
    findings,
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
  };
}

const CONSTANT_PRODUCT_DEXES = new Set(["raydium-amm", "raydium-amm-v4", "raydium-cpmm", "pumpswap", "meteora-damm"]);
const CONSTANT_PRODUCT_TYPES = new Set(["constant-product", "constantproduct", "cpmm", "amm-v4"]);
const CONCENTRATED_POOL = /\b(?:clmm|dlmm|whirlpools?|concentrated[\s-]*liquidity)\b/;

export function isConstantProductPool(pool) {
  if (!pool) return false;
  const dex = String(pool.dexId ?? pool.dex ?? "").trim().toLowerCase().replace(/_/g, "-");
  const name = String(pool.name ?? "").toLowerCase().replace(/_/g, "-");
  const type = String(pool.poolType ?? "").trim().toLowerCase().replace(/[\s_]+/g, "-");
  if (["orca", "meteora"].includes(dex) || [dex, name, type].some((label) => CONCENTRATED_POOL.test(label))) {
    return false;
  }
  return type ? CONSTANT_PRODUCT_TYPES.has(type) : CONSTANT_PRODUCT_DEXES.has(dex);
}

const DEFAULT_FROZEN_RATIONALE = "Fail-closed REQUIRE_MANUAL_REVIEW: Token-2022 DefaultAccountState is frozen — new destination token accounts cannot receive swaps until thawed by the issuer.";
const ATOMIC_USDC_USD = 0.000001;
const SUB_ATOMIC_TRADE_RATIONALE = "Trade size must be at least 1 atomic USDC ($0.000001).";
const SUB_ATOMIC_SPLIT_RATIONALE = "Trade size cannot be split into executable >= 1 atomic USDC ($0.000001) slices to satisfy the slippage limit.";

export function floorUsdcAtomic(trade) {
  const atomic = Math.floor(trade * 1_000_000 + 1e-12);
  return atomic / 1_000_000 > trade ? atomic - 1 : atomic;
}

function roundChunkUsd(trade, chunks) {
  if (chunks === 0) return 0;
  if (chunks === 1) return trade;
  const raw = trade / chunks;
  const scale = raw >= 0.01 ? 100 : 1_000_000;
  const floored = Math.floor(raw * scale + 1e-12) / scale;
  return Math.min(floored, raw);
}

/**
 * Execution guardrail using constant-product math or a validated Jupiter route quote.
 * Fail-closed on DANGER, UNKNOWN / unverified risk, or missing/zero reserve.
 */
export function simulateSwapGuardrail({
  tradeUsd,
  audit,
  maxAllowedSlippagePct = 2.0,
  jupiterQuote = null,
} = {}) {
  const trade = parseObservedNumber(tradeUsd);
  const maxSlip = parseObservedNumber(maxAllowedSlippagePct);
  const pool = audit?.primaryPool;
  const primaryPoolAddress = pool?.address ?? pool?.poolAddress;
  const reserve = resolveReserveUsd(pool);
  const { score: riskScore = null, verdict = null, failClosed = false, findings } = audit?.risk ?? {};
  const blockedMint = audit?.onchain?.mintPaused === true || audit?.onchain?.nonTransferable === true
    || findings?.some(({ code }) => code === "TOKEN_2022_PAUSED" || code === "TOKEN_2022_NON_TRANSFERABLE");
  const defaultFrozen = audit?.onchain?.defaultAccountStateFrozen === true
    || findings?.some(({ code }) => code === "TOKEN2022_DEFAULT_FROZEN");
  const riskVerdict = blockedMint ? "DANGER" : verdict;
  const chart = audit?.holdersChart7d;
  const holderChartUnavailable = (audit?.holderChartStatus ?? chart?.holderChartStatus ?? chart?.status) === "UNAVAILABLE";
  const holderChartError = audit?.holderChartError ?? chart?.holderChartError ?? chart?.reason;

  if (trade === null || trade <= 0) {
    return { recommendedAction: "INVALID", error: "tradeUsd must be a positive finite number" };
  }
  if (maxSlip === null || maxSlip <= 0 || maxSlip > 50) {
    return { recommendedAction: "INVALID", error: "maxAllowedSlippagePct must be between 0 and 50" };
  }

  const tradeAtomic = floorUsdcAtomic(trade);
  const expectedInAmount = String(tradeAtomic);
  const maxSlipBps = Math.floor(maxSlip * 100);
  const fractionalImpact = parseJupiterPriceImpact(jupiterQuote?.priceImpactPct);
  const impactPct = fractionalImpact === null ? NaN : fractionalImpact * 100;
  const quotedSlippageBps = jupiterQuote?.slippageBps;
  const auditSlot = audit?.onchain?.slot;
  const routePlan = Array.isArray(jupiterQuote?.routePlan) ? jupiterQuote.routePlan : [];
  const quoteRouteLabels = Array.isArray(jupiterQuote?.routeLabels)
    ? jupiterQuote.routeLabels.filter((label) => typeof label === "string" && label.trim()) : [];
  const constantProduct = isConstantProductPool(pool);
  if (primaryPoolAddress && !constantProduct && trade >= ATOMIC_USDC_USD && maxSlipBps >= 1
    && jupiterQuote?.inputMint === USDC_MINT && audit?.token?.mint && jupiterQuote.outputMint === audit.token.mint
    && jupiterQuote.inAmount === expectedInAmount
    && hasValidJupiterRoutePlan(jupiterQuote.routePlan, USDC_MINT, audit.token.mint, expectedInAmount, jupiterQuote.outAmount)
    && hasValidOtherAmountThreshold(jupiterQuote.outAmount, quotedSlippageBps, jupiterQuote.otherAmountThreshold)
    && isValidContextSlot(jupiterQuote.contextSlot)
    && isValidContextSlot(auditSlot)
    && Math.abs(jupiterQuote.contextSlot - auditSlot) <= MAX_QUOTE_SLOT_SKEW
    && (jupiterQuote.swapMode === undefined || jupiterQuote.swapMode === "ExactIn")
    && typeof jupiterQuote.priceImpactPct === "string"
    && Number.isFinite(impactPct) && impactPct >= 0
    && quotedSlippageBps <= maxSlipBps
    && BigInt(jupiterQuote.otherAmountThreshold) * 10_000n >= BigInt(jupiterQuote.outAmount) * BigInt(10_000 - maxSlipBps)) {
    const priceImpactPct = Number(impactPct.toFixed(4));
    const routeLabels = [...new Set([...quoteRouteLabels, ...routePlan.map((hop) => hop?.swapInfo?.label)]
      .filter((label) => typeof label === "string" && label.trim()))];
    const quotedSlippageTolerancePct = Number((quotedSlippageBps / 100).toFixed(4));
    const quoteRationale = `Jupiter route price impact ${priceImpactPct}%. Jupiter quote max slippage tolerance ${quotedSlippageBps} bps.`;
    let recommendedAction = "EXECUTE";
    let suggestedChunks = 1;
    let closed = false;
    let rationale = `The price impact is within the ${maxSlip}% limit.`;
    if (riskVerdict === "DANGER") {
      recommendedAction = "ABORT";
      suggestedChunks = 0;
      closed = true;
      rationale = "Fail-closed ABORT: the token risk verdict is DANGER.";
    } else if (defaultFrozen || !["SAFE", "CAUTION"].includes(riskVerdict) || failClosed === true || !Number.isFinite(riskScore)
      || holderChartUnavailable || reserve === null) {
      recommendedAction = "REQUIRE_MANUAL_REVIEW";
      suggestedChunks = 0;
      closed = true;
      rationale = defaultFrozen ? DEFAULT_FROZEN_RATIONALE
        : holderChartError || "Fail-closed REQUIRE_MANUAL_REVIEW: required token safety evidence could not be verified.";
    } else if (impactPct > maxSlip) {
      if (impactPct >= 15) {
        recommendedAction = "ABORT";
        suggestedChunks = 0;
        rationale = "The price impact exceeds the limit and reaches the 15% abort threshold.";
      } else {
        suggestedChunks = Math.max(2, Math.min(20, Math.ceil(impactPct / maxSlip)));
        if (roundChunkUsd(trade, suggestedChunks) < ATOMIC_USDC_USD) {
          recommendedAction = "REQUIRE_MANUAL_REVIEW";
          suggestedChunks = 0;
          closed = true;
          rationale = SUB_ATOMIC_SPLIT_RATIONALE;
        } else {
          recommendedAction = "SPLIT_ORDERS";
          rationale = `The price impact exceeds the ${maxSlip}% limit. Requote each slice before execution.`;
        }
      }
    }
    return {
      tradeUsd: trade,
      reserveUsd: reserve === null ? null : Number(reserve.toFixed(2)),
      primaryPoolAddress,
      slippageModel: "JUPITER_EXECUTABLE_QUOTE",
      jupiterQuote: {
        inputMint: jupiterQuote.inputMint,
        outputMint: jupiterQuote.outputMint,
        inAmount: jupiterQuote.inAmount,
        outAmount: jupiterQuote.outAmount,
        priceImpactBps: Number((impactPct * 100).toFixed(2)),
        routeLabels,
        contextSlot: jupiterQuote.contextSlot,
      },
      estimatedPriceImpactPct: priceImpactPct,
      quotedSlippageTolerancePct,
      quotedSlippageBps,
      priceImpactPct,
      estimatedSlippagePct: priceImpactPct,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict,
      failClosed: closed,
      recommendedAction,
      suggestedChunkUsd: suggestedChunks === 1 ? tradeAtomic / 1_000_000 : roundChunkUsd(trade, suggestedChunks),
      suggestedChunks,
      rationale: `${quoteRationale} ${rationale}`,
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  if (!primaryPoolAddress || reserve === null) {
    return {
      tradeUsd: trade,
      reserveUsd: null,
      primaryPoolAddress: null,
      ...(primaryPoolAddress && !constantProduct ? { slippageModel: "CONCENTRATED_LIQUIDITY_UNVERIFIED" } : {}),
      estimatedPriceImpactPct: null,
      priceImpactPct: null,
      estimatedSlippagePct: null,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict: riskVerdict === "DANGER" ? "DANGER" : "UNKNOWN",
      failClosed: true,
      recommendedAction: riskVerdict === "DANGER" ? "ABORT" : "REQUIRE_MANUAL_REVIEW",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: defaultFrozen && riskVerdict !== "DANGER" ? DEFAULT_FROZEN_RATIONALE
        : "Fail-closed: a primary pool address and liquidity reserve must be verified.",
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  if (!constantProduct) {
    const rationale = "Fail-closed: the pool model is not verified as constant-product. Aggregate CLMM/DLMM TVL cannot bound slippage at the current tick or bin, where active liquidity could be zero.";
    return {
      tradeUsd: trade,
      reserveUsd: Number(reserve.toFixed(2)),
      primaryPoolAddress,
      slippageModel: "CONCENTRATED_LIQUIDITY_UNVERIFIED",
      estimatedPriceImpactPct: null,
      priceImpactPct: null,
      estimatedSlippagePct: null,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict,
      failClosed: true,
      recommendedAction: riskVerdict === "DANGER" ? "ABORT" : "REQUIRE_MANUAL_REVIEW",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: defaultFrozen && riskVerdict !== "DANGER" ? DEFAULT_FROZEN_RATIONALE
        : riskVerdict !== "DANGER" && trade < ATOMIC_USDC_USD ? SUB_ATOMIC_TRADE_RATIONALE
          : holderChartUnavailable && holderChartError ? `${rationale} ${holderChartError}` : rationale,
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  if (reserve <= 0) {
    return {
      tradeUsd: trade,
      reserveUsd: reserve,
      estimatedPriceImpactPct: null,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict,
      failClosed: true,
      recommendedAction: "ABORT",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: "Fail-closed ABORT: CoinGecko On-Chain liquidity reserve is missing or zero.",
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  const oneSideUsd = reserve / 2;
  const rawPriceImpactPct = (trade / (oneSideUsd + trade)) * 100;
  const priceImpactPct = Number(rawPriceImpactPct.toFixed(2));
  const rawSafePerChunkUsd = oneSideUsd * (maxSlip / 100);
  const safePerChunkUsd = rawSafePerChunkUsd >= 0.01 ? Number(rawSafePerChunkUsd.toFixed(2)) : rawSafePerChunkUsd;
  let suggestedChunks = safePerChunkUsd > 0 ? Math.max(1, Math.ceil(trade / safePerChunkUsd)) : 0;
  if (suggestedChunks > 0 && rawPriceImpactPct > maxSlip) {
    const chunkUsd = roundChunkUsd(trade, suggestedChunks);
    if ((chunkUsd / (oneSideUsd + chunkUsd)) * 100 > maxSlip) {
      suggestedChunks = Math.max(suggestedChunks, Math.ceil(trade / rawSafePerChunkUsd));
    }
  }

  const riskScoreInvalid = riskScore != null && !Number.isFinite(riskScore);
  if (riskVerdict === "DANGER" || (!holderChartUnavailable && Number.isFinite(riskScore) && riskScore < 45)) {
    return {
      tradeUsd: trade,
      reserveUsd: Number(reserve.toFixed(2)),
      estimatedPriceImpactPct: priceImpactPct,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict: riskVerdict || "DANGER",
      failClosed: Boolean(failClosed || holderChartUnavailable || blockedMint),
      recommendedAction: "ABORT",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: blockedMint
        ? "Fail-closed ABORT: an on-chain Token-2022 mint restriction blocks transfers."
        : `Blocked by Safety Guardrail: token verdict is DANGER (${riskScore}/100). Resolve critical mint/freeze/liquidity risks before executing.`,
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  const riskMissing = riskScore == null && riskVerdict == null;
  if (defaultFrozen || riskMissing || riskScoreInvalid || riskVerdict === "UNKNOWN" || failClosed === true || holderChartUnavailable) {
    return {
      tradeUsd: trade,
      reserveUsd: Number(reserve.toFixed(2)),
      estimatedPriceImpactPct: priceImpactPct,
      maxAllowedSlippagePct: maxSlip,
      riskScore,
      riskVerdict: defaultFrozen ? riskVerdict ?? "UNKNOWN" : "UNKNOWN",
      failClosed: true,
      recommendedAction: "REQUIRE_MANUAL_REVIEW",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: defaultFrozen ? DEFAULT_FROZEN_RATIONALE
        : riskMissing || riskScoreInvalid
          ? "Fail-closed REQUIRE_MANUAL_REVIEW: a risk score or verdict is required, and any supplied risk score must be finite."
          : holderChartError || "Fail-closed REQUIRE_MANUAL_REVIEW: required token safety evidence could not be verified.",
      ownershipDisclosure: OWNERSHIP_DISCLOSURE,
    };
  }

  let recommendedAction = "EXECUTE";
  let suggestedChunkUsd = roundChunkUsd(trade, suggestedChunks);
  let rationale = `Estimated AMM price impact (${priceImpactPct}%) is within your ${maxSlip}% guardrail and verified token risk score (${riskScore}/100) is acceptable.`;

  if (rawPriceImpactPct > maxSlip * 4 || reserve < 10_000) {
    recommendedAction = "ABORT";
    suggestedChunks = 0;
    suggestedChunkUsd = 0;
    rationale = `Severe slippage (${priceImpactPct}%) against $${Math.round(reserve).toLocaleString("en-US")} pool depth exceeds safe execution bounds.`;
  } else if (suggestedChunkUsd < ATOMIC_USDC_USD) {
    recommendedAction = "REQUIRE_MANUAL_REVIEW";
    suggestedChunks = 0;
    suggestedChunkUsd = 0;
    rationale = rawPriceImpactPct > maxSlip ? SUB_ATOMIC_SPLIT_RATIONALE : SUB_ATOMIC_TRADE_RATIONALE;
  } else if (rawPriceImpactPct > maxSlip) {
    recommendedAction = "SPLIT_ORDERS";
    rationale = `Single-shot impact exceeds the ${maxSlip}% limit. Split into ${suggestedChunks} TWAP slices of ~$${suggestedChunkUsd} USD.`;
  }

  return {
    tradeUsd: trade,
    reserveUsd: Number(reserve.toFixed(2)),
    estimatedPriceImpactPct: priceImpactPct,
    maxAllowedSlippagePct: maxSlip,
    riskScore,
    riskVerdict: riskVerdict || (riskScore >= 75 ? "SAFE" : "CAUTION"),
    failClosed: recommendedAction === "REQUIRE_MANUAL_REVIEW",
    recommendedAction,
    suggestedChunkUsd,
    suggestedChunks,
    rationale,
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
  };
}

/**
 * Autonomous Agent Policy Triage: evaluates audited pools against strict fail-closed constraints
 * and deterministically categorizes each token into PASS, WATCH, REVIEW, or REJECT with full evidence refs.
 */
export function validateTriagePolicy({
  minScore = 70,
  minLiquidityUsd = 50_000,
  maxTop10Pct = 60,
  requireRevokedAuthorities = true,
} = {}) {
  for (const [name, value, max] of [
    ["minScore", minScore, 100],
    ["minLiquidityUsd", minLiquidityUsd, Infinity],
    ["maxTop10Pct", maxTop10Pct, 100],
  ]) {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > max) {
      throw new UpstreamError(`Invalid ${name}: expected a finite number ${max === Infinity ? ">= 0" : "in [0, 100]"}`, {
        status: 400, code: "INVALID_PARAM",
      });
    }
  }
  if (typeof requireRevokedAuthorities !== "boolean") {
    throw new UpstreamError("Invalid requireRevokedAuthorities: expected a boolean", { status: 400, code: "INVALID_PARAM" });
  }
  return {
    minScore,
    minLiquidityUsd,
    maxTop10Pct,
    requireRevokedAuthorities,
    failClosedOnUnverified: true,
  };
}

export function runAutonomousPolicyTriage(auditedEntries, policy = {}) {
  const rules = validateTriagePolicy(policy);

  const decisions = (auditedEntries || []).map((entry) => {
    const reasons = [];
    const r = entry.risk ?? {};
    const oc = entry.onchain;
    const defaultFrozen = oc?.defaultAccountStateFrozen === true
      || r.findings?.some(({ code }) => code === "TOKEN2022_DEFAULT_FROZEN");
    const liq = finiteNonNegative(entry.pool?.reserveUsd);
    const effectiveTop10 = finiteNonNegative(oc?.nonLpTop10OwnersPct) ?? finiteNonNegative(oc?.top10HoldersPct);

    const maxPossibleNonLpTop10Pct = finiteNonNegative(oc?.maxPossibleNonLpTop10Pct) ?? effectiveTop10;

    const scoreVerified = Number.isFinite(r.score);
    let hardReject = r.verdict === "DANGER" || (scoreVerified && r.score < 45);
    const isUnverified =
      r.verdict === "UNKNOWN" ||
      r.failClosed === true ||
      !scoreVerified ||
      oc?.found !== true ||
      oc?.isMintAccount === false ||
      oc?.holderCheckStatus !== "VERIFIED" ||
      oc?.holderSampleTruncated === true ||
      effectiveTop10 === null ||
      liq === null;

    if (oc?.found !== true || oc?.isMintAccount === false) {
      reasons.push(`Fail-closed: on-chain mint unverified (${oc?.error || "RPC unavailable"})`);
    } else {
      if (rules.requireRevokedAuthorities && (!oc.mintAuthorityRevoked || !oc.freezeAuthorityRevoked)) {
        reasons.push("Active mint/freeze authority violates policy");
        hardReject = true;
      }
      if (oc.extensions?.includes("permanentDelegate")) {
        reasons.push("Token-2022 permanentDelegate extension violates policy");
        hardReject = true;
      }
      if (oc.holderCheckStatus === "NO_SUPPLY") {
        reasons.push("Zero on-chain supply violates policy");
        hardReject = true;
      } else if (oc.holderCheckStatus !== "VERIFIED" || oc.holderSampleTruncated || effectiveTop10 === null) {
        reasons.push(`Fail-closed: holder concentration unverified (${oc.holderCheckError || "unavailable"})`);
      }
      if (maxPossibleNonLpTop10Pct > rules.maxTop10Pct) {
        reasons.push(`Possible non-LP Top-10 owner concentration ${maxPossibleNonLpTop10Pct}% > ${rules.maxTop10Pct}%`);
      }
    }

    if (defaultFrozen) {
      reasons.push("Token-2022 DefaultAccountState is frozen — new destination accounts require issuer thaw");
    }

    if (liq === null) {
      reasons.push("Fail-closed: CoinGecko liquidity reserve unverified");
    } else if (liq < rules.minLiquidityUsd) {
      reasons.push(`Liquidity $${Math.round(liq)} < $${rules.minLiquidityUsd}`);
    }

    if (!scoreVerified) {
      reasons.push("Fail-closed: risk score must be finite");
    } else if (r.score < rules.minScore) {
      reasons.push(`Score ${r.score} < ${rules.minScore}`);
    }

    let decision = "PASS";
    if (hardReject) {
      decision = "REJECT";
    } else if (defaultFrozen) {
      decision = "REVIEW";
    } else if (isUnverified || reasons.length > 0) {
      decision = "WATCH";
    }

    return {
      symbol: entry.pool?.baseSymbol || "UNKNOWN",
      mint: entry.pool?.baseMint || "",
      poolAddress: entry.pool?.poolAddress || "",
      priceUsd: entry.pool?.priceUsd ?? null,
      reserveUsd: liq,
      volume24hUsd: entry.pool?.volumeUsd?.h24 ?? null,
      score: scoreVerified ? r.score : null,
      grade: r.grade,
      verdict: r.verdict,
      failClosed: isUnverified,
      holderCheckStatus: oc?.holderCheckStatus || "UNAVAILABLE",
      nonLpTop10OwnersPct: effectiveTop10,
      maxPossibleNonLpTop10Pct,
      lpVaultsExcludedCount: Array.isArray(oc?.lpVaultProofs) ? oc.lpVaultProofs.length : 0,
      maxSafeTradeUsd: r.maxSafeTradeUsd,
      evidenceSha256: entry.evidenceBundle?.evidenceSha256 || null,
      decision,
      reasons: reasons.length ? reasons : ["Cleared all verified CoinGecko & Solana RPC risk guardrails"],
    };
  });

  const summary = {
    evaluated: decisions.length,
    passed: decisions.filter((d) => d.decision === "PASS").length,
    // Keep manual reviews in the existing watch total used by the dashboard.
    watch: decisions.filter((d) => d.decision === "WATCH" || d.decision === "REVIEW").length,
    rejected: decisions.filter((d) => d.decision === "REJECT").length,
    unverifiedFailClosed: decisions.filter((d) => d.failClosed).length,
  };

  return {
    rules,
    summary,
    decisions,
    ownershipDisclosure: OWNERSHIP_DISCLOSURE,
  };
}
