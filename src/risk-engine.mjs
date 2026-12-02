/**
 * Deterministic Grounded Risk Scoring Engine, AMM Execution Guardrails & Autonomous Policy Triage.
 * Combines CoinGecko On-Chain market telemetry with live Solana RPC mint/holder verification.
 */

export function scoreTokenRisk({ pool = null, token = null, onchain = null }) {
  let score = 100;
  const findings = [];

  const reserveUsd = Number(pool?.reserveUsd ?? token?.totalReserveUsd ?? 0);
  const vol24hUsd = Number(pool?.volumeUsd?.h24 ?? token?.volume24hUsd ?? 0);
  const fdvUsd = Number(pool?.fdvUsd ?? token?.fdvUsd ?? 0);
  const change24h = Number(pool?.priceChange?.h24 ?? 0);
  const change1h = Number(pool?.priceChange?.h1 ?? 0);
  const buys24h = Number(pool?.txns?.h24Buys ?? 0);
  const sells24h = Number(pool?.txns?.h24Sells ?? 0);
  const totalTx24h = buys24h + sells24h;

  // 1. Solana On-Chain Authority Checks (highest weight)
  if (onchain?.found) {
    if (!onchain.mintAuthorityRevoked) {
      score -= 28;
      findings.push({
        severity: "CRITICAL",
        code: "ACTIVE_MINT_AUTHORITY",
        detail: `Mint authority is active (${onchain.mintAuthority}) — issuer can mint unlimited supply.`,
      });
    } else {
      findings.push({
        severity: "PASS",
        code: "MINT_REVOKED",
        detail: "SPL Mint authority is permanently revoked on Solana.",
      });
    }

    if (!onchain.freezeAuthorityRevoked) {
      score -= 22;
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

    if (onchain.extensions?.includes("permanentDelegate")) {
      score -= 25;
      findings.push({
        severity: "CRITICAL",
        code: "TOKEN2022_PERMANENT_DELEGATE",
        detail: "Token-2022 Permanent Delegate extension detected — delegate can transfer/burn tokens from any holder.",
      });
    }

    if (typeof onchain.top10HoldersPct === "number") {
      if (onchain.top10HoldersPct >= 70) {
        score -= 18;
        findings.push({
          severity: "HIGH",
          code: "EXTREME_WHALE_CONCENTRATION",
          detail: `Top 10 accounts hold ${onchain.top10HoldersPct}% of total supply (Top 1: ${onchain.top1HolderPct}%).`,
        });
      } else if (onchain.top10HoldersPct >= 45) {
        score -= 8;
        findings.push({
          severity: "MEDIUM",
          code: "MODERATE_WHALE_CONCENTRATION",
          detail: `Top 10 accounts hold ${onchain.top10HoldersPct}% of total supply.`,
        });
      } else {
        findings.push({
          severity: "PASS",
          code: "HEALTHY_HOLDER_SPREAD",
          detail: `Top 10 accounts hold ${onchain.top10HoldersPct}% of supply.`,
        });
      }
    }
  } else {
    score -= 10;
    findings.push({
      severity: "INFO",
      code: "ONCHAIN_RPC_UNVERIFIED",
      detail: onchain?.error || "On-chain mint inspection unavailable for this call.",
    });
  }

  // 2. CoinGecko On-Chain Liquidity Depth & Market Structure
  if (reserveUsd < 10_000) {
    score -= 28;
    findings.push({
      severity: "CRITICAL",
      code: "CRITICAL_THIN_LIQUIDITY",
      detail: `Pool liquidity is only $${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })} — extreme rug/slippage hazard.`,
    });
  } else if (reserveUsd < 50_000) {
    score -= 16;
    findings.push({
      severity: "HIGH",
      code: "THIN_LIQUIDITY",
      detail: `Pool liquidity ($${reserveUsd.toLocaleString("en-US", { maximumFractionDigits: 0 })}) is thin for trades above $500.`,
    });
  } else if (reserveUsd < 250_000) {
    score -= 6;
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

  // 3. FDV-to-Liquidity Ratio & Wash-Trading / Honeypot Orderflow Heuristics
  if (fdvUsd > 0 && reserveUsd > 0) {
    const fdvLiqRatio = fdvUsd / reserveUsd;
    if (fdvLiqRatio > 150) {
      score -= 12;
      findings.push({
        severity: "HIGH",
        code: "FDV_LIQUIDITY_MISMATCH",
        detail: `FDV ($${Math.round(fdvUsd).toLocaleString("en-US")}) is ${fdvLiqRatio.toFixed(0)}x pool reserve — high exit-liquidity risk.`,
      });
    }
  }

  if (totalTx24h >= 20 && sells24h === 0) {
    score -= 30;
    findings.push({
      severity: "CRITICAL",
      code: "ZERO_SELL_HONEYPOT_SIGNAL",
      detail: `${buys24h} buys and 0 sells in 24h — strong honeypot / sell-lock warning.`,
    });
  } else if (vol24hUsd > 0 && reserveUsd > 0 && vol24hUsd / reserveUsd > 40) {
    score -= 8;
    findings.push({
      severity: "MEDIUM",
      code: "ELEVATED_TURNOVER_VOLATILITY",
      detail: `24h volume/liquidity ratio is ${(vol24hUsd / reserveUsd).toFixed(1)}x — elevated churn or bot activity.`,
    });
  }

  if (Math.abs(change1h) >= 45 || Math.abs(change24h) >= 200) {
    score -= 8;
    findings.push({
      severity: "MEDIUM",
      code: "EXTREME_PRICE_VOLATILITY",
      detail: `Sharp move detected (1h: ${change1h.toFixed(1)}%, 24h: ${change24h.toFixed(1)}%).`,
    });
  }

  // 4. Pool Age check (brand-new pools < 24h carry launch risk)
  if (pool?.poolCreatedAt) {
    const ageHours = (Date.now() - Date.parse(pool.poolCreatedAt)) / 3_600_000;
    if (Number.isFinite(ageHours) && ageHours >= 0 && ageHours < 24) {
      score -= 10;
      findings.push({
        severity: "MEDIUM",
        code: "FRESH_LAUNCH_POOL",
        detail: `Pool created only ${ageHours.toFixed(1)} hours ago — early launch volatility risk.`,
      });
    }
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = score >= 75 ? "SAFE" : score >= 45 ? "CAUTION" : "DANGER";
  const grade = score >= 90 ? "A+" : score >= 80 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";

  // Conservative 1% max-slippage sizing rule on constant-product AMM: trade <= 0.5% of total pool USD reserve
  const maxSafeTradeUsd = Number(Math.max(0, reserveUsd * 0.005).toFixed(2));

  return {
    score,
    grade,
    verdict,
    maxSafeTradeUsd,
    findings,
  };
}

/**
 * Deterministic constant-product AMM slippage & execution guardrail simulator.
 * Assumes 50/50 reserve value: one side = reserveUsd / 2 -> priceImpact ≈ tradeUsd / (oneSideUsd + tradeUsd).
 */
export function simulateSwapGuardrail({ tradeUsd, reserveUsd, riskScore = 70, maxAllowedSlippagePct = 2.0 }) {
  const trade = Math.max(0, Number(tradeUsd || 0));
  const reserve = Math.max(0, Number(reserveUsd || 0));
  if (trade <= 0) {
    return { action: "INVALID", reason: "tradeUsd must be > 0" };
  }
  if (reserve <= 0) {
    return {
      tradeUsd: trade,
      reserveUsd: 0,
      estimatedPriceImpactPct: 100,
      recommendedAction: "ABORT",
      suggestedChunkUsd: 0,
      suggestedChunks: 0,
      rationale: "Zero verifiable liquidity reserve reported by CoinGecko On-Chain API.",
    };
  }

  const oneSideUsd = reserve / 2;
  const priceImpactPct = Number(((trade / (oneSideUsd + trade)) * 100).toFixed(2));
  const safePerChunkUsd = Number((oneSideUsd * (maxAllowedSlippagePct / 100)).toFixed(2));
  const suggestedChunks = safePerChunkUsd > 0 ? Math.max(1, Math.ceil(trade / safePerChunkUsd)) : 0;

  let recommendedAction = "EXECUTE";
  let rationale = `Estimated AMM price impact (${priceImpactPct}%) is within your ${maxAllowedSlippagePct}% guardrail and token risk score (${riskScore}/100) is acceptable.`;

  if (riskScore < 45) {
    recommendedAction = "ABORT";
    rationale = `Blocked by Safety Guardrail: token risk score is ${riskScore}/100 (DANGER). Resolve critical mint/freeze/liquidity risks before executing.`;
  } else if (priceImpactPct > maxAllowedSlippagePct * 4 || reserve < 10_000) {
    recommendedAction = "ABORT";
    rationale = `Severe slippage (${priceImpactPct}%) against $${Math.round(reserve).toLocaleString("en-US")} pool depth exceeds safe execution bounds.`;
  } else if (priceImpactPct > maxAllowedSlippagePct) {
    recommendedAction = "SPLIT_ORDERS";
    rationale = `Single-shot impact (${priceImpactPct}%) exceeds ${maxAllowedSlippagePct}% limit. Split into ${suggestedChunks} TWAP slices of ~$${(trade / suggestedChunks).toFixed(2)} USD.`;
  }

  return {
    tradeUsd: trade,
    reserveUsd: Number(reserve.toFixed(2)),
    estimatedPriceImpactPct: priceImpactPct,
    maxAllowedSlippagePct,
    riskScore,
    recommendedAction,
    suggestedChunkUsd: suggestedChunks > 0 ? Number((trade / suggestedChunks).toFixed(2)) : 0,
    suggestedChunks,
    rationale,
  };
}

/**
 * Autonomous Agent Policy Triage: evaluates a list of audited pools against user-defined constraints
 * and deterministically categorizes each token into PASS, WATCH, or REJECT with full reasoning.
 */
export function runAutonomousPolicyTriage(auditedEntries, policy = {}) {
  const rules = {
    minScore: Number(policy.minScore ?? 70),
    minLiquidityUsd: Number(policy.minLiquidityUsd ?? 50_000),
    maxTop10Pct: Number(policy.maxTop10Pct ?? 60),
    requireRevokedAuthorities: policy.requireRevokedAuthorities !== false,
  };

  const decisions = auditedEntries.map((entry) => {
    const reasons = [];
    const r = entry.risk;
    const oc = entry.onchain;
    const liq = Number(entry.pool?.reserveUsd ?? 0);

    if (r.score < rules.minScore) reasons.push(`Score ${r.score} < ${rules.minScore}`);
    if (liq < rules.minLiquidityUsd) reasons.push(`Liquidity $${Math.round(liq)} < $${rules.minLiquidityUsd}`);
    if (rules.requireRevokedAuthorities && oc?.found && (!oc.mintAuthorityRevoked || !oc.freezeAuthorityRevoked)) {
      reasons.push("Active mint/freeze authority violates policy");
    }
    if (typeof oc?.top10HoldersPct === "number" && oc.top10HoldersPct > rules.maxTop10Pct) {
      reasons.push(`Top-10 concentration ${oc.top10HoldersPct}% > ${rules.maxTop10Pct}%`);
    }

    let decision = "PASS";
    if (reasons.length > 0) {
      decision = r.score < 45 || reasons.some((x) => x.includes("authority")) ? "REJECT" : "WATCH";
    }

    return {
      symbol: entry.pool?.baseSymbol || "UNKNOWN",
      mint: entry.pool?.baseMint || "",
      poolAddress: entry.pool?.poolAddress || "",
      priceUsd: entry.pool?.priceUsd || 0,
      reserveUsd: liq,
      volume24hUsd: entry.pool?.volumeUsd?.h24 || 0,
      score: r.score,
      grade: r.grade,
      verdict: r.verdict,
      maxSafeTradeUsd: r.maxSafeTradeUsd,
      decision,
      reasons: reasons.length ? reasons : ["Cleared all autonomous risk & liquidity guardrails"],
    };
  });

  const summary = {
    evaluated: decisions.length,
    passed: decisions.filter((d) => d.decision === "PASS").length,
    watch: decisions.filter((d) => d.decision === "WATCH").length,
    rejected: decisions.filter((d) => d.decision === "REJECT").length,
  };

  return { rules, summary, decisions };
}
