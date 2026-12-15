import { parseRetryAfterSeconds } from "./coingecko.mjs";
import { isValidSolanaAddress } from "./solana.mjs";

const HOSTS = ["https://api.jup.ag"];
const cooldownUntil = new Map();
const MAX_U64 = 18_446_744_073_709_551_615n;

export const MAX_QUOTE_SLOT_SKEW = 150;
export const USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

export function clearJupiterState() {
  cooldownUntil.clear();
}

export function isPositiveUint64(value) {
  return typeof value === "string" && /^[1-9]\d{0,19}$/.test(value) && BigInt(value) <= MAX_U64;
}

export function isNonNegativeUint64(value) {
  return typeof value === "string" && /^(?:0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= MAX_U64;
}

export function hasValidOtherAmountThreshold(outAmount, slippageBps, otherAmountThreshold) {
  if (!isPositiveUint64(outAmount) || !Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 10_000) return false;
  if (!(slippageBps < 10_000 ? isPositiveUint64(otherAmountThreshold) : isNonNegativeUint64(otherAmountThreshold))) return false;

  const out = BigInt(outAmount);
  const threshold = BigInt(otherAmountThreshold);
  const numerator = out * BigInt(10_000 - slippageBps);
  const floor = numerator / 10_000n;
  const ceil = (numerator + 9_999n) / 10_000n;
  return threshold >= floor && threshold <= ceil;
}

export function isValidContextSlot(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function reachableMints(edges, start) {
  const reachable = new Set([start]);
  for (const mint of reachable) {
    for (const next of edges.get(mint) ?? []) reachable.add(next);
  }
  return reachable;
}

export function hasValidJupiterRoutePlan(routePlan, inputMint, outputMint, expectedInAmount, expectedOutAmount) {
  if (!Array.isArray(routePlan) || routePlan.length === 0
    || !isPositiveUint64(expectedInAmount) || !isPositiveUint64(expectedOutAmount)) return false;
  const forward = new Map();
  const backward = new Map();
  const inflow = new Map();
  const outflow = new Map();
  const percentOutflow = new Map();
  for (const hop of routePlan) {
    const swap = hop?.swapInfo;
    if (![swap?.ammKey, swap?.inputMint, swap?.outputMint]
      .every((address) => typeof address === "string" && address === address.trim() && isValidSolanaAddress(address))
      || swap.inputMint === swap.outputMint
      || !Number.isInteger(hop.percent) || hop.percent < 1 || hop.percent > 100
      || !isPositiveUint64(swap.inAmount) || !isPositiveUint64(swap.outAmount)) return false;

    if (!forward.has(swap.inputMint)) forward.set(swap.inputMint, []);
    forward.get(swap.inputMint).push(swap.outputMint);
    if (!backward.has(swap.outputMint)) backward.set(swap.outputMint, []);
    backward.get(swap.outputMint).push(swap.inputMint);
    outflow.set(swap.inputMint, (outflow.get(swap.inputMint) ?? 0n) + BigInt(swap.inAmount));
    inflow.set(swap.outputMint, (inflow.get(swap.outputMint) ?? 0n) + BigInt(swap.outAmount));
    percentOutflow.set(swap.inputMint, (percentOutflow.get(swap.inputMint) ?? 0) + hop.percent);
  }
  for (const mint of forward.keys()) {
    if (percentOutflow.get(mint) !== 100) return false;
  }
  if (!forward.has(inputMint) || backward.has(inputMint)
    || !backward.has(outputMint) || forward.has(outputMint)) return false;

  const fromInput = reachableMints(forward, inputMint);
  const toOutput = reachableMints(backward, outputMint);
  if (!routePlan.every(({ swapInfo }) => fromInput.has(swapInfo.inputMint) && toOutput.has(swapInfo.outputMint))) return false;

  // Every mint is reachable from the input, so it must be the only node with zero incoming edges.
  const incoming = new Map([...backward].map(([mint, sources]) => [mint, sources.length]));
  const ordered = [inputMint];
  for (const mint of ordered) {
    for (const next of forward.get(mint) ?? []) {
      const remaining = incoming.get(next) - 1;
      incoming.set(next, remaining);
      if (remaining === 0) ordered.push(next);
    }
  }
  if (ordered.length !== fromInput.size || outflow.get(inputMint) !== BigInt(expectedInAmount)
    || inflow.get(outputMint) !== BigInt(expectedOutAmount)) return false;
  for (const mint of fromInput) {
    if (mint !== inputMint && mint !== outputMint && inflow.get(mint) !== outflow.get(mint)) return false;
  }
  return true;
}

export function parseJupiterPriceImpact(value) {
  if (typeof value === "string") {
    const match = /^(\d+(?:\.\d+)?|\.\d+)(?:e([+-]?\d+))?$/i.exec(value);
    if (!match) return null;
    const [, mantissa, exponent = "0"] = match;
    const [integer, fraction = ""] = mantissa.split(".");
    const digits = (integer + fraction).replace(/^0+/, "");
    if (!digits) return 0;

    // Compare the leading digit's power of ten without rounding or constructing 10^exponent.
    const leadingPower = BigInt(exponent) + BigInt(digits.length - fraction.length - 1);
    if (leadingPower > 0n || (leadingPower === 0n && !/^10*$/.test(digits))) return null;
  } else if (typeof value !== "number") {
    return null;
  }
  const impact = Number(value);
  return impact >= 0 && impact <= 1 ? impact : null;
}

export async function fetchJupiterSwapQuote({ inputMint, outputMint, amountAtomic, slippageBps = 50, fetchImpl = fetch }) {
  const amount = String(amountAtomic);
  if (typeof inputMint !== "string" || inputMint !== inputMint.trim() || !isValidSolanaAddress(inputMint)
    || typeof outputMint !== "string" || outputMint !== outputMint.trim() || !isValidSolanaAddress(outputMint)
    || inputMint === outputMint || !isPositiveUint64(amount) || !["string", "number", "bigint"].includes(typeof amountAtomic)
    || (typeof amountAtomic === "number" && !Number.isSafeInteger(amountAtomic))
    || !Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 10_000) {
    throw new Error("Invalid Jupiter quote parameters");
  }

  const query = new URLSearchParams({ inputMint, outputMint, amount, swapMode: "ExactIn", slippageBps: String(slippageBps) });
  const errors = [];
  for (const host of HOSTS) {
    const remainingMs = (cooldownUntil.get(host) ?? 0) - Date.now();
    if (remainingMs > 0) {
      errors.push(`${host} cooldown (${Math.ceil(remainingMs / 1000)}s)`);
      continue;
    }

    let response;
    try {
      response = await fetchImpl(`${host}/swap/v1/quote?${query}`, {
        redirect: "manual",
        signal: AbortSignal.timeout(5_000),
      });
    } catch {
      errors.push(`${host} request failed`);
      continue;
    }
    if (response.status >= 300 && response.status < 400) {
      errors.push(`${host} redirect blocked (HTTP ${response.status})`);
      continue;
    }
    if (response.status === 429 || response.status === 503) {
      const now = Date.now();
      const retrySec = parseRetryAfterSeconds(response.headers.get("Retry-After"), now)
        ?? (response.status === 429 ? 10 : 5);
      cooldownUntil.set(host, Math.max(cooldownUntil.get(host) ?? 0, now + retrySec * 1000));
    }
    if (!response.ok) {
      errors.push(`${host} HTTP ${response.status}`);
      continue;
    }

    const quote = await response.json().catch(() => null);
    if (quote?.inputMint !== inputMint || quote?.outputMint !== outputMint || quote?.inAmount !== amount
      || !isPositiveUint64(quote.outAmount)
      || typeof quote.priceImpactPct !== "string"
      || parseJupiterPriceImpact(quote.priceImpactPct) === null
      || quote.swapMode !== "ExactIn" || !hasValidJupiterRoutePlan(quote.routePlan, inputMint, outputMint, quote.inAmount, quote.outAmount)
      || !hasValidOtherAmountThreshold(quote.outAmount, quote.slippageBps, quote.otherAmountThreshold)
      || !isValidContextSlot(quote.contextSlot)
      || quote.slippageBps > slippageBps) {
      errors.push(`${host} invalid quote schema`);
      continue;
    }
    return quote;
  }
  throw new Error(`Jupiter quote unavailable: ${errors.join("; ")}`);
}
