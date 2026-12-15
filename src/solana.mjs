/**
 * Live Solana Mainnet RPC Inspector + Cryptographic On-Chain LP Vault Verifier
 * + Pure-JS Solana Actions/Blinks SPL Memo v2 Transaction Builder.
 * Zero native dependencies: runs identically in Node 22/24 and Cloudflare Workers.
 */

import { UpstreamError, parseRetryAfterSeconds } from "./coingecko.mjs";
import { AUDITED_TOKEN2022_EXTENSIONS } from "./risk-engine.mjs";

export const SOLANA_MAINNET_RPC = "https://solana-rpc.publicnode.com";
export const SOLANA_MAINNET_FALLBACK_RPC = "https://api.mainnet-beta.solana.com";
export const SOLANA_MAINNET_GENESIS_HASH = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
export const SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
export const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const SPL_MEMO_PROGRAM_V2 = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export const SYSTEM_PROGRAM = "11111111111111111111111111111111";

// Pool account discriminator, minimum length, and mint/vault offsets for each side.
const DEX_POOL_LAYOUTS = new Map([
  ["whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc", {
    label: "Orca Whirlpool", discriminator: [63, 149, 209, 12, 225, 128, 99, 9],
    minLength: 653, pairs: [[101, 133], [181, 213]],
  }],
  ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK", {
    label: "Raydium CLMM", discriminator: [247, 237, 227, 245, 215, 195, 222, 70],
    minLength: 1544, pairs: [[73, 137], [105, 169]],
  }],
  ["LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo", {
    label: "Meteora DLMM", discriminator: [33, 11, 49, 98, 181, 101, 177, 13],
    minLength: 904, pairs: [[88, 152], [120, 184]],
  }],
  ["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA", {
    label: "PumpSwap AMM", discriminator: [241, 154, 109, 4, 17, 177, 109, 188],
    minLength: 211, pairs: [[43, 139], [75, 171]],
  }],
]);

export const VERIFIED_DEX_PROGRAMS = new Map(
  [...DEX_POOL_LAYOUTS].map(([program, { label }]) => [program, label])
);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, idx]));

const rpcCooldownUntil = new Map();
const rpcRetryAfterUntil = new Map();
const verifiedGenesisByRpc = new Map();
const latestObservedSlotByMint = new Map();
const evictedSlotFloorByEndpoint = new Map();
const activeMintReads = new Map();
const MAX_OBSERVED_MINTS = 200;

export function clearSolanaRpcState() {
  rpcCooldownUntil.clear();
  rpcRetryAfterUntil.clear();
  verifiedGenesisByRpc.clear();
  latestObservedSlotByMint.clear();
  evictedSlotFloorByEndpoint.clear();
  activeMintReads.clear();
}

function endpointKeyFromCacheKey(cacheKey) {
  return cacheKey.slice(0, cacheKey.indexOf(":"));
}

function getEndpointSlotFloor(cacheKey) {
  return evictedSlotFloorByEndpoint.get(endpointKeyFromCacheKey(cacheKey)) ?? 0;
}

function recordObservedMintSlot(cacheKey, slot) {
  if (!Number.isSafeInteger(slot) || slot <= 0) return;

  const active = activeMintReads.get(cacheKey);
  const latestSlot = Math.max(latestObservedSlotByMint.get(cacheKey) ?? 0, active?.slot ?? 0, getEndpointSlotFloor(cacheKey), slot);
  if (active) active.slot = latestSlot;
  latestObservedSlotByMint.delete(cacheKey);
  latestObservedSlotByMint.set(cacheKey, latestSlot);
  if (latestObservedSlotByMint.size > MAX_OBSERVED_MINTS) {
    const evictedKey = latestObservedSlotByMint.keys().next().value;
    const evictedSlot = latestObservedSlotByMint.get(evictedKey) ?? 0;
    evictedSlotFloorByEndpoint.set(endpointKeyFromCacheKey(evictedKey), Math.max(getEndpointSlotFloor(evictedKey), evictedSlot));
    latestObservedSlotByMint.delete(evictedKey);
  }
}

function verifyOwnerProofSlot(result, holderSnapshotSlot) {
  const ownerSlot = result?.context?.slot;
  if (!Number.isSafeInteger(ownerSlot) || ownerSlot < holderSnapshotSlot) {
    throw new Error(`LP/owner account proof slot ${ownerSlot} is older than holder snapshot slot ${holderSnapshotSlot}`);
  }
}

async function rpcEndpointKey(url) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(url));
  return toBase64(new Uint8Array(digest));
}

export function resolveMainnetRpcUrls(env = {}) {
  const candidates = [
    env?.HELIUS_MAINNET_RPC,
    env?.SOLANA_MAINNET_RPC,
    SOLANA_MAINNET_RPC,
    SOLANA_MAINNET_FALLBACK_RPC,
  ]
    .map((u) => String(u || "").trim())
    .filter((u) => /^https?:\/\//i.test(u));
  return [...new Set(candidates)];
}

export function isValidSolanaAddress(address) {
  const s = String(address || "").trim();
  if (s.length < 32 || s.length > 44) return false;
  for (const ch of s) {
    if (!BASE58_MAP.has(ch)) return false;
  }
  try {
    return decodeBase58(s).length === 32;
  } catch {
    return false;
  }
}

export function decodeBase58(str) {
  const s = String(str || "").trim();
  if (!s) throw new Error("Empty Base58 input");
  const bytes = [];
  for (const ch of s) {
    const val = BASE58_MAP.get(ch);
    if (val === undefined) throw new Error(`Invalid Base58 char: ${ch}`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let k = 0; k < s.length && s[k] === "1"; k++) {
    bytes.push(0);
  }
  return new Uint8Array(bytes.reverse());
}

function encodeCompactU16(val) {
  const out = [];
  let rem = val;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    out.push(elem | 0x80);
  }
  return out;
}

function toBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

/**
 * Compute exact percentage (rounded to 2 decimal places) of `partRaw / totalRaw` using BigInt math.
 */
export function bigIntPercent(partRaw, totalRaw) {
  const part = typeof partRaw === "bigint" ? partRaw : BigInt(partRaw || "0");
  const total = typeof totalRaw === "bigint" ? totalRaw : BigInt(totalRaw || "0");
  if (total <= 0n || part <= 0n) return 0;
  // Scaled to 10_000 (basis points) with round-half-up
  const scaled = (part * 10000n + total / 2n) / total;
  return Number(scaled) / 100;
}

/**
 * Format raw BigInt token amount into decimal string / number safely without precision loss on division.
 */
export function bigIntToUiNumber(rawBig, decimals = 0) {
  const d = Number(decimals);
  if (!Number.isInteger(d) || d < 0) throw new RangeError("decimals must be a non-negative integer");
  if (d === 0) return Number(rawBig);
  const raw = rawBig.toString();
  const negative = raw.startsWith("-");
  const digits = negative ? raw.slice(1) : raw;
  if (d >= digits.length + 324) return negative ? -0 : 0;
  const padded = digits.padStart(d + 1, "0");
  return Number(`${negative ? "-" : ""}${padded.slice(0, -d)}.${padded.slice(-d)}`);
}

function matchesPoolVault(layout, data, mintAddress, tokenAccountAddress) {
  if (!Array.isArray(data) || data[1] !== "base64" || typeof data[0] !== "string") return false;
  try {
    const bytes = Uint8Array.from(atob(data[0]), (char) => char.charCodeAt(0));
    if (bytes.length < layout.minLength ||
        !layout.discriminator.every((byte, i) => bytes[i] === byte)) return false;

    const mint = decodeBase58(mintAddress);
    const vault = decodeBase58(tokenAccountAddress);
    return mint.length === 32 && vault.length === 32 && layout.pairs.some(([mintOffset, vaultOffset]) =>
      mint.every((byte, i) => bytes[mintOffset + i] === byte) &&
      vault.every((byte, i) => bytes[vaultOffset + i] === byte)
    );
  } catch {
    return false;
  }
}

export function classifyOwnerOnChain(_ownerAddress, ownerAccountInfo, mintAddress, tokenAccountAddress) {
  const programOwner = ownerAccountInfo?.owner ?? null;
  const layout = DEX_POOL_LAYOUTS.get(programOwner);
  if (layout && matchesPoolVault(layout, ownerAccountInfo.data, mintAddress, tokenAccountAddress)) {
    return {
      isVerifiedLpVault: true,
      ownerProgram: programOwner,
      dexProgram: programOwner,
      dexLabel: layout.label,
      verificationMethod: "onchain-dex-pool-binary-vault-proof",
    };
  }
  return {
    isVerifiedLpVault: false,
    ownerProgram: programOwner || (ownerAccountInfo === null ? SYSTEM_PROGRAM : null),
    dexProgram: null,
    dexLabel: null,
    verificationMethod: null,
  };
}

function unavailableHolderData(holderCheckError, sampledTokenAccounts = 0) {
  return {
    holderCheckStatus: "UNAVAILABLE",
    holderCheckError,
    rawTop10AccountsPct: null,
    ownerGroupedTop10Pct: null,
    nonLpTop10OwnersPct: null,
    nonLpTop1OwnerPct: null,
    lpVaultSupplyPct: null,
    multiAccountOwnersCount: 0,
    sampledTokenAccounts,
    ownerGroupedTopHolders: [],
    lpVaultProofs: [],
  };
}

function zeroSupplyHolderData() {
  return {
    ...unavailableHolderData("Mint has zero total supply"),
    holderCheckStatus: "NO_SUPPLY",
    uniqueOwnersSampled: 0,
  };
}

/**
 * Aggregate raw top token accounts by true on-chain owner using exact BigInt arithmetic,
 * separating cryptographically verified on-chain DEX LP vaults from non-LP holders.
 */
export function aggregateHoldersByOwner({
  supplyRawBig,
  decimals,
  largestAccounts,
  tokenAccountInfos,
  ownerAccountInfosByAddress,
  mintAddress,
  mintOwnerProgram,
  largestAccountsSlot = null,
  holderSnapshotSlot = null,
}) {
  const slotsAreSafeInts = Number.isSafeInteger(largestAccountsSlot) && Number.isSafeInteger(holderSnapshotSlot);
  const slotDelta = slotsAreSafeInts ? holderSnapshotSlot - largestAccountsSlot : null;
  const slotFields = { largestAccountsSlot, holderSnapshotSlot, holderSlotDelta: slotDelta };
  const unavailable = (error, count = 0) => ({ ...unavailableHolderData(error, count), ...slotFields });
  if (!slotsAreSafeInts || largestAccountsSlot <= 0 || holderSnapshotSlot <= 0 ||
      holderSnapshotSlot < largestAccountsSlot || slotDelta > 50) {
    return unavailable(`Invalid holder snapshot slots: largest=${largestAccountsSlot}, snapshot=${holderSnapshotSlot}`);
  }
  if (supplyRawBig <= 0n) {
    return unavailable("Holder aggregation requires positive mint supply");
  }
  if (!Array.isArray(largestAccounts) || largestAccounts.length === 0) {
    return unavailable("Solana RPC returned zero largest token accounts for non-zero supply mint");
  }

  const sampledTokenAccounts = largestAccounts.length;
  if (!Array.isArray(tokenAccountInfos) || tokenAccountInfos.length !== sampledTokenAccounts) {
    return unavailable("getMultipleAccounts length mismatch when resolving token account owners", sampledTokenAccounts);
  }

  const sampledBalances = [];
  let sumAllTop20 = 0n;
  let minSampledAccountRaw = null;
  const byOwner = new Map();
  const sampledAddresses = new Set();

  for (let i = 0; i < sampledTokenAccounts; i++) {
    const rawEntry = largestAccounts[i];
    const acctAddr = rawEntry?.address;
    const rankAmount = rawEntry?.amount;
    const acctInfo = tokenAccountInfos[i];
    const parsed = acctInfo?.data?.parsed;
    const owner = parsed?.info?.owner;
    const acctMint = parsed?.info?.mint;
    if (typeof acctAddr !== "string" || !isValidSolanaAddress(acctAddr) || sampledAddresses.has(acctAddr)) {
      return unavailable("Missing, invalid, or duplicate sampled token account address", sampledTokenAccounts);
    }
    if (typeof rankAmount !== "string" || !/^\d+$/.test(rankAmount) ||
        (i > 0 && BigInt(largestAccounts[i - 1].amount) < BigInt(rankAmount)))
      return unavailable(`Invalid or non-monotonic largest-account balance at index ${i}`, sampledTokenAccounts);
    sampledAddresses.add(acctAddr);
    const amount = parsed?.info?.tokenAmount?.amount;
    if (typeof amount !== "string" || !/^\d+$/.test(amount)) {
      return unavailable(`Invalid sampled balance for token account ${acctAddr}`, sampledTokenAccounts);
    }
    const amountBig = BigInt(amount);
    if (BigInt(rankAmount) !== amountBig) return unavailable(`Largest-account balance drift for ${acctAddr} at slots ${largestAccountsSlot}->${holderSnapshotSlot}`, sampledTokenAccounts);
    if (acctInfo?.owner !== mintOwnerProgram ||
      (mintOwnerProgram !== SPL_TOKEN_PROGRAM && mintOwnerProgram !== SPL_TOKEN_2022_PROGRAM) ||
      parsed?.type !== "account" ||
      typeof acctMint !== "string" || acctMint !== mintAddress ||
      typeof owner !== "string" || !isValidSolanaAddress(owner)
    ) {
      return unavailable(
        `Invalid token program, parsed type, mint, or owner for sampled token account ${acctAddr}`,
        sampledTokenAccounts
      );
    }

    sumAllTop20 += amountBig;
    if (amountBig > supplyRawBig || sumAllTop20 > supplyRawBig) {
      return unavailable("Sampled token account balances exceed mint supply", sampledTokenAccounts);
    }
    sampledBalances.push(amountBig);
    if (minSampledAccountRaw === null || amountBig < minSampledAccountRaw) minSampledAccountRaw = amountBig;
    if (amountBig === 0n) continue;

    if (!byOwner.has(owner)) {
      byOwner.set(owner, { owner, tokenAccounts: [] });
    }
    const bucket = byOwner.get(owner);
    bucket.tokenAccounts.push({
      address: acctAddr,
      amountRaw: amountBig,
    });
  }

  const summarize = (owner, accounts) => {
    const amountRawBig = accounts.reduce((sum, account) => sum + account.amountRaw, 0n);
    return {
      owner,
      amountRawBig,
      amountRaw: amountRawBig.toString(),
      uiAmount: bigIntToUiNumber(amountRawBig, decimals),
      pctOfSupply: bigIntPercent(amountRawBig, supplyRawBig),
      tokenAccountCount: accounts.length,
      tokenAccounts: accounts.map((account) => account.address),
    };
  };
  const grouped = [];
  const lpVaults = [];
  const nonLpOwners = [];
  for (const bucket of byOwner.values()) {
    if (!ownerAccountInfosByAddress.has(bucket.owner)) {
      return unavailable(`Missing on-chain owner program lookup for holder ${bucket.owner}`, sampledTokenAccounts);
    }
    const ownerInfo = ownerAccountInfosByAddress.get(bucket.owner);
    const verified = [];
    const nonLp = [];
    let vaultProof;
    let nonLpClassification;
    for (const account of bucket.tokenAccounts) {
      const proof = classifyOwnerOnChain(bucket.owner, ownerInfo, mintAddress, account.address);
      if (proof.isVerifiedLpVault) {
        verified.push(account);
        vaultProof = proof;
      } else {
        nonLp.push(account);
        nonLpClassification = proof;
      }
    }
    grouped.push({
      ...summarize(bucket.owner, bucket.tokenAccounts),
      ...(nonLpClassification ?? vaultProof),
    });
    if (nonLp.length > 0) nonLpOwners.push(summarize(bucket.owner, nonLp));
    if (verified.length > 0) lpVaults.push({ ...summarize(bucket.owner, verified), ...vaultProof });
  }

  const compareAmount = (a, b) => (b.amountRawBig > a.amountRawBig ? 1 : b.amountRawBig < a.amountRawBig ? -1 : 0);
  grouped.sort(compareAmount);
  lpVaults.sort(compareAmount);
  nonLpOwners.sort(compareAmount);

  const ownerTop10Sum = grouped.slice(0, 10).reduce((acc, g) => acc + g.amountRawBig, 0n);
  const nonLpTop10Sum = nonLpOwners.slice(0, 10).reduce((acc, g) => acc + g.amountRawBig, 0n);
  const lpVaultSum = lpVaults.reduce((acc, g) => acc + g.amountRawBig, 0n);
  const rawTop10Sum = sampledBalances.sort((a, b) => b > a ? 1 : b < a ? -1 : 0)
    .slice(0, 10).reduce((sum, amount) => sum + amount, 0n);

  const sampledTop20SupplyPct = bigIntPercent(sumAllTop20, supplyRawBig);
  const unsampledRawBig = supplyRawBig - sumAllTop20;
  const unsampledSupplyPct = bigIntPercent(unsampledRawBig, supplyRawBig);
  const minSampledAccountPct = bigIntPercent(minSampledAccountRaw, supplyRawBig);
  const nonLpTop10OwnersPct = bigIntPercent(nonLpTop10Sum, supplyRawBig);
  const holderCoverageComplete = unsampledRawBig === 0n;
  // The balance of any number of accounts below rank 20 can accrue to the same owner.
  const upperBoundRaw = nonLpTop10Sum + unsampledRawBig;
  const upperBoundBps = (upperBoundRaw * 10_000n + supplyRawBig - 1n) / supplyRawBig;
  const maxPossibleNonLpTop10Pct = Math.min(100, Number(upperBoundBps) / 100);
  const holderSampleTruncated = !holderCoverageComplete &&
    (maxPossibleNonLpTop10Pct >= 45 || sampledTokenAccounts < 20);

  const stripBig = ({ amountRawBig, ...rest }) => rest;

  return {
    ...slotFields,
    holderCheckStatus: "VERIFIED",
    holderCheckError: null,
    sampledTop20SupplyPct,
    unsampledSupplyPct,
    minSampledAccountPct,
    holderCoverageComplete,
    maxPossibleNonLpTop10Pct,
    nonLpTop10OwnersPctIsLowerBound: !holderCoverageComplete,
    nonLpTop10OwnersUpperBoundPct: holderCoverageComplete ? null : maxPossibleNonLpTop10Pct,
    holderSampleTruncated,
    rawTop10AccountsPct: bigIntPercent(rawTop10Sum, supplyRawBig),
    ownerGroupedTop10Pct: bigIntPercent(ownerTop10Sum, supplyRawBig),
    nonLpTop10OwnersPct,
    nonLpTop1OwnerPct: nonLpOwners[0] ? nonLpOwners[0].pctOfSupply : 0,
    lpVaultSupplyPct: bigIntPercent(lpVaultSum, supplyRawBig),
    multiAccountOwnersCount: grouped.filter((g) => g.tokenAccountCount >= 2).length,
    sampledTokenAccounts: largestAccounts.length,
    uniqueOwnersSampled: grouped.length,
    ownerGroupedTopHolders: grouped.slice(0, 10).map(stripBig),
    lpVaultProofs: lpVaults.map(stripBig),
  };
}

/**
 * Build a spec-compliant unsigned legacy Solana wire Transaction calling SPL Memo v2.
 */
export function buildUnsignedMemoTransaction({ feePayerBase58, recentBlockhashBase58, memoText }) {
  const feePayer = decodeBase58(feePayerBase58);
  const memoProg = decodeBase58(SPL_MEMO_PROGRAM_V2);
  const blockhash = decodeBase58(recentBlockhashBase58);
  if (feePayer.length !== 32) throw new Error("Invalid feePayer public key length");
  if (memoProg.length !== 32) throw new Error("Invalid Memo program key length");
  if (blockhash.length !== 32) throw new Error("Invalid recentBlockhash length");

  const encoder = new TextEncoder();
  const memoBuffer = new Uint8Array(500);
  const { written } = encoder.encodeInto(String(memoText || ""), memoBuffer);
  const memoBytes = memoBuffer.subarray(0, written);

  const parts = [
    ...encodeCompactU16(1),
    ...new Uint8Array(64),
    1,
    0,
    1,
    ...encodeCompactU16(2),
    ...feePayer,
    ...memoProg,
    ...blockhash,
    ...encodeCompactU16(1),
    1,
    ...encodeCompactU16(1),
    0,
    ...encodeCompactU16(memoBytes.length),
    ...memoBytes,
  ];

  const txBytes = new Uint8Array(parts);
  return {
    transactionBase64: toBase64(txBytes),
    byteLength: txBytes.length,
    memoProgram: SPL_MEMO_PROGRAM_V2,
    memoText: new TextDecoder("utf-8").decode(memoBytes),
  };
}

function assertRpcCooldownElapsed(host, now = Date.now()) {
  const cooldownUntil = rpcCooldownUntil.get(host) ?? 0;
  if (cooldownUntil > now) {
    const retryAfter = Math.ceil(((rpcRetryAfterUntil.get(host) ?? 0) - now) / 1000);
    if (retryAfter <= 0) {
      throw new UpstreamError(`Solana RPC gateway cooldown active for ${host}`, {
        status: 503, code: "UPSTREAM_UNAVAILABLE", provider: "SolanaRPC",
      });
    }
    throw new UpstreamError(`Solana RPC cooldown active for ${host} (${retryAfter}s)`, {
      status: 429, retryAfter, code: "UPSTREAM_RATE_LIMITED", provider: "SolanaRPC",
    });
  }
}

async function fetchSolanaRpc(url, host, method, params, requestBudget) {
  const timeoutMs = method === "getTokenLargestAccounts" ? 20_000 : 10_000;
  assertRpcCooldownElapsed(host);
  if (requestBudget) {
    if (requestBudget.remaining <= 0) {
      throw new UpstreamError("Solana RPC subrequest budget exhausted for batch audit", {
        status: 503, code: "RPC_SUBREQUEST_BUDGET_EXHAUSTED", provider: "SolanaRPC",
      });
    }
    requestBudget.remaining--;
  }
  let res;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "manual",
    });
  } catch (err) {
    rpcCooldownUntil.set(host, Math.max(rpcCooldownUntil.get(host) ?? 0, Date.now() + 5_000));
    throw err;
  }
  if (res.status >= 300 && res.status < 400) {
    throw new UpstreamError("Upstream returned unexpected HTTP redirect", {
      status: 502, code: "UPSTREAM_REDIRECT_BLOCKED",
    });
  }
  const respNow = Date.now();
  if (res.status === 429 || res.status === 503) {
    const retrySec = parseRetryAfterSeconds(res.headers?.get("Retry-After"), respNow) ?? (res.status === 429 ? 10 : 5);
    const until = respNow + retrySec * 1000;
    const effectiveUntil = Math.max(rpcRetryAfterUntil.get(host) ?? 0, until);
    rpcRetryAfterUntil.set(host, effectiveUntil);
    rpcCooldownUntil.set(host, Math.max(rpcCooldownUntil.get(host) ?? 0, effectiveUntil));
    const effectiveRetrySec = Math.max(retrySec, Math.ceil((effectiveUntil - respNow) / 1000));
    throw new UpstreamError(`Solana RPC HTTP ${res.status} (${host}); retry after ${effectiveRetrySec}s`, {
      status: res.status,
      retryAfter: effectiveRetrySec,
      code: res.status === 429 ? "UPSTREAM_RATE_LIMITED" : "UPSTREAM_UNAVAILABLE",
      provider: "SolanaRPC",
    });
  }
  if (res.status >= 500 && res.status <= 599) {
    const retrySec = parseRetryAfterSeconds(res.headers?.get("Retry-After"), respNow) ?? 5;
    rpcCooldownUntil.set(host, Math.max(rpcCooldownUntil.get(host) ?? 0, respNow + retrySec * 1000));
  }
  if (!res.ok) {
    throw new UpstreamError(`Solana RPC HTTP ${res.status} (${host})`, {
      status: 503,
      code: "UPSTREAM_UNAVAILABLE",
      provider: "SolanaRPC",
    });
  }
  let payload;
  try {
    payload = await res.json();
  } catch (err) {
    rpcCooldownUntil.set(host, Math.max(rpcCooldownUntil.get(host) ?? 0, Date.now() + 5_000));
    throw err;
  }
  if (payload.error) {
    if (payload.error.code === -32005) {
      const retrySec = parseRetryAfterSeconds(res.headers?.get("Retry-After"), respNow) ?? 5;
      rpcCooldownUntil.set(host, Math.max(rpcCooldownUntil.get(host) ?? 0, respNow + retrySec * 1000));
    }
    throw new UpstreamError(`Solana RPC ${method}: ${payload.error.message || JSON.stringify(payload.error)}`, {
      status: 502,
      code: "RPC_METHOD_ERROR",
      provider: "SolanaRPC",
    });
  }
  return payload.result;
}

export async function solanaRpc(method, params = [], rpcUrls = [SOLANA_MAINNET_RPC, SOLANA_MAINNET_FALLBACK_RPC], requestBudget) {
  const endpoints = Array.isArray(rpcUrls) ? rpcUrls.filter(Boolean) : [rpcUrls].filter(Boolean);
  let lastErr;

  for (const url of endpoints) {
    let endpoint;
    try {
      endpoint = new URL(url);
    } catch {
      continue;
    }
    const host = endpoint.hostname;
    try {
      const endpointKey = url === endpoint.origin || url === `${endpoint.origin}/`
        ? endpoint.origin : await rpcEndpointKey(url);
      const now = Date.now();
      assertRpcCooldownElapsed(host, now);
      if (!(verifiedGenesisByRpc.get(endpointKey) > now)) {
        const genesis = await fetchSolanaRpc(url, host, "getGenesisHash", [], requestBudget);
        if (genesis !== SOLANA_MAINNET_GENESIS_HASH) {
          throw new UpstreamError(`Unexpected Solana genesis hash for ${host}; Mainnet required`, {
            status: 503,
            code: "WRONG_SOLANA_NETWORK",
            provider: "SolanaRPC",
          });
        }
        verifiedGenesisByRpc.set(endpointKey, Date.now() + 600_000);
      }

      const result = method === "getGenesisHash"
        ? SOLANA_MAINNET_GENESIS_HASH
        : await fetchSolanaRpc(url, host, method, params, requestBudget);
      return { result, rpcHost: host, rpcUrl: url };
    } catch (err) {
      if (err?.code === "UPSTREAM_REDIRECT_BLOCKED" || err?.code === "RPC_SUBREQUEST_BUDGET_EXHAUSTED") throw err;
      lastErr = err;
    }
  }
  throw lastErr || new UpstreamError(`Solana RPC ${method} failed`, { status: 503, provider: "SolanaRPC" });
}

export async function assertSolanaMainnet(env = {}) {
  const { result: genesisHash, rpcUrl } = await solanaRpc("getGenesisHash", [], resolveMainnetRpcUrls(env));
  return { genesisHash, rpcUrl };
}

function validateMintAccount(account) {
  if (!account) return "Mint account not found on Solana Mainnet";
  const parsed = account.data?.parsed;
  if ((account.owner !== SPL_TOKEN_PROGRAM && account.owner !== SPL_TOKEN_2022_PROGRAM) || parsed?.type !== "mint") {
    return "Address is not an SPL Token or Token-2022 mint account";
  }
  const info = parsed.info;
  if (info?.isInitialized !== true) return "Malformed SPL mint: isInitialized must be true";
  for (const field of ["mintAuthority", "freezeAuthority"]) {
    if (!Object.hasOwn(info, field) || (info[field] !== null &&
      (typeof info[field] !== "string" || !isValidSolanaAddress(info[field])))) {
      return `Malformed SPL mint: ${field} must be null or a valid Solana address`;
    }
  }
  if (!Number.isInteger(info.decimals) || info.decimals < 0 || info.decimals > 18) {
    return "Malformed SPL mint: decimals must be an integer between 0 and 18";
  }
  if (typeof info.supply !== "string" || !/^\d+$/.test(info.supply)) {
    return "Malformed SPL mint: supply must be an unsigned integer";
  }
  return null;
}

async function mintCacheKey(mintAddress, primaryEndpoint) {
  return `${await rpcEndpointKey(primaryEndpoint)}:${mintAddress}`;
}

export async function getLatestObservedMintSlot(mintAddress, env = {}) {
  const cacheKey = await mintCacheKey(mintAddress, resolveMainnetRpcUrls(env)[0]);
  return getMintSlotWatermark(cacheKey);
}

function getMintSlotWatermark(cacheKey) {
  return Math.max(latestObservedSlotByMint.get(cacheKey) ?? 0, activeMintReads.get(cacheKey)?.slot ?? 0, getEndpointSlotFloor(cacheKey));
}

async function withMintCacheKeyPin(cacheKey, fn) {
  const latestSlot = getMintSlotWatermark(cacheKey);
  const active = activeMintReads.get(cacheKey) ?? { count: 0, slot: latestSlot };
  active.count++;
  active.slot = latestSlot;
  activeMintReads.set(cacheKey, active);
  try {
    return await fn(active);
  } finally {
    if (--active.count === 0 && activeMintReads.get(cacheKey) === active) activeMintReads.delete(cacheKey);
  }
}

export async function withObservedMintSlotPin(mintAddress, env = {}, fn) {
  if (!isValidSolanaAddress(mintAddress)) return await fn();
  const cacheKey = await mintCacheKey(mintAddress, resolveMainnetRpcUrls(env)[0]);
  return await withMintCacheKeyPin(cacheKey, () => fn());
}

export async function checkObservedMintSlotStaleness(mintAddress, snapshotSlot, env = {}) {
  if (!isValidSolanaAddress(mintAddress)) {
    return { stale: false, latestSlot: null, evicted: false };
  }
  const cacheKey = await mintCacheKey(mintAddress, resolveMainnetRpcUrls(env)[0]);
  return checkMintCacheKeyStaleness(cacheKey, snapshotSlot);
}

export async function createObservedMintSlotChecker(env = {}) {
  const endpointKey = await rpcEndpointKey(resolveMainnetRpcUrls(env)[0]);
  return (mintAddress, snapshotSlot) => isValidSolanaAddress(mintAddress)
    ? checkMintCacheKeyStaleness(`${endpointKey}:${mintAddress}`, snapshotSlot)
    : { stale: false, latestSlot: null, evicted: false };
}

function checkMintCacheKeyStaleness(cacheKey, snapshotSlot) {
  const active = activeMintReads.get(cacheKey);
  const known = latestObservedSlotByMint.get(cacheKey);
  const endpointFloor = getEndpointSlotFloor(cacheKey);
  const latestSlot = Math.max(active?.slot ?? 0, known ?? 0, endpointFloor);
  if (Number.isSafeInteger(snapshotSlot) && snapshotSlot > 0 && latestSlot > snapshotSlot) {
    return { stale: true, latestSlot, evicted: known === undefined && endpointFloor > snapshotSlot };
  }
  return { stale: false, latestSlot: latestSlot || null, evicted: false };
}

function isMintPaused({ owner, data: { parsed: { info } } }) {
  return owner === SPL_TOKEN_2022_PROGRAM && Array.isArray(info.extensions) && info.extensions.some(
    (e) => typeof e?.extension === "string" && ["pausableConfig", "pausable"].includes(e.extension.trim()) && e.state?.paused === true
  );
}

/**
 * Inspect an SPL Mint account live on Solana Mainnet RPC with strict fail-closed holder verification,
 * owner-level BigInt aggregation, and cryptographic on-chain DEX LP vault program verification.
 */
export async function inspectSolanaMintOnChain(
  mintAddress, env = {}, { throwOnHolderError = false, rpcRequestBudget } = {}
) {
  if (!isValidSolanaAddress(mintAddress)) {
    throw new UpstreamError(`Invalid Solana mint address: ${mintAddress}`, { status: 400, code: "INVALID_ADDRESS" });
  }
  const endpoints = resolveMainnetRpcUrls(env);
  const cacheKey = await mintCacheKey(mintAddress, endpoints[0]);

  // Preserve the slot watermark for overlapping reads even if the bounded history evicts this mint.
  return await withMintCacheKeyPin(cacheKey,
    (active) => readMintSnapshot(mintAddress, endpoints, cacheKey, active, { throwOnHolderError, rpcRequestBudget }));
}

async function readMintSnapshot(
  mintAddress, endpoints, cacheKey, active, { throwOnHolderError, rpcRequestBudget }
) {
  const { result: acctRes } = await solanaRpc(
    "getAccountInfo",
    [mintAddress, { encoding: "jsonParsed" }],
    endpoints, rpcRequestBudget
  );

  let mintAccount = acctRes?.value;
  let slot = acctRes?.context?.slot ?? null;
  recordObservedMintSlot(cacheKey, slot);
  const invalidMint = (error) => ({
    ...unavailableHolderData(error),
    found: false,
    isMintAccount: false,
    mint: mintAddress,
    slot,
    ownerProgram: mintAccount?.owner,
    top1HolderPct: null,
    top10HoldersPct: null,
    error,
  });

  const mintError = validateMintAccount(mintAccount);
  if (mintError) return invalidMint(mintError);

  let liveMintPaused = isMintPaused(mintAccount);
  let holderData;
  let holderReadError;
  if (BigInt(mintAccount.data.parsed.info.supply) === 0n) {
    holderData = zeroSupplyHolderData();
  } else {
    try {
      const initialSupply = BigInt(mintAccount.data.parsed.info.supply);
      let largestRes;
      let tokenAcctsRes;
      let topAccounts;
      let tokenAccountInfos;
      let snapshotMint;
      let snapshotZeroSupply = false;
      let validationError = null;
      for (let attempt = 0; attempt < 2; attempt++) {
        ({ result: largestRes } = await solanaRpc("getTokenLargestAccounts", [mintAddress], endpoints, rpcRequestBudget));
        const ls = largestRes?.context?.slot;
        recordObservedMintSlot(cacheKey, ls);
        topAccounts = Array.isArray(largestRes?.value) ? largestRes.value.slice(0, 20) : [];
        if (topAccounts.length === 0) break;
        ({ result: tokenAcctsRes } = await solanaRpc("getMultipleAccounts", [[mintAddress, ...topAccounts.map((a) => a.address)], { encoding: "jsonParsed" }], endpoints, rpcRequestBudget));
        const hs = tokenAcctsRes?.context?.slot;
        recordObservedMintSlot(cacheKey, hs);
        [snapshotMint, ...tokenAccountInfos] = Array.isArray(tokenAcctsRes?.value) ? tokenAcctsRes.value : [];
        const snapError = validateMintAccount(snapshotMint);
        if (snapError) throw new UpstreamError(`Invalid mint in Solana holder snapshot: ${snapError}`, { status: 503, code: "RPC_MALFORMED", provider: "SolanaRPC" });
        const snapshotSupply = BigInt(snapshotMint.data.parsed.info.supply);
        const snapshotPaused = isMintPaused(snapshotMint);
        const adoptPausedSnapshot = !liveMintPaused && snapshotPaused && Number.isSafeInteger(hs) && hs > 0 && hs >= slot;
        if (Number.isSafeInteger(hs) && hs > 0 && hs >= slot && snapshotSupply === 0n) {
          mintAccount = snapshotMint;
          slot = hs;
          snapshotZeroSupply = true;
          validationError = null;
          break;
        }
        if (adoptPausedSnapshot) {
          mintAccount = snapshotMint;
          slot = hs;
          liveMintPaused = true;
        }
        const slotValid = Number.isSafeInteger(ls) && ls > 0 && Number.isSafeInteger(hs) && hs > 0 && hs >= ls && hs - ls <= 50;
        validationError = !slotValid ? `Invalid holder snapshot slots: largest=${ls}, snapshot=${hs}` :
          hs < slot ? `Holder snapshot slot ${hs} is older than live mint slot ${slot}` :
          snapshotSupply !== initialSupply ? `Mint supply drift between initial lookup and holder snapshot at slots ${ls}->${hs}` :
          liveMintPaused && !snapshotPaused ? `Mint pause state drift between live lookup and holder snapshot at slots ${slot}->${hs}` : null;
        if (!validationError) {
        validationError = topAccounts.some((a, i) => typeof a?.amount !== "string" || !/^\d+$/.test(a.amount) ||
            (i > 0 && BigInt(topAccounts[i - 1].amount) < BigInt(a.amount)) ||
            typeof tokenAccountInfos[i]?.data?.parsed?.info?.tokenAmount?.amount !== "string" ||
            BigInt(a.amount) !== BigInt(tokenAccountInfos[i].data.parsed.info.tokenAmount.amount))
            ? `Largest-account balance/ranking drift at slots ${ls}->${hs}` : null;
        }
        if (!validationError || adoptPausedSnapshot || attempt === 1 || !slotValid || hs <= ls) break;
      }
      if (snapshotZeroSupply || validationError) {
        holderData = snapshotZeroSupply ? zeroSupplyHolderData() : unavailableHolderData(validationError, topAccounts?.length ?? 0);
        holderData.largestAccountsSlot = largestRes?.context?.slot ?? null;
        holderData.holderSnapshotSlot = tokenAcctsRes?.context?.slot ?? null;
        holderData.holderSlotDelta = Number.isSafeInteger(holderData.largestAccountsSlot) && Number.isSafeInteger(holderData.holderSnapshotSlot)
          ? holderData.holderSnapshotSlot - holderData.largestAccountsSlot
          : null;
      } else if (topAccounts.length === 0) {
        holderData = unavailableHolderData("getTokenLargestAccounts returned empty list for positive-supply mint");
      } else {
        const snapshotMintError = validateMintAccount(snapshotMint);
        if (snapshotMintError) {
          throw new UpstreamError(`Invalid mint in Solana holder snapshot: ${snapshotMintError}`, {
            status: 503, code: "RPC_MALFORMED", provider: "SolanaRPC",
          });
        }
        mintAccount = snapshotMint;
        slot = tokenAcctsRes?.context?.slot ?? null;
        const { supply, decimals } = snapshotMint.data.parsed.info;
        const uniqueOwners = [
          ...new Set(
            tokenAccountInfos
              .map((a) => a?.data?.parsed?.info?.owner)
              .filter((o) => typeof o === "string" && isValidSolanaAddress(o))
          ),
        ];
        const { result: ownerAcctsRes } = uniqueOwners.length > 0
          ? await solanaRpc(
              "getMultipleAccounts",
              [uniqueOwners, { encoding: "base64", dataSlice: { offset: 0, length: 0 } }],
              endpoints, rpcRequestBudget
            )
          : { result: { value: [] } };
        if (uniqueOwners.length > 0) verifyOwnerProofSlot(ownerAcctsRes, slot, cacheKey);
        const ownerInfos = Array.isArray(ownerAcctsRes?.value) ? ownerAcctsRes.value : [];
        if (ownerInfos.length !== uniqueOwners.length) {
          throw new Error("Owner program lookup count mismatch");
        }
        const ownerAccountInfosByAddress = new Map();
        for (let i = 0; i < uniqueOwners.length; i++) {
          ownerAccountInfosByAddress.set(uniqueOwners[i], ownerInfos[i]);
        }

        const candidateOwners = uniqueOwners.filter((owner) =>
          DEX_POOL_LAYOUTS.has(ownerAccountInfosByAddress.get(owner)?.owner)
        );
        if (candidateOwners.length > 0) {
          const { result } = await solanaRpc(
            "getMultipleAccounts",
            [candidateOwners, { encoding: "base64" }],
            endpoints, rpcRequestBudget
          );
          verifyOwnerProofSlot(result, slot, cacheKey);
          if (!Array.isArray(result?.value) || result.value.length !== candidateOwners.length) {
            throw new Error("DEX pool account lookup count mismatch");
          }
          for (const [i, owner] of candidateOwners.entries()) {
            ownerAccountInfosByAddress.set(owner, result.value[i]);
          }
        }

        holderData = aggregateHoldersByOwner({
          supplyRawBig: BigInt(supply),
          decimals,
          largestAccounts: topAccounts,
          tokenAccountInfos,
          ownerAccountInfosByAddress,
          mintAddress,
          mintOwnerProgram: snapshotMint.owner,
          largestAccountsSlot: largestRes.context.slot,
          holderSnapshotSlot: tokenAcctsRes.context.slot,
        });
      }
    } catch (err) {
      if (throwOnHolderError) throw err;
      holderReadError = err;
      holderData = {
        holderCheckStatus: "UNAVAILABLE",
        holderCheckError: String(err?.message || err),
        rawTop10AccountsPct: null,
        ownerGroupedTop10Pct: null,
        nonLpTop10OwnersPct: null,
        nonLpTop1OwnerPct: null,
        lpVaultSupplyPct: null,
        multiAccountOwnersCount: 0,
        sampledTokenAccounts: 0,
        uniqueOwnersSampled: 0,
        ownerGroupedTopHolders: [],
        lpVaultProofs: [],
      };
    }
  }

  const latestSlot = Math.max(latestObservedSlotByMint.get(cacheKey) ?? 0, active.slot, getEndpointSlotFloor(cacheKey));
  if (slot < latestSlot && holderData.holderCheckStatus !== "UNAVAILABLE" && holderData.holderCheckStatus !== "NO_SUPPLY") {
    const { largestAccountsSlot, holderSnapshotSlot, holderSlotDelta, sampledTokenAccounts, nonLpTop10OwnersPct } = holderData;
    holderData = {
      ...unavailableHolderData(`Mint snapshot slot ${slot} is older than observed slot ${latestSlot}`, sampledTokenAccounts),
      largestAccountsSlot,
      holderSnapshotSlot,
      holderSlotDelta,
      ...(holderData.holderCheckStatus === "VERIFIED" && !holderData.holderSampleTruncated && nonLpTop10OwnersPct >= 45
        ? { staleWhaleTop10Pct: nonLpTop10OwnersPct }
        : {}),
    };
  }

  const { owner: ownerProgram, data: { parsed: { info } } } = mintAccount;
  const { decimals } = info;
  const isToken2022 = ownerProgram === SPL_TOKEN_2022_PROGRAM;
  const rawExtensions = isToken2022 && Array.isArray(info.extensions) ? info.extensions : [];
  const auditedExtensionNames = new Set(AUDITED_TOKEN2022_EXTENSIONS);
  const transferFeeConfigBps = (state) => {
    if (!state || typeof state !== "object" || Array.isArray(state)) return null;
    let maxBps = null;
    for (const field of ["newerTransferFee", "olderTransferFee"]) {
      const fee = state[field];
      if (!fee || typeof fee !== "object" || Array.isArray(fee)) return null;
      const bps = fee.transferFeeBasisPoints;
      if (!Number.isInteger(bps) || bps < 0 || bps > 10_000) return null;
      maxBps = Math.max(maxBps ?? 0, bps);
    }
    return maxBps;
  };
  const extensionEntryValid = (e) => {
    if (!e || typeof e !== "object" || Array.isArray(e) || typeof e.extension !== "string") return false;
    const extName = e.extension.trim();
    if (!auditedExtensionNames.has(extName)) return false;
    if (extName === "pausableConfig" || extName === "pausable")
      return e.state && typeof e.state === "object" && !Array.isArray(e.state) && typeof e.state.paused === "boolean";
    if (extName === "defaultAccountState")
      return e.state && typeof e.state === "object" && !Array.isArray(e.state) && typeof e.state.accountState === "string" && ["initialized", "frozen"].includes(e.state.accountState.trim().toLowerCase());
    if (extName === "transferFeeConfig") return transferFeeConfigBps(e.state) !== null;
    return true;
  };
  const extensionsVerified = !isToken2022 || (Array.isArray(info.extensions) && rawExtensions.every(extensionEntryValid)) ||
    (info.extensions === undefined && mintAccount.space === 82);
  const unsupportedExtensions = rawExtensions
    .map((e) => typeof e?.extension === "string" && e.extension.trim() ? e.extension.trim() : "<missing extension name>")
    .filter((name) => !auditedExtensionNames.has(name));
  const extensionsError = extensionsVerified ? null : unsupportedExtensions.length > 0
    ? `Unsupported or unverified Token-2022 extension(s): ${[...new Set(unsupportedExtensions)].join(", ")}`
    : info.extensions === undefined
    ? `Token-2022 extensions missing without exact base Mint space 82 (space=${mintAccount.space ?? "unknown"})`
    : !Array.isArray(info.extensions) ? "Token-2022 info.extensions is not an array"
      : "Token-2022 info.extensions contains a missing, malformed, or unparseable entry";
  const extensions = rawExtensions.map((e) => typeof e?.extension === "string" && e.extension.trim() ? e.extension.trim() : "unknown");
  const transferFees = rawExtensions
    .filter((_, index) => extensions[index] === "transferFeeConfig")
    .map((entry) => transferFeeConfigBps(entry.state));
  const transferFeeBps = transferFees.length > 0 && !transferFees.includes(null)
    ? transferFees.reduce((max, bps) => Math.max(max, bps), 0)
    : null;
  const defaultAccountStateFrozen = rawExtensions.some(
    (e) => typeof e?.extension === "string" && e.extension.trim() === "defaultAccountState" && String(e?.state?.accountState || "").trim().toLowerCase() === "frozen"
  );
  const mintPaused = isMintPaused(mintAccount);
  const nonTransferable = isToken2022 && extensions.includes("nonTransferable");
  const largestHolders = holderData.ownerGroupedTopHolders.slice(0, 5).map((h) => ({
    address: h.owner,
    ownerProgram: h.ownerProgram,
    isVerifiedLpVault: h.isVerifiedLpVault,
    dexLabel: h.dexLabel,
    tokenAccountCount: h.tokenAccountCount,
    uiAmount: h.uiAmount,
    pctOfSupply: h.pctOfSupply,
  }));

  const snapshot = {
    found: true,
    isMintAccount: true,
    mint: mintAddress,
    slot,
    ownerProgram,
    tokenStandard: isToken2022 ? "SPL Token-2022" : "SPL Token",
    isToken2022,
    isInitialized: true,
    decimals,
    supplyRaw: BigInt(info.supply).toString(),
    uiSupply: bigIntToUiNumber(BigInt(info.supply), decimals),
    mintAuthority: info.mintAuthority,
    freezeAuthority: info.freezeAuthority,
    mintAuthorityRevoked: info.mintAuthority === null,
    freezeAuthorityRevoked: info.freezeAuthority === null,
    extensions,
    extensionsVerified,
    extensionsError,
    transferFeeBps,
    largestAccountsSlot: holderData.largestAccountsSlot ?? null,
    holderSnapshotSlot: holderData.holderSnapshotSlot ?? null,
    holderSlotDelta: holderData.holderSlotDelta ?? null,
    defaultAccountStateFrozen,
    mintPaused,
    nonTransferable,
    ...holderData,
    top1HolderPct: holderData.nonLpTop1OwnerPct,
    top10HoldersPct: holderData.nonLpTop10OwnersPct,
    largestHolders,
  };
  if (holderReadError) {
    Object.defineProperty(snapshot, "holderReadError", { value: holderReadError });
  }
  return snapshot;
}

/**
 * Inspect any public Solana wallet's SOL + SPL + Token-2022 holdings (read-only, fail-closed on RPC errors).
 */
export async function inspectSolanaWalletHoldings(walletAddress, env = {}) {
  if (!isValidSolanaAddress(walletAddress)) {
    throw new UpstreamError(`Invalid Solana wallet address: ${walletAddress}`, { status: 400, code: "INVALID_ADDRESS" });
  }
  const endpoints = resolveMainnetRpcUrls(env);

  const [balOut, splOut, t22Out] = await Promise.all([
    solanaRpc("getBalance", [walletAddress], endpoints),
    solanaRpc(
      "getTokenAccountsByOwner",
      [walletAddress, { programId: SPL_TOKEN_PROGRAM }, { encoding: "jsonParsed" }],
      endpoints
    ),
    solanaRpc(
      "getTokenAccountsByOwner",
      [walletAddress, { programId: SPL_TOKEN_2022_PROGRAM }, { encoding: "jsonParsed" }],
      endpoints
    ),
  ]);

  const balRes = balOut.result;
  if (!Array.isArray(splOut.result?.value) || !Array.isArray(t22Out.result?.value) ||
      typeof balRes?.value !== "number" || !Number.isFinite(balRes.value) || balRes.value < 0) {
    throw new UpstreamError("Solana RPC returned malformed wallet account response", {
      status: 503, code: "RPC_MALFORMED", provider: "SolanaRPC",
    });
  }
  const solBalance = balRes.value / 1e9;
  const byMint = new Map();

  for (const [programLabel, program, resObj] of [
    ["SPL Token", SPL_TOKEN_PROGRAM, splOut.result],
    ["SPL Token-2022", SPL_TOKEN_2022_PROGRAM, t22Out.result],
  ]) {
    for (const item of resObj.value) {
      const parsed = item?.account?.data?.parsed;
      const info = parsed?.info;
      const { amount, decimals } = info?.tokenAmount ?? {};
      if (item?.account?.owner !== program || info?.owner !== walletAddress ||
          parsed?.type !== "account" || typeof info?.mint !== "string" || !isValidSolanaAddress(info.mint) ||
          typeof amount !== "string" || !/^\d+$/.test(amount) ||
          !Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
        throw new UpstreamError("Solana RPC returned malformed wallet account response", {
          status: 503, code: "RPC_MALFORMED", provider: "SolanaRPC",
        });
      }
      const rawBig = BigInt(amount);
      if (rawBig <= 0n) continue;
      const prev = byMint.get(info.mint);
      const nextRaw = (prev?.amountRawBig || 0n) + rawBig;
      byMint.set(info.mint, {
        mint: info.mint,
        tokenStandard: programLabel,
        decimals,
        amountRawBig: nextRaw,
        amountRaw: nextRaw.toString(),
        uiAmount: bigIntToUiNumber(nextRaw, decimals),
      });
    }
  }

  const holdings = [...byMint.values()].map(({ amountRawBig, ...rest }) => rest);

  return {
    wallet: walletAddress,
    slot: balRes?.context?.slot ?? null,
    solBalance: Number(solBalance.toFixed(6)),
    splAccountsVerified: true,
    token2022AccountsVerified: true,
    tokenCount: holdings.length,
    holdings,
  };
}

/**
 * Fetch latest Solana Mainnet finalized blockhash, verify Mainnet genesis hash,
 * build unsigned SPL Memo v2 transaction, and optionally simulate strictly on Solana Mainnet.
 * prepareMemoText can refresh the memo against request state after fetching the blockhash.
 */
export async function buildVerifiedMainnetAttestationTx({ feePayerBase58, memoText, prepareMemoText, simulate = false, env = {} }) {
  if (!isValidSolanaAddress(feePayerBase58)) {
    throw new UpstreamError(`Invalid Solana signer address: ${feePayerBase58}`, { status: 400, code: "INVALID_ADDRESS" });
  }
  const { genesisHash, rpcUrl } = await assertSolanaMainnet(env);
  const endpoints = [rpcUrl, ...resolveMainnetRpcUrls(env).filter((u) => u !== rpcUrl)];

  const { result: bhRes } = await solanaRpc("getLatestBlockhash", [{ commitment: "finalized" }], endpoints);
  const recentBlockhash = bhRes?.value?.blockhash;
  if (!recentBlockhash) {
    throw new UpstreamError("Failed to fetch Solana Mainnet latest blockhash", { status: 503, provider: "SolanaRPC" });
  }

  const tx = buildUnsignedMemoTransaction({
    feePayerBase58,
    recentBlockhashBase58: recentBlockhash,
    memoText: prepareMemoText ? await prepareMemoText() : memoText,
  });

  let simulation = null;
  if (simulate) {
    const { result: simRes } = await solanaRpc(
      "simulateTransaction",
      [tx.transactionBase64, { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true }],
      endpoints
    );
    const val = simRes?.value;
    if (!val || typeof val !== "object" || !Object.hasOwn(val, "err") || !Array.isArray(val.logs)) {
      throw new UpstreamError("Solana Mainnet simulateTransaction returned malformed response (expected value.err and a logs array)", {
        status: 503,
        code: "SIMULATION_MALFORMED",
        provider: "SolanaRPC",
      });
    }
    simulation = {
      err: val.err,
      ok: val.err === null,
      unitsConsumed: val.unitsConsumed ?? null,
      logs: val.logs,
    };
  }

  return {
    network: "solana-mainnet-beta",
    caip2: SOLANA_MAINNET_CAIP2,
    genesisHash,
    recentBlockhash,
    lastValidBlockHeight: bhRes?.value?.lastValidBlockHeight ?? null,
    ...tx,
    simulation,
  };
}
