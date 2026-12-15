/**
 * CoinGecko v3 & CoinGecko On-Chain (Analyst+ / Demo / Public) Solana API Client.
 * - Plain-value short-TTL cache only (zero cross-request Promise sharing).
 * - Per-hostname RFC 9110 Retry-After cooldowns on HTTP 429 / 503.
 * - Nullable observed metrics (never coerces missing liquidity/volume/GT score to 0 or "Verified").
 *
 * Attribution: Data provided by CoinGecko (https://www.coingecko.com/en/api)
 */

const UA = "SolTailGuardian/6.1 (+https://github.com/duybao01/soltail-guardian)";
const memCache = new Map();
const hostCooldownUntil = new Map();
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function hasBase58DecodedLength(value, expectedLength) {
  if (typeof value !== "string" || !value || [...value].some((char) => !BASE58_ALPHABET.includes(char))) return false;
  let decoded = 0n;
  for (const char of value) decoded = decoded * 58n + BigInt(BASE58_ALPHABET.indexOf(char));
  let byteLength = 0;
  while (decoded > 0n) { byteLength++; decoded >>= 8n; }
  for (const char of value) { if (char !== "1") break; byteLength++; }
  return byteLength === expectedLength;
}

export const COINGECKO_ATTRIBUTION = Object.freeze({
  provider: "CoinGecko",
  text: "Data provided by CoinGecko",
  url: "https://www.coingecko.com/en/api",
  onchainUrl: "https://www.geckoterminal.com/solana/pools",
});

export class UpstreamError extends Error {
  constructor(message, { status = 502, retryAfter = null, code = "UPSTREAM_ERROR", provider = "CoinGecko" } = {}) {
    super(message);
    this.name = "UpstreamError";
    this.status = status;
    this.retryAfter = retryAfter;
    this.code = code;
    this.provider = provider;
  }
}

export function parseObservedNumber(value) {
  if (typeof value !== "number" && (typeof value !== "string" || !value.trim())) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

export function finiteNonNegative(value) {
  const n = parseObservedNumber(value);
  return n !== null && n >= 0 ? n : null;
}

const HTTP_DATE_MONTHS = new Map([
  ["Jan", 0], ["Feb", 1], ["Mar", 2], ["Apr", 3], ["May", 4], ["Jun", 5],
  ["Jul", 6], ["Aug", 7], ["Sep", 8], ["Oct", 9], ["Nov", 10], ["Dec", 11],
]);
const HTTP_DATE_DAYS = new Map([
  ["Sun", 0], ["Sunday", 0], ["Mon", 1], ["Monday", 1], ["Tue", 2], ["Tuesday", 2],
  ["Wed", 3], ["Wednesday", 3], ["Thu", 4], ["Thursday", 4], ["Fri", 5], ["Friday", 5],
  ["Sat", 6], ["Saturday", 6],
]);

function parseStrictHttpDateMs(weekday, year, monthName, day, hour, minute, second) {
  const month = HTTP_DATE_MONTHS.get(monthName);
  const expectedDay = HTTP_DATE_DAYS.get(weekday);
  if (month === undefined || expectedDay === undefined || hour > 23 || minute > 59 || second > 60) return null;
  if (second === 60 && (hour !== 23 || minute !== 59)) return null;
  const leapMs = second === 60 ? 1000 : 0;
  const ms = Date.UTC(year, month, day, hour, minute, Math.min(second, 59));
  const check = new Date(ms);
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month || check.getUTCDate() !== day ||
      check.getUTCDay() !== expectedDay) {
    return null;
  }
  return ms + leapMs;
}

export function parseRetryAfterSeconds(headerValue, nowMs = Date.now()) {
  const raw = String(headerValue ?? "").trim();
  if (!raw) return null;
  if (/^\d+$/.test(raw)) {
    const secs = Number(raw);
    return Number.isSafeInteger(secs) ? secs : null;
  }

  const imf = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/.exec(raw);
  const rfc850 = /^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), (\d{2})-([A-Z][a-z]{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) GMT$/.exec(raw);
  const asctime = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) ( \d|\d{2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/.exec(raw);
  let dateMs = null;
  if (imf) {
    dateMs = parseStrictHttpDateMs(imf[1], Number(imf[4]), imf[3], Number(imf[2]), Number(imf[5]), Number(imf[6]), Number(imf[7]));
  } else if (asctime) {
    dateMs = parseStrictHttpDateMs(asctime[1], Number(asctime[7]), asctime[2], Number(asctime[3].trim()), Number(asctime[4]), Number(asctime[5]), Number(asctime[6]));
  } else if (rfc850) {
    const month = HTTP_DATE_MONTHS.get(rfc850[3]);
    if (month === undefined) return null;
    const day = Number(rfc850[2]);
    const hour = Number(rfc850[5]);
    const minute = Number(rfc850[6]);
    const second = Number(rfc850[7]);
    const limit = new Date(nowMs);
    limit.setUTCFullYear(limit.getUTCFullYear() + 50);
    const lastYear = limit.getUTCFullYear();
    let year = lastYear - ((lastYear - Number(rfc850[4]) + 100) % 100);
    const approxMs = Date.UTC(year, month, day, hour, minute, Math.min(second, 59)) + (second === 60 ? 1000 : 0);
    if (approxMs > limit.getTime()) year -= 100;
    dateMs = parseStrictHttpDateMs(rfc850[1], year, rfc850[3], day, hour, minute, second);
  }
  return Number.isFinite(dateMs) ? Math.max(0, Math.ceil((dateMs - nowMs) / 1000)) : null;
}

export function clearCoingeckoState() {
  memCache.clear();
  hostCooldownUntil.clear();
}

export async function fetchPoolRecentTrades(poolAddress, env = {}) {
  const pool = String(poolAddress ?? "").trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(pool)) throw new UpstreamError("Invalid Solana pool address", { status: 400, code: "INVALID_ADDRESS" });
  const cfg = buildConfig(env);
  const path = `/networks/solana/pools/${encodeURIComponent(pool)}/trades`;
  const endpoint = `/onchain${path}`;
  const bases = cfg.tier === "pro"
    ? [{ base: "https://pro-api.coingecko.com/api/v3/onchain", headers: { "x-cg-pro-api-key": cfg.apiKey }, source: "coingecko-pro-onchain-trades" }, { base: "https://api.geckoterminal.com/api/v2", headers: {}, source: "geckoterminal-trades-fallback" }]
    : [{ base: cgBase(cfg).onchain, headers: cgBase(cfg).headers, source: "coingecko-onchain-trades" }];
  for (let i = 0; i < bases.length; i++) {
    const candidate = bases[i];
    try {
      const { data } = await fetchUpstreamJson(`${candidate.base}${path}`, candidate.headers, { ttlMs: 15_000 });
      const trades = [];
      const malformed = [];
      for (const [index, row] of (Array.isArray(data?.data) ? data.data : []).entries()) {
        const a = row?.attributes;
        const volumeUsd = typeof a?.volume_in_usd === "number" ? a.volume_in_usd : (typeof a?.volume_in_usd === "string" && a.volume_in_usd.trim() ? Number(a.volume_in_usd) : NaN);
        const timestamp = typeof a?.block_timestamp === "string" && Number.isFinite(Date.parse(a.block_timestamp)) ? a.block_timestamp : null;
        if (!hasBase58DecodedLength(a?.tx_hash, 64) || !hasBase58DecodedLength(a?.tx_from_address, 32) || !["buy", "sell"].includes(a?.kind) || !Number.isFinite(volumeUsd) || volumeUsd <= 0 || !timestamp) { malformed.push(index); continue; }
        trades.push({ txHash: a.tx_hash, trader: a.tx_from_address, kind: a.kind, volumeUsd, timestamp });
      }
      return { status: trades.length ? "AVAILABLE" : "UNAVAILABLE", source: candidate.source, tier: cfg.tier, endpoint, poolAddress: pool, trades, malformedTradeIndexes: malformed, reason: trades.length ? null : "No valid trades returned" };
    } catch (err) {
      if (i + 1 < bases.length && ![404, 429, 503].includes(err?.status) && err?.code !== "UPSTREAM_REDIRECT_BLOCKED") continue;
      return { status: "UNAVAILABLE", source: `${candidate.source}-unavailable`, tier: cfg.tier, endpoint, poolAddress: pool, trades: [], reason: String(err?.message || err), httpStatus: err?.status ?? null };
    }
  }
  return { status: "UNAVAILABLE", source: "coingecko-onchain-trades-unavailable", tier: cfg.tier, endpoint, poolAddress: pool, trades: [], reason: "No eligible upstream" };
}

function getCache(key) {
  const hit = memCache.get(key);
  if (!hit) return null;
  if (Date.now() > hit.expiresAt) {
    memCache.delete(key);
    return null;
  }
  return hit.value;
}

function setCache(key, value, ttlMs = 45_000) {
  if (memCache.size > 200) {
    const firstKey = memCache.keys().next().value;
    if (firstKey) memCache.delete(firstKey);
  }
  memCache.set(key, { value, expiresAt: Date.now() + ttlMs });
}

export function buildConfig(env = {}) {
  const apiKey = String(env?.COINGECKO_API_KEY || "").trim();
  const rawTier = String(env?.COINGECKO_API_TIER || "").trim().toLowerCase();
  const tier = apiKey ? (rawTier === "demo" ? "demo" : "pro") : "public";
  return { apiKey, tier, proKeyMissing: rawTier === "pro" && !apiKey };
}

function cgBase(cfg) {
  if (cfg.tier === "pro") {
    return {
      v3: "https://pro-api.coingecko.com/api/v3",
      onchain: "https://pro-api.coingecko.com/api/v3/onchain",
      headers: { "x-cg-pro-api-key": cfg.apiKey },
    };
  }
  if (cfg.tier === "demo") {
    return {
      v3: "https://api.coingecko.com/api/v3",
      onchain: "https://api.coingecko.com/api/v3/onchain",
      headers: { "x-cg-demo-api-key": cfg.apiKey },
    };
  }
  return {
    v3: "https://api.coingecko.com/api/v3",
    onchain: "https://api.geckoterminal.com/api/v2",
    headers: {},
  };
}

export async function fetchUpstreamJson(url, headers = {}, { ttlMs = 45_000, provider = "CoinGecko" } = {}) {
  const parsedUrl = new URL(url);
  const host = parsedUrl.hostname;
  const now = Date.now();
  const tierTag = headers["x-cg-pro-api-key"] ? "pro" : headers["x-cg-demo-api-key"] ? "demo" : "pub";
  const cacheKey = `${url}|${tierTag}`;

  if (ttlMs > 0) {
    const cached = getCache(cacheKey);
    if (cached !== null) return { data: cached, cached: true };
  }

  const cooldownUntil = hostCooldownUntil.get(host) || 0;
  if (cooldownUntil > now) {
    const retryAfter = Math.max(1, Math.ceil((cooldownUntil - now) / 1000));
    throw new UpstreamError(`${provider} cooldown active for ${host} (${retryAfter}s remaining)`, {
      status: 429,
      retryAfter,
      code: "UPSTREAM_RATE_LIMITED",
      provider,
    });
  }

  const res = await fetch(url, {
    headers: {
      Accept: "application/json",
      "User-Agent": UA,
      ...headers,
    },
    signal: AbortSignal.timeout(10_000),
    redirect: "manual",
  });
  if (res.status >= 300 && res.status < 400) {
    throw new UpstreamError("Upstream returned unexpected HTTP redirect", {
      status: 502, code: "UPSTREAM_REDIRECT_BLOCKED",
    });
  }
  const respNow = Date.now();

  if (res.status === 429 || res.status === 503) {
    const retrySec = parseRetryAfterSeconds(res.headers?.get("Retry-After"), respNow) ?? (res.status === 429 ? 15 : 5);
    const until = respNow + retrySec * 1000;
    const effectiveUntil = Math.max(hostCooldownUntil.get(host) ?? 0, until);
    hostCooldownUntil.set(host, effectiveUntil);
    const effectiveRetrySec = Math.max(retrySec, Math.ceil((effectiveUntil - respNow) / 1000));
    throw new UpstreamError(`${provider} HTTP ${res.status} (${host}); retry after ${effectiveRetrySec}s`, {
      status: res.status,
      retryAfter: effectiveRetrySec,
      code: res.status === 429 ? "UPSTREAM_RATE_LIMITED" : "UPSTREAM_UNAVAILABLE",
      provider,
    });
  }

  if (!res.ok) {
    throw new UpstreamError(`${provider} HTTP ${res.status} (${host})`, {
      status: res.status,
      code: res.status === 404 ? "UPSTREAM_NOT_FOUND" : "UPSTREAM_ERROR",
      provider,
    });
  }

  const data = await res.json();
  if (ttlMs > 0) setCache(cacheKey, data, ttlMs);
  return { data, cached: false };
}

/**
 * Fetch CoinGecko On-Chain Token Info & GT Security Metadata (`/onchain/networks/solana/tokens/{mint}/info`).
 */
export async function getTokenOnchainInfo(mint, env = {}) {
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const endpoint = "/onchain/networks/solana/tokens/{mint}/info";
  const url = `${base.onchain}/networks/solana/tokens/${encodeURIComponent(mint)}/info`;
  try {
    const { data, cached } = await fetchUpstreamJson(url, base.headers, { ttlMs: 120_000 });
    const attr = data?.data?.attributes || {};
    return {
      status: "AVAILABLE",
      source: cfg.tier === "pro" ? "coingecko-pro-onchain-info" : cfg.tier === "demo" ? "coingecko-demo-onchain-info" : "geckoterminal-info",
      endpoint,
      cached,
      mint,
      name: attr.name || null,
      symbol: attr.symbol || null,
      coingeckoCoinId: attr.coingecko_coin_id || null,
      gtScore: parseObservedNumber(attr.gt_score),
      websites: Array.isArray(attr.websites) ? attr.websites : [],
      twitterHandle: attr.twitter_handle || null,
      discordUrl: attr.discord_url || null,
      telegramHandle: attr.telegram_handle || null,
      description: attr.description ? String(attr.description).slice(0, 320) : null,
      imageUrl: attr.image_url || null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  } catch (err) {
    return {
      status: "UNAVAILABLE",
      source: "coingecko-onchain-info-unavailable",
      endpoint,
      mint,
      gtScore: null,
      error: String(err?.message || err),
      httpStatus: err?.status ?? null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  }
}

/**
 * Fetch CoinGecko Analyst+ On-Chain Top Holders (`/onchain/networks/solana/tokens/{mint}/top_holders`).
 * Never fabricates holder rows when non-Pro tier or upstream fails.
 */
export async function getTokenTopHolders(mint, env = {}) {
  const cfg = buildConfig(env);
  const endpoint = "/onchain/networks/solana/tokens/{mint}/top_holders";
  if (cfg.tier !== "pro") {
    return {
      status: "UNAVAILABLE",
      source: "coingecko-onchain-top-holders-unavailable",
      tier: cfg.tier,
      endpoint,
      mint,
      reason: "CoinGecko Analyst/Pro API key required for /onchain/networks/solana/tokens/{mint}/top_holders",
      lastUpdatedAt: null,
      holdersCount: 0,
      top10Pct: null,
      holders: [],
      attribution: COINGECKO_ATTRIBUTION,
    };
  }

  const base = cgBase(cfg);
  const url = `${base.onchain}/networks/solana/tokens/${encodeURIComponent(mint)}/top_holders`;
  try {
    const { data, cached } = await fetchUpstreamJson(url, base.headers, { ttlMs: 60_000 });
    const attr = data?.data?.attributes || {};
    const rawHolders = Array.isArray(attr.holders) ? attr.holders : [];
    const holders = rawHolders.slice(0, 20).map((h, idx) => ({
      rank: parseObservedNumber(h?.rank) ?? idx + 1,
      address: String(h?.address || "").trim(),
      label: h?.label ? String(h.label).trim() : null,
      amount: h?.amount != null ? String(h.amount) : null,
      percentage: finiteNonNegative(h?.percentage),
      valueUsd: finiteNonNegative(h?.value),
    })).filter((h) => Boolean(h.address));

    const top10WithPct = holders.slice(0, 10).filter((h) => h.percentage !== null);
    const top10Pct = top10WithPct.length > 0
      ? Number(top10WithPct.reduce((sum, h) => sum + h.percentage, 0).toFixed(2))
      : null;

    return {
      status: holders.length > 0 ? "AVAILABLE" : "UNAVAILABLE",
      source: "coingecko-pro-onchain-top-holders",
      tier: cfg.tier,
      endpoint,
      cached,
      mint,
      lastUpdatedAt: attr.last_updated_at || attr.last_updated_timestamp || null,
      holdersCount: holders.length,
      top10Pct,
      holders: holders.slice(0, 10),
      reason: holders.length > 0 ? null : "CoinGecko returned empty top_holders list for this mint",
      attribution: COINGECKO_ATTRIBUTION,
    };
  } catch (err) {
    return {
      status: "UNAVAILABLE",
      source: "coingecko-pro-onchain-top-holders-unavailable",
      tier: cfg.tier,
      endpoint,
      mint,
      lastUpdatedAt: null,
      holdersCount: 0,
      top10Pct: null,
      holders: [],
      reason: String(err?.message || err),
      httpStatus: err?.status ?? null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  }
}

/**
 * Fetch CoinGecko Analyst+ On-Chain Historical Holder Count Chart (`/onchain/networks/solana/tokens/{mint}/holders_chart?days=7`).
 */
export async function getTokenHoldersChart(mint, days = 7, env = {}) {
  const cfg = buildConfig(env);
  const safeDays = [7, 30].includes(Number(days)) ? Number(days) : 7;
  const endpoint = `/onchain/networks/solana/tokens/{mint}/holders_chart?days=${safeDays}`;
  if (cfg.tier !== "pro") {
    const holderChartError = cfg.proKeyMissing
      ? "COINGECKO_API_TIER=pro is configured without COINGECKO_API_KEY; required Pro holder-chart check could not run"
      : null;
    return {
      status: "UNAVAILABLE",
      source: "coingecko-onchain-holders-chart-unavailable",
      holderChartStatus: cfg.proKeyMissing ? "UNAVAILABLE" : "NOT_REQUESTED",
      holderChartError,
      tier: cfg.tier,
      endpoint,
      mint,
      days: safeDays,
      reason: holderChartError ?? "CoinGecko Analyst/Pro API key required for /holders_chart",
      pointCount: 0,
      startCount: null,
      latestCount: null,
      deltaCount: null,
      deltaPct: null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  }

  const base = cgBase(cfg);
  const url = `${base.onchain}/networks/solana/tokens/${encodeURIComponent(mint)}/holders_chart?days=${safeDays}`;
  try {
    const { data, cached } = await fetchUpstreamJson(url, base.headers, { ttlMs: 120_000 });
    const rawSeries = Array.isArray(data?.data?.attributes?.token_holders_list)
      ? data.data.attributes.token_holders_list
      : [];
    const points = rawSeries
      .map((entry) => {
        if (!Array.isArray(entry) || entry.length < 2) return null;
        const rawTs = entry[0];
        const tsNum = parseObservedNumber(rawTs);
        const ts = tsNum !== null ? tsNum : Date.parse(String(rawTs || ""));
        const count = finiteNonNegative(entry[1]);
        if (!Number.isFinite(ts) || count === null) return null;
        return { timestamp: ts, holders: Math.round(count) };
      })
      .filter(Boolean)
      .sort((a, b) => a.timestamp - b.timestamp);

    if (points.length === 0) {
      return {
        status: "UNAVAILABLE",
        source: "coingecko-pro-onchain-holders-chart",
        tier: cfg.tier,
        endpoint,
        cached,
        mint,
        days: safeDays,
        reason: "CoinGecko returned no historical holder points for this mint",
        holderChartStatus: "UNAVAILABLE",
        holderChartError: "CoinGecko returned no historical holder points for this mint",
        pointCount: 0,
        startCount: null,
        latestCount: null,
        deltaCount: null,
        deltaPct: null,
        attribution: COINGECKO_ATTRIBUTION,
      };
    }

    const startCount = points[0].holders;
    const latestCount = points[points.length - 1].holders;
    const deltaCount = latestCount - startCount;
    const deltaPct = startCount > 0 ? Number(((deltaCount / startCount) * 100).toFixed(2)) : null;

    return {
      status: "AVAILABLE",
      source: "coingecko-pro-onchain-holders-chart",
      tier: cfg.tier,
      endpoint,
      cached,
      mint,
      days: safeDays,
      reason: null,
      holderChartStatus: "AVAILABLE",
      holderChartError: null,
      pointCount: points.length,
      startCount,
      latestCount,
      deltaCount,
      deltaPct,
      attribution: COINGECKO_ATTRIBUTION,
    };
  } catch (err) {
    const reason = String(err?.message || err);
    return {
      status: "UNAVAILABLE",
      source: "coingecko-pro-onchain-holders-chart-unavailable",
      holderChartStatus: "UNAVAILABLE",
      holderChartError: reason,
      tier: cfg.tier,
      endpoint,
      mint,
      days: safeDays,
      reason,
      httpStatus: err?.status ?? null,
      pointCount: 0,
      startCount: null,
      latestCount: null,
      deltaCount: null,
      deltaPct: null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  }
}

/**
 * Fetch benchmark Solana ecosystem prices from CoinGecko API v3 (`simple/price`).
 */
export async function getSolanaBenchmarks(env = {}) {
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const ids = "solana,usd-coin,jupiter-exchange-solana,jito-governance-token,raydium,bonk,pyth-network";
  const url = `${base.v3}/simple/price?ids=${ids}&vs_currencies=usd&include_24hr_change=true&include_24hr_vol=true&include_market_cap=true`;
  try {
    const { data, cached } = await fetchUpstreamJson(url, base.headers, { ttlMs: 60_000 });
    return { source: cfg.tier === "pro" ? "coingecko-pro-v3" : cfg.tier === "demo" ? "coingecko-demo-v3" : "coingecko-v3", cached, prices: data };
  } catch (err) {
    if (cfg.tier === "pro" && err?.status !== 429 && err?.code !== "UPSTREAM_REDIRECT_BLOCKED") {
      const { data, cached } = await fetchUpstreamJson(
        `https://api.coingecko.com/api/v3/simple/price?ids=${ids}&vs_currencies=usd&include_24hr_change=true&include_24hr_vol=true`,
        {},
        { ttlMs: 60_000 }
      );
      return { source: "coingecko-public-fallback", cached, prices: data };
    }
    throw err;
  }
}

/**
 * Normalize a CoinGecko Onchain / GeckoTerminal pool object with nullable observed numbers.
 */
export function normalizePool(pool, includedMap = new Map()) {
  const attr = pool?.attributes || {};
  const rel = pool?.relationships || {};
  const baseId = rel?.base_token?.data?.id || "";
  const quoteId = rel?.quote_token?.data?.id || "";
  const dexId = rel?.dex?.data?.id || "solana-dex";

  const baseMint = baseId.replace(/^solana_/, "");
  const quoteMint = quoteId.replace(/^solana_/, "");
  const baseTokenMeta = includedMap.get(baseId)?.attributes || {};

  const tx5m = attr.transactions?.m5 || {};
  const tx1h = attr.transactions?.h1 || {};
  const tx24h = attr.transactions?.h24 || {};

  return {
    poolAddress: attr.address || String(pool?.id || "").replace(/^solana_/, ""),
    name: attr.name || "Unknown Pool",
    dex: dexId,
    ...(attr.pool_type != null ? { poolType: attr.pool_type } : {}),
    baseMint,
    quoteMint,
    baseSymbol: baseTokenMeta.symbol || (attr.name ? attr.name.split("/")[0].trim() : "TOKEN"),
    baseName: baseTokenMeta.name || attr.name || "Unknown Token",
    imageUrl: baseTokenMeta.image_url || null,
    coingeckoCoinId: baseTokenMeta.coingecko_coin_id || null,
    poolCreatedAt: attr.pool_created_at || null,
    priceUsd: finiteNonNegative(attr.base_token_price_usd),
    fdvUsd: finiteNonNegative(attr.fdv_usd),
    marketCapUsd: finiteNonNegative(attr.market_cap_usd),
    reserveUsd: finiteNonNegative(attr.reserve_in_usd),
    priceChange: {
      m5: parseObservedNumber(attr.price_change_percentage?.m5),
      h1: parseObservedNumber(attr.price_change_percentage?.h1),
      h6: parseObservedNumber(attr.price_change_percentage?.h6),
      h24: parseObservedNumber(attr.price_change_percentage?.h24),
    },
    volumeUsd: {
      m5: finiteNonNegative(attr.volume_usd?.m5),
      h1: finiteNonNegative(attr.volume_usd?.h1),
      h6: finiteNonNegative(attr.volume_usd?.h6),
      h24: finiteNonNegative(attr.volume_usd?.h24),
    },
    txns: {
      m5Buys: finiteNonNegative(tx5m.buys),
      m5Sells: finiteNonNegative(tx5m.sells),
      h1Buys: finiteNonNegative(tx1h.buys),
      h1Sells: finiteNonNegative(tx1h.sells),
      h24Buys: finiteNonNegative(tx24h.buys),
      h24Sells: finiteNonNegative(tx24h.sells),
      h24Buyers: finiteNonNegative(tx24h.buyers),
      h24Sellers: finiteNonNegative(tx24h.sellers),
    },
  };
}

/**
 * Fetch trending or brand-new Solana long-tail DEX pools from CoinGecko On-Chain API.
 */
export async function getSolanaLongTailPools(mode = "trending", limit = 12, env = {}) {
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const endpoint = mode === "new" ? "new_pools" : "trending_pools";
  const path = `/networks/solana/${endpoint}?include=base_token&page=1`;
  const primaryUrl = `${base.onchain}${path}`;
  const fallbackUrl = `https://api.geckoterminal.com/api/v2${path}`;

  let raw;
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : cfg.tier === "demo" ? "coingecko-demo-onchain" : "coingecko-onchain-geckoterminal";
  try {
    const res = await fetchUpstreamJson(primaryUrl, base.headers, { ttlMs: 45_000 });
    raw = res.data;
  } catch (err) {
    if (primaryUrl !== fallbackUrl && err?.status !== 429 && err?.code !== "UPSTREAM_REDIRECT_BLOCKED") {
      const res = await fetchUpstreamJson(fallbackUrl, {}, { ttlMs: 45_000 });
      raw = res.data;
      source = "coingecko-onchain-public-fallback";
    } else {
      throw err;
    }
  }

  const includedMap = new Map();
  for (const inc of raw?.included || []) {
    if (inc?.id) includedMap.set(inc.id, inc);
  }
  const safeLimit = Math.max(1, Math.min(20, Math.floor(Number(limit) || 12)));
  const pools = (raw?.data || []).slice(0, safeLimit).map((p) => normalizePool(p, includedMap));
  return {
    source,
    tier: cfg.tier,
    endpoint: `/onchain/networks/solana/${endpoint}`,
    mode,
    count: pools.length,
    pools,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

/**
 * Fetch full CoinGecko On-Chain token metadata + top Solana liquidity pools for any SPL mint address.
 */
export async function getSolanaTokenDetail(mintAddress, env = {}) {
  const mint = String(mintAddress || "").trim();
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const path = `/networks/solana/tokens/${encodeURIComponent(mint)}?include=top_pools`;
  const primaryUrl = `${base.onchain}${path}`;
  const fallbackUrl = `https://api.geckoterminal.com/api/v2${path}`;

  let raw;
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : cfg.tier === "demo" ? "coingecko-demo-onchain" : "coingecko-onchain-geckoterminal";
  try {
    const res = await fetchUpstreamJson(primaryUrl, base.headers, { ttlMs: 45_000 });
    raw = res.data;
  } catch (err) {
    if (primaryUrl !== fallbackUrl && ![404, 429, 503].includes(err?.status) && err?.code !== "UPSTREAM_REDIRECT_BLOCKED") {
      const res = await fetchUpstreamJson(fallbackUrl, {}, { ttlMs: 45_000 });
      raw = res.data;
      source = "coingecko-onchain-public-fallback";
    } else {
      throw err;
    }
  }

  const attr = raw?.data?.attributes || {};
  const includedPools = (raw?.included || [])
    .filter((i) => i?.type === "pool")
    .map((p) => normalizePool(p));

  return {
    source,
    tier: cfg.tier,
    endpoint: "/onchain/networks/solana/tokens/{mint}?include=top_pools",
    token: {
      mint,
      name: attr.name || "Unknown Token",
      symbol: attr.symbol || "UNKNOWN",
      decimals: finiteNonNegative(attr.decimals),
      imageUrl: attr.image_url || null,
      coingeckoCoinId: attr.coingecko_coin_id || null,
      priceUsd: finiteNonNegative(attr.price_usd),
      fdvUsd: finiteNonNegative(attr.fdv_usd),
      marketCapUsd: finiteNonNegative(attr.market_cap_usd),
      totalReserveUsd: finiteNonNegative(attr.total_reserve_in_usd),
      volume24hUsd: finiteNonNegative(attr.volume_usd?.h24),
      gtScore: parseObservedNumber(attr.gt_score),
    },
    topPools: includedPools,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

const PRICE_BATCH_SIZE = 30;
const MAX_PRICE_BATCHES = 15;

/**
 * Batch-fetch CoinGecko On-Chain USD prices for up to 450 unique Solana SPL mints.
 */
export async function getSolanaTokenPricesBatch(mints = [], env = {}) {
  const unique = [...new Set(mints.map((m) => String(m || "").trim()).filter(Boolean))];
  if (unique.length === 0) return { prices: {}, source: "none", endpoint: null, attribution: COINGECKO_ATTRIBUTION };

  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : cfg.tier === "demo" ? "coingecko-demo-onchain" : "coingecko-onchain-geckoterminal";
  const prices = {};
  const limit = Math.min(unique.length, MAX_PRICE_BATCHES * PRICE_BATCH_SIZE);
  for (let offset = 0; offset < limit; offset += PRICE_BATCH_SIZE) {
    const batch = unique.slice(offset, offset + PRICE_BATCH_SIZE);
    const path = `/simple/networks/solana/token_price/${batch.join(",")}`;
    const primaryUrl = `${base.onchain}${path}`;
    const fallbackUrl = `https://api.geckoterminal.com/api/v2${path}`;
    let res;
    try {
      res = await fetchUpstreamJson(primaryUrl, base.headers, { ttlMs: 45_000 });
    } catch (err) {
      if (primaryUrl === fallbackUrl || err?.status === 429 || err?.code === "UPSTREAM_REDIRECT_BLOCKED") throw err;
      res = await fetchUpstreamJson(fallbackUrl, {}, { ttlMs: 45_000 });
      source = "coingecko-onchain-public-fallback";
    }
    const batchPrices = res.data?.data?.attributes?.token_prices;
    for (const mint of batch) {
      if (batchPrices && Object.hasOwn(batchPrices, mint)) prices[mint] = batchPrices[mint];
    }
  }

  return {
    source,
    endpoint: "/onchain/simple/networks/solana/token_price/{mints}",
    prices,
    attribution: COINGECKO_ATTRIBUTION,
  };
}
