/**
 * CoinGecko v3 & CoinGecko On-Chain (GeckoTerminal) Solana API Client.
 * Supports Pro/Analyst key (`x-cg-pro-api-key`), Demo key (`x-cg-demo-api-key`),
 * and zero-key public fallback seamlessly in both Node 24 and Cloudflare Workers.
 *
 * Attribution: Data provided by CoinGecko (https://www.coingecko.com)
 */

const UA = "SolTailGuardian/1.0 (+https://github.com/duybao01/soltail-guardian)";
const memCache = new Map();

export const COINGECKO_ATTRIBUTION = {
  provider: "CoinGecko",
  text: "Powered by CoinGecko API",
  url: "https://www.coingecko.com/en/api",
  onchainUrl: "https://www.geckoterminal.com/solana/pools",
};

/**
 * Fetch CoinGecko On-Chain Token Info & GT Security Metadata (`/onchain/networks/solana/tokens/{mint}/info`).
 */
export async function getTokenOnchainInfo(mint, env = {}) {
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const url = `${base.onchain}/networks/solana/tokens/${encodeURIComponent(mint)}/info`;
  try {
    const { data, cached } = await fetchJsonWithCache(url, base.headers, 120_000);
    const attr = data?.data?.attributes || {};
    return {
      source: cfg.tier === "pro" ? "coingecko-pro-onchain-info" : "geckoterminal-info",
      cached,
      mint,
      name: attr.name || null,
      symbol: attr.symbol || null,
      coingeckoCoinId: attr.coingecko_coin_id || null,
      gtScore: attr.gt_score != null ? Number(attr.gt_score) : null,
      websites: attr.websites || [],
      twitterHandle: attr.twitter_handle || null,
      discordUrl: attr.discord_url || null,
      telegramHandle: attr.telegram_handle || null,
      description: attr.description ? String(attr.description).slice(0, 320) : null,
      imageUrl: attr.image_url || null,
      attribution: COINGECKO_ATTRIBUTION,
    };
  } catch (err) {
    return {
      source: "fallback-unavailable",
      mint,
      error: String(err?.message || err),
      attribution: COINGECKO_ATTRIBUTION,
    };
  }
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

function buildConfig(env = {}) {
  const apiKey = String(env.COINGECKO_API_KEY || "").trim();
  const rawTier = String(env.COINGECKO_API_TIER || "").trim().toLowerCase();
  const tier = apiKey ? (rawTier === "demo" ? "demo" : "pro") : "public";
  return { apiKey, tier };
}

async function fetchJsonWithCache(url, headers = {}, ttlMs = 45_000) {
  const cacheKey = `${url}|${headers["x-cg-pro-api-key"] ? "pro" : headers["x-cg-demo-api-key"] ? "demo" : "pub"}`;
  const cached = getCache(cacheKey);
  if (cached) return { data: cached, cached: true };

  const res = await fetch(url, {
    headers: {
      Accept: "application/json",
      "User-Agent": UA,
      ...headers,
    },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`CoinGecko HTTP ${res.status}: ${errText.slice(0, 140)}`);
  }
  const data = await res.json();
  setCache(cacheKey, data, ttlMs);
  return { data, cached: false };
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

/**
 * Fetch benchmark Solana ecosystem prices from CoinGecko API v3 (`simple/price`).
 */
export async function getSolanaBenchmarks(env = {}) {
  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const ids = "solana,usd-coin,jupiter-exchange-solana,jito-governance-token,raydium,bonk,pyth-network";
  const url = `${base.v3}/simple/price?ids=${ids}&vs_currencies=usd&include_24hr_change=true&include_24hr_vol=true&include_market_cap=true`;
  try {
    const { data, cached } = await fetchJsonWithCache(url, base.headers, 60_000);
    return { source: cfg.tier === "pro" ? "coingecko-pro-v3" : "coingecko-v3", cached, prices: data };
  } catch (err) {
    if (cfg.tier === "pro") {
      const { data, cached } = await fetchJsonWithCache(
        `https://api.coingecko.com/api/v3/simple/price?ids=${ids}&vs_currencies=usd&include_24hr_change=true&include_24hr_vol=true`,
        {},
        60_000
      );
      return { source: "coingecko-public-fallback", cached, prices: data };
    }
    throw err;
  }
}

/**
 * Normalize a CoinGecko Onchain / GeckoTerminal pool object into clean structured telemetry.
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
    baseMint,
    quoteMint,
    baseSymbol: baseTokenMeta.symbol || (attr.name ? attr.name.split("/")[0].trim() : "TOKEN"),
    baseName: baseTokenMeta.name || attr.name || "Unknown Token",
    imageUrl: baseTokenMeta.image_url || null,
    coingeckoCoinId: baseTokenMeta.coingecko_coin_id || null,
    poolCreatedAt: attr.pool_created_at || null,
    priceUsd: Number(attr.base_token_price_usd || 0),
    fdvUsd: Number(attr.fdv_usd || 0),
    marketCapUsd: Number(attr.market_cap_usd || 0),
    reserveUsd: Number(attr.reserve_in_usd || 0),
    priceChange: {
      m5: Number(attr.price_change_percentage?.m5 || 0),
      h1: Number(attr.price_change_percentage?.h1 || 0),
      h6: Number(attr.price_change_percentage?.h6 || 0),
      h24: Number(attr.price_change_percentage?.h24 || 0),
    },
    volumeUsd: {
      m5: Number(attr.volume_usd?.m5 || 0),
      h1: Number(attr.volume_usd?.h1 || 0),
      h6: Number(attr.volume_usd?.h6 || 0),
      h24: Number(attr.volume_usd?.h24 || 0),
    },
    txns: {
      m5Buys: Number(tx5m.buys || 0),
      m5Sells: Number(tx5m.sells || 0),
      h1Buys: Number(tx1h.buys || 0),
      h1Sells: Number(tx1h.sells || 0),
      h24Buys: Number(tx24h.buys || 0),
      h24Sells: Number(tx24h.sells || 0),
      h24Buyers: Number(tx24h.buyers || 0),
      h24Sellers: Number(tx24h.sellers || 0),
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
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : "coingecko-onchain-geckoterminal";
  try {
    const res = await fetchJsonWithCache(primaryUrl, cfg.tier === "pro" ? base.headers : {}, 45_000);
    raw = res.data;
  } catch (err) {
    if (primaryUrl !== fallbackUrl) {
      const res = await fetchJsonWithCache(fallbackUrl, {}, 45_000);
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
  const pools = (raw?.data || []).slice(0, Math.max(1, Math.min(20, limit))).map((p) => normalizePool(p, includedMap));
  return { source, mode, count: pools.length, pools, attribution: COINGECKO_ATTRIBUTION };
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
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : "coingecko-onchain-geckoterminal";
  try {
    const res = await fetchJsonWithCache(primaryUrl, cfg.tier === "pro" ? base.headers : {}, 45_000);
    raw = res.data;
  } catch (err) {
    if (primaryUrl !== fallbackUrl) {
      const res = await fetchJsonWithCache(fallbackUrl, {}, 45_000);
      raw = res.data;
      source = "coingecko-onchain-public-fallback";
    } else {
      throw err;
    }
  }

  const attr = raw?.data?.attributes || {};
  const includedPools = (raw?.included || [])
    .filter((i) => i.type === "pool")
    .map((p) => normalizePool(p));

  return {
    source,
    token: {
      mint,
      name: attr.name || "Unknown Token",
      symbol: attr.symbol || "UNKNOWN",
      decimals: Number(attr.decimals ?? 0),
      imageUrl: attr.image_url || null,
      coingeckoCoinId: attr.coingecko_coin_id || null,
      priceUsd: Number(attr.price_usd || 0),
      fdvUsd: Number(attr.fdv_usd || 0),
      marketCapUsd: Number(attr.market_cap_usd || 0),
      totalReserveUsd: Number(attr.total_reserve_in_usd || 0),
      volume24hUsd: Number(attr.volume_usd?.h24 || 0),
      gtScore: attr.gt_score ?? null,
    },
    topPools: includedPools,
    attribution: COINGECKO_ATTRIBUTION,
  };
}

/**
 * Batch-fetch CoinGecko On-Chain USD prices for up to 30 Solana SPL mint addresses (for Wallet Guard!).
 */
export async function getSolanaTokenPricesBatch(mints = [], env = {}) {
  const unique = [...new Set(mints.map((m) => String(m || "").trim()).filter(Boolean))].slice(0, 30);
  if (unique.length === 0) return { prices: {}, source: "none" };

  const cfg = buildConfig(env);
  const base = cgBase(cfg);
  const path = `/simple/networks/solana/token_price/${unique.join(",")}`;
  const primaryUrl = `${base.onchain}${path}`;
  const fallbackUrl = `https://api.geckoterminal.com/api/v2${path}`;

  let raw;
  let source = cfg.tier === "pro" ? "coingecko-pro-onchain" : "coingecko-onchain-geckoterminal";
  try {
    const res = await fetchJsonWithCache(primaryUrl, cfg.tier === "pro" ? base.headers : {}, 45_000);
    raw = res.data;
  } catch {
    const res = await fetchJsonWithCache(fallbackUrl, {}, 45_000);
    raw = res.data;
    source = "coingecko-onchain-public-fallback";
  }

  return {
    source,
    prices: raw?.data?.attributes?.token_prices || {},
    attribution: COINGECKO_ATTRIBUTION,
  };
}
