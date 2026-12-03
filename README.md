# SolTail Guardian v6.0 APEX

> **Autonomous Solana Long-Tail Token Security Agent — Live SPL Mint/Freeze/Top-10 RPC Shields, CoinGecko Pro GT Score, 1-Click Batch RugCheck, CSV/JSON Export, 5-Tool MCP Server & Solana Actions/Blinks**
> Built for **Long Tail: A CoinGecko API Hackathon on Solana (Track: AI Agents)**.

[![SolTail Guardian CI](https://github.com/duybao01/soltail-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/duybao01/soltail-guardian/actions/workflows/ci.yml)
[![Live Cloudflare Worker](https://img.shields.io/badge/Live_Demo-Cloudflare_Workers-F38020?logo=cloudflare)](https://soltail-guardian.tranduybaocloud2026.workers.dev)
[![Try Solana Blink](https://img.shields.io/badge/Solana_Blink-dial.to_Preview-9945FF)](https://dial.to/?action=solana-action:https%3A%2F%2Fsoltail-guardian.tranduybaocloud2026.workers.dev%2Fapi%2Factions%2Fguard)
[![Demo Video](https://img.shields.io/badge/Video_Demo-YouTube_1080p_%282:08%29-FF0000?logo=youtube)](https://youtu.be/59aJfX_Pc3g)
[![MCP Protocol](https://img.shields.io/badge/MCP-JSON--RPC_2.0_%285_Tools%29-06b6d4)](https://soltail-guardian.tranduybaocloud2026.workers.dev/.well-known/mcp/server-card.json)
[![Solana Actions](https://img.shields.io/badge/Solana_Blinks-v2.1.3_Devnet_Verified-14F195)](https://soltail-guardian.tranduybaocloud2026.workers.dev/actions.json)
[![Data by CoinGecko](https://img.shields.io/badge/Data_Provided_By-CoinGecko-8DC63F)](https://www.coingecko.com)

![SolTail Guardian v6.0 APEX — Crisp Light-Slate Blowfish/RugCheck Security Console](screenshots/soltail-v6-dashboard.png)

**Live Security Console:** https://soltail-guardian.tranduybaocloud2026.workers.dev · **Remote MCP:** `/mcp` · **Demo Video (1080p):** https://youtu.be/59aJfX_Pc3g

---

## Why SolTail Guardian?

Thousands of long-tail SPL tokens launch across Solana DEXs (Raydium, Meteora, Orca, PumpSwap) every day. Both human traders and autonomous AI trading agents repeatedly get caught by:
- **Active SPL Mint / Freeze authorities** or Token-2022 **Permanent Delegate** traps
- **Thin liquidity pools & extreme FDV/liquidity mismatches** that cause 15–50% slippage
- **Zero-sell honeypot orderflow** and **extreme top-10 whale concentration**
- **Unverified long-tail token clutter** inside active Solana wallets

**SolTail Guardian** solves this with a deterministic, zero-custody **Autonomous Risk & Execution AI Agent** that fuses live **CoinGecko On-Chain & v3 market data** with direct **Solana RPC on-chain account verification**, exposed simultaneously via:
1. **Remote JSON-RPC 2.0 MCP Server (`/mcp`)** + Stdio MCP Server (`bin/soltail-agent.mjs mcp-stdio`) exposing **5 grounded autonomous tools** for Claude, Cursor, Windsurf, or any AI agent framework.
2. **Standalone CLI Autonomous Agent (`bin/soltail-agent.mjs`)** for instant terminal triage (`PASS / WATCH / REJECT`), single-mint deep audits, AMM slippage guardrails, and wallet exposure scans.
3. **Interactive Edge Web Console** deployed 24/7 on Cloudflare Workers (`https://soltail-guardian.tranduybaocloud2026.workers.dev`).
4. **Spec-Compliant Solana Actions & Blinks (`/actions.json`, `/api/actions/guard`)** generating zero-value **Solana Devnet SPL Memo v2 attestation transactions** that wallets can sign to record grounded CoinGecko + RPC risk verdicts on-chain.

---

## Live Screenshots

### 1. Autonomous Agent Triage Loop (CoinGecko On-Chain Trending Solana Pools + Parallel Solana RPC Authority Verification)
![SolTail Guardian Autonomous Triage](screenshots/01-soltail-triage.png)

### 2. Deep SPL Mint Audit (`JUP`) + AMM Slippage Execution Guardrail + Executable Solana Blink
![SolTail Guardian Deep Mint Audit](screenshots/02-soltail-audit.png)

### 3. Live Remote MCP Server Playground (`POST /mcp` · 5 Grounded JSON-RPC 2.0 Tools)
![SolTail Guardian MCP Server](screenshots/03-soltail-mcp.png)

---

## How CoinGecko API Is Used

*Market and on-chain DEX data provided by [CoinGecko](https://www.coingecko.com).*

`src/coingecko.mjs` routes seamlessly across **CoinGecko Analyst/Pro API (`x-cg-pro-api-key`)**, **CoinGecko Demo API (`x-cg-demo-api-key`)**, and a zero-key public fallback with TTL edge caching:

| CoinGecko Endpoint | Used For |
|---|---|
| `GET /api/v3/simple/price` | Live Solana ecosystem benchmark ticker (`SOL`, `USDC`, `JUP`, `JTO`, `RAY`, `BONK`, `PYTH`) + USD valuation for wallet `SOL` balances |
| `GET /onchain/networks/solana/trending_pools?include=base_token` | Live long-tail Solana DEX trending pools (reserve USD, FDV, 5m/1h/6h/24h volume & price change, buy/sell counts, pool age) |
| `GET /onchain/networks/solana/new_pools?include=base_token` | Freshly launched Solana pools for autonomous early-launch rug triage |
| `GET /onchain/networks/solana/tokens/{mint}?include=top_pools` | Deep SPL token audit: CoinGecko market metrics, total DEX liquidity reserve, top Solana liquidity pools, and AMM slippage guardrail simulation |
| `GET /onchain/simple/networks/solana/token_price/{mints}` | Batch USD pricing of up to 30 SPL tokens held inside a scanned Solana wallet, automatically flagging unpriced long-tail exposure |

---

## How Solana Is Used

`src/solana.mjs` integrates directly with live Solana infrastructure with **zero native dependencies** (runs identically on Node 24 and Cloudflare Workers):

1. **Live Solana Mainnet SPL Mint & Holder Inspection (`getAccountInfo` `jsonParsed` + `getTokenLargestAccounts`):**
   - Verifies live `mintAuthority` (active vs revoked), `freezeAuthority` (active vs revoked), SPL Token vs **Token-2022** extensions (`permanentDelegate`, etc.), exact decimals/supply, and **Top-1 / Top-10 holder concentration** at the latest Solana slot.
2. **Read-Only Solana Wallet Exposure Guard (`getBalance` + `getTokenAccountsByOwner`):**
   - Scans any public Solana wallet address (zero wallet connection or signing required), pulls all non-zero SPL token accounts, and enriches them with batch CoinGecko On-Chain prices.
3. **Spec-Compliant Solana Actions / Blinks (`v2.1.3`) + Pure-JS SPL Memo v2 Transaction Serializer:**
   - Exposes `GET /actions.json`, `GET /api/actions/guard?mint=<MINT>`, and `POST /api/actions/guard?mint=<MINT>` returning an unsigned legacy Solana wire transaction calling **`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`** on **Solana Devnet** (`solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1`).
   - Verified end-to-end against live Solana Devnet `simulateTransaction` (`err: null`, `SOLTAIL_GUARD_V1|...` logged on-chain!).

---

## 5 Grounded MCP Tools (`POST /mcp`)

Discoverable at `/.well-known/mcp/server-card.json` (MCP Protocol `2024-11-05`):

1. **`scan_solana_trending_longtail`** — Parallel CoinGecko On-Chain pool fetch + Solana RPC mint/holder audit.
2. **`audit_solana_token`** — Deep single-mint risk score (`0–100`, `SAFE / CAUTION / DANGER`), findings, and executable Solana Blink URL.
3. **`autonomous_watchlist_triage`** — Autonomous agent policy loop (`minScore`, `minLiquidityUsd`, `maxTop10Pct`, `requireRevokedAuthorities`) returning a deterministic `PASS / WATCH / REJECT` ledger.
4. **`simulate_swap_guardrail`** — Constant-product AMM price-impact & risk guardrail returning `EXECUTE`, `SPLIT_ORDERS` (with TWAP chunk count), or `ABORT`.
5. **`audit_solana_wallet_exposure`** — Read-only Solana wallet SPL exposure & unpriced long-tail risk scanner.

---

## Quick Start (Run Locally in 30 Seconds)

**Requirements:** Node.js `>= 20` (tested on Node `24.x`), zero external npm install required for core engine & CLI!

```bash
git clone https://github.com/duybao01/soltail-guardian.git
cd soltail-guardian
cp .env.example .env
# Optional: paste your free CoinGecko Hackathon Analyst API key (https://tally.so/r/4arjxO) into .env

# 1. Run full unit + live CoinGecko & Solana Devnet integration tests
node --test test/soltail.test.mjs

# 2. Run Autonomous Agent Triage over live trending Solana pools
node bin/soltail-agent.mjs triage --mode=trending --limit=5 --min-score=65

# 3. Deep-audit any Solana SPL mint (e.g., JUP)
node bin/soltail-agent.mjs audit JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN

# 4. Simulate an AMM swap guardrail ($5,000 BONK swap)
node bin/soltail-agent.mjs simulate DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 5000

# 5. Run as a local stdio MCP Server for Claude Desktop / Cursor
node bin/soltail-agent.mjs mcp-stdio
```

### Deploy to Cloudflare Workers

```bash
npx wrangler secret put COINGECKO_API_KEY
npx wrangler deploy
```

---

## Built Since December 1, 2026

100% of this repository (`src/coingecko.mjs`, `src/solana.mjs`, `src/risk-engine.mjs`, `src/mcp.mjs`, `src/ui.mjs`, `src/worker.mjs`, `bin/soltail-agent.mjs`, `test/soltail.test.mjs`) was designed, written, tested, and deployed fresh starting **December 2, 2026** specifically for the **Long Tail: CoinGecko API Hackathon on Solana**.

---

## Attribution & License

- Market and Solana on-chain DEX data provided by **[CoinGecko](https://www.coingecko.com)**.
- Released under the **MIT License**.
