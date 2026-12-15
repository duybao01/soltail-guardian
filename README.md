# SolTail Guardian

**Fail-Closed Autonomous Solana AI Security Agent & 6-Tool Remote MCP Server**

Long Tail: a CoinGecko API Hackathon on Solana · AI Agents track

[![Live App](https://img.shields.io/badge/Live_App-SolTail_Guardian-2563eb)](https://soltail-guardian.tranduybaocloud2026.workers.dev)
[![Watch Demo](https://img.shields.io/badge/Watch_Demo-YouTube-cc0000)](https://youtu.be/k2hVZNvsu-Y)
[![Tests: 145/145 passing](https://img.shields.io/badge/Tests-145%2F145_passing-brightgreen)](#local-setup--verification)
[![Data by CoinGecko](https://img.shields.io/badge/Data_by-CoinGecko-4c9a2a)](https://www.coingecko.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](package.json)

## Live Demo Video

[![Watch Live Demo (1:24)](screenshots/v61-01-dashboard.png)](https://youtu.be/k2hVZNvsu-Y)

Watch the 1:24 demo at <https://youtu.be/k2hVZNvsu-Y>.

Market prices, DEX pool liquidity, GT token intelligence, top holders, and 7-day holder charts are powered by the [CoinGecko API](https://www.coingecko.com/en/api). SolTail Guardian independently computes safety scores, grades, verdicts, swap guardrails, and autonomous triage decisions.

## Fail-Closed Security Pipeline

| Stage | What it verifies or returns |
| --- | --- |
| Autonomous pool triage | Discovers trending and newly listed Solana pools and returns `PASS`, `WATCH`, or `REJECT`. Missing mint verification, verified holder concentration, or liquidity reserves blocks `PASS`. Incomplete evidence produces `UNKNOWN` / `UNVERIFIED` with a score capped at 64 and a safe trade size of zero or null. Confirmed `DANGER` flags retain that verdict. |
| Token-2022 mint audit | Checks mint and freeze authorities and decodes `transferFeeConfig` plus extensions such as `permanentDelegate`, `defaultAccountState` (including frozen), and `transferHook`. |
| Owner-grouped Top-20 concentration | Aggregates the sampled largest token accounts by owner using `BigInt`. Verifies LP vaults against Orca Whirlpool, Raydium CLMM, Meteora DLMM, and PumpSwap AMM pool layouts. |
| Jupiter slippage guardrail | Uses a verified constant-product model or an exact-input USDC quote for the route Jupiter selects. Missing valid quote evidence for concentrated liquidity fails closed. An `UNKNOWN` token still requires manual review. |
| Orderflow forensics | Analyzes the recent pool trade feed (up to 300 trades, subject to upstream availability) for orderflow anomalies, including wash-trading signals. |
| Canonical SHA-256 evidence and Blink | Hashes canonical evidence into a 64-hex `evidenceSha256`. The Blink builds an unsigned Mainnet SPL Memo v2 transaction that carries the digest and transfers zero funds. |

## Remote MCP and Live API

Connect to the [remote MCP endpoint](https://soltail-guardian.tranduybaocloud2026.workers.dev/mcp) with JSON-RPC 2.0 over `POST /mcp` and MCP protocol version `2024-11-05`. The server card is at `/.well-known/mcp/server-card.json`. The CLI also supports MCP over stdio.

| MCP tool | Purpose |
| --- | --- |
| `scan_solana_trending_longtail` | Discover trending or newly launched Solana DEX pools and screen token risk. |
| `audit_solana_token` | Audit a mint, authorities, extensions, holder concentration, and liquidity evidence. |
| `autonomous_watchlist_triage` | Apply the fail-closed policy and return watchlist decisions. |
| `simulate_swap_guardrail` | Estimate trade impact and return `EXECUTE`, `SPLIT_ORDERS`, `REQUIRE_MANUAL_REVIEW`, or `ABORT`. |
| `audit_solana_wallet_exposure` | Read SOL, SPL Token, and Token-2022 holdings and flag unpriced exposure. |
| `inspect_pool_orderflow_forensics` | Analyze a pool's recent trade data and return hashed evidence. |

| Method and path | Response |
| --- | --- |
| `GET /health` | Service version (`6.1.0`), `failClosed`, `buildCommit`, and `ownershipDisclosure`. |
| `POST /mcp` | Remote MCP JSON-RPC 2.0. |
| `GET /api/triage` | Autonomous pool triage decisions. |
| `GET /api/audit/:mint` | Mint audit, LP vault proofs, and evidence bundle. |
| `GET /api/simulate?mint=...&tradeUsd=...` | Trade sizing and price-impact guardrail. |
| `GET /api/forensics/:mint` | Pool orderflow forensics and evidence digest. Optional `?pool=<POOL>`. |
| `GET /api/wallet/:address` | Read-only wallet exposure scan. |
| `GET /actions.json` | Solana Actions manifest. |
| `GET /api/actions/guard` | Blink action metadata. |
| `POST /api/actions/guard` | Unsigned Mainnet memo transaction. |
| `GET /api/actions/simulate` | Mainnet transaction simulation. |

## Live Screenshots

Captured from the live Cloudflare Worker at `1440x900`.

| View | Screenshot |
| --- | --- |
| Autonomous triage dashboard | ![Live pool triage dashboard](screenshots/v61-01-dashboard.png) |
| Mint audit, CoinGecko GT intelligence, and pool forensics | ![Live mint audit and pool orderflow](screenshots/v61-02-live-engine.png) |
| Remote MCP JSON-RPC 2.0 playground | ![Live Remote MCP playground](screenshots/v61-03-onchain-proof.png) |

## CoinGecko API Integration

SolTail Guardian uses live CoinGecko endpoints with per-hostname RFC 9110 `Retry-After` cooldowns (`429`/`503`) and short-TTL plain-value caching (zero cross-request Promise sharing). It provides six Remote MCP tools, including `inspect_pool_orderflow_forensics`:

| Endpoint | Purpose |
| :--- | :--- |
| `/simple/price` | Live Solana ecosystem benchmarks (`SOL`, `USDC`, `JUP`, `JTO`, `RAY`, `BONK`, `PYTH`) |
| `/onchain/networks/solana/trending_pools` & `new_pools` | Live long-tail Solana pool discovery for autonomous agent triage |
| `/onchain/networks/solana/tokens/{mint}?include=top_pools` | Deep liquidity reserves, FDV, 24h volume, buy/sell orderflow |
| `/onchain/networks/solana/tokens/{mint}/info` | CoinGecko GT score, CoinGecko Coin ID, verified social/website metadata |
| `/onchain/networks/solana/tokens/{mint}/top_holders` *(Analyst+)* | Cross-reference holder telemetry alongside RPC cryptographic verification |
| `/onchain/networks/solana/pools/{pool}/trades` *(Analyst+)* | Live pool trade tape for deterministic orderflow and wash-trade forensics |
| `/onchain/networks/solana/tokens/{mint}/holders_chart?days=7` *(Analyst+)* | 7-day holder count trajectory & exodus warning (`<= -25%`) |
| `/onchain/simple/networks/solana/token_price/{mints}` | Batch valuation of SPL & Token-2022 wallet holdings |

## Solana Mainnet Integration

- **Solana Mainnet RPC (`HELIUS_MAINNET_RPC` / `SOLANA_MAINNET_RPC`):**
  - Verifies Mainnet genesis hash (`5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`).
  - Validates SPL Token (`Tokenkeg...`) and Token-2022 (`TokenzQd...`) mint accounts (`parsed.type === "mint"`), rejecting non-mint wallet/pool addresses cleanly.
  - Detects active `mintAuthority`, `freezeAuthority`, Token-2022 `permanentDelegate`, `defaultAccountState: frozen`, and `transferHook`.
  - Runs 3-step holder verification: `getTokenLargestAccounts` -> `getMultipleAccounts` (`jsonParsed`) -> `getMultipleAccounts` (`dataSlice: 0,0` program owner proof).
  - Scans both SPL Token and Token-2022 accounts for read-only wallet exposure auditing.
- **Jupiter Quote API:** `GET /api/simulate` and MCP `simulate_swap_guardrail` request an exact-input USDC quote for the target token when the primary pool is CLMM/DLMM or its constant-product model is unverified. The guardrail reports `JUPITER_EXECUTABLE_QUOTE`, route labels, quote slot, and estimated price impact in basis points. The quote covers Jupiter's chosen route, which may span multiple pools. Without a valid quote, the concentrated-liquidity guardrail fails closed. An `UNKNOWN` token still requires manual review, even with a quote. Suggested slices require a fresh quote before execution.
- **Solana Actions / Blinks v2.1.3 (Mainnet CAIP-2 `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):**
  - `/actions.json`, `GET /api/actions/guard` (`LinkedAction.type = "transaction"`), `POST /api/actions/guard` returning an unsigned Solana Mainnet SPL Memo v2 transaction anchoring `SOLTAIL_GUARD_V2|...|sha256=<64-hex>` (zero funds transferred).
  - `GET /api/actions/simulate` verifies live Mainnet `simulateTransaction` with strict `Object.hasOwn(value, "err") && value.err === null`.

## Local Setup & Verification

Use Node 22 or 24. SolTail Guardian uses ESM JavaScript and has no native dependencies. Use [`.env.example`](.env.example) as a template for local shell variables before running the live suite or CLI.

| Variable | Purpose |
| --- | --- |
| `COINGECKO_API_KEY` | CoinGecko API key. Use an Analyst+ key for live holder-chart verification. |
| `COINGECKO_API_TIER` | Set to `pro` for a paid key or `demo` for a Demo key. The live suite uses `pro` when a key is supplied. |
| `SOLANA_MAINNET_RPC` | Optional Solana Mainnet RPC URL. The service includes built-in public Mainnet endpoints. |
| `HELIUS_MAINNET_RPC` | Optional Helius Solana Mainnet RPC URL. When configured, the service tries it first. |

| Command | Purpose |
| --- | --- |
| `npm test` | Run the deterministic unit and fail-closed contract suite. All 145 tests passed. |
| `node --experimental-test-isolation=none --test test/soltail.test.mjs` | Show all 145 results individually on Node 22 when the default runner reports one result per file. |
| `npm run test:live` | Verify against Solana Mainnet RPC and CoinGecko Analyst+. |
| `npm run test:all` | Run the deterministic and live suites. |
| `node bin/soltail-agent.mjs audit DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263` | Audit a Solana mint from the CLI. |
| `node bin/soltail-agent.mjs triage --mode=trending --limit=5` | Triage five trending pools. |
| `node bin/soltail-agent.mjs mcp-stdio` | Start the MCP server over stdio. |
| `npm run deploy` | Deploy to Cloudflare Workers with `buildCommit` tagging from a clean working tree. |
