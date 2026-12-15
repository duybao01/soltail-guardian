# SolTail Guardian v6.1 — Fail-Closed Autonomous Solana AI Security Agent & Remote MCP Server

> Built for **Long Tail: a CoinGecko API Hackathon on Solana** (Track: **AI Agents**).
> Live Production Console & Remote MCP: **https://soltail-guardian.tranduybaocloud2026.workers.dev**
> Remote MCP Endpoint: `https://soltail-guardian.tranduybaocloud2026.workers.dev/mcp` · Server Card: `/.well-known/mcp/server-card.json`

**Data Attribution:** Market prices, DEX pool liquidity, GT token intel, top holders, and 7-day holder charts are powered by [CoinGecko API](https://www.coingecko.com/en/api).
**Ownership Disclosure:** *All safety scores, grades, verdicts, swap guardrails, and autonomous triage decisions are computed independently by SolTail Guardian, not CoinGecko fields.*

---

## Live v6.1 Screenshots

Captured directly from the live Cloudflare Worker (`https://soltail-guardian.tranduybaocloud2026.workers.dev`) at `1440x900`.

### 1. Autonomous Fail-Closed Solana Pool Triage Dashboard
![SolTail Guardian v6.1 — Autonomous Fail-Closed Solana Pool Triage Dashboard](screenshots/v61-01-dashboard.png)

### 2. Deep Mint Audit, CoinGecko GT Intel & Pool Orderflow Forensics
![SolTail Guardian v6.1 — Deep Mint Audit, CoinGecko GT Intel & Pool Orderflow Forensics](screenshots/v61-02-live-engine.png)

### 3. Live Remote MCP JSON-RPC 2.0 Server Playground
![SolTail Guardian v6.1 — Live Remote MCP JSON-RPC 2.0 Server Playground](screenshots/v61-03-onchain-proof.png)

---

## 1. Problem & Solution

Autonomous Solana trading and portfolio agents face two fatal failure modes when evaluating long-tail SPL tokens:
1. **Fail-Open Scoring:** When an RPC call for holder distribution times out or liquidity data is missing, naive agents silently substitute empty lists (`[]`) or `0` and still emit `SAFE` / `Grade A` / `PASS`.
2. **Label-Spoofing & Split-Wallet Blindness:** A whale splitting holdings across 4 token accounts looks dispersed in raw `getTokenLargestAccounts`, while filtering out DEX liquidity pools based solely on off-chain text labels can be spoofed.

**SolTail Guardian v6.1** enforces strict fail-closed execution:
- **Zero Fail-Open Passing:** Missing on-chain mint verification, unavailable holder concentration (`holderCheckStatus !== "VERIFIED"`), or missing liquidity reserve forces `verdict: "UNKNOWN"`, `grade: "UNVERIFIED"`, `score <= 64`, `maxSafeTradeUsd: 0` (or `null`), blocks triage `PASS` (routes to `WATCH`), and forces swap guardrails to `REQUIRE_MANUAL_REVIEW` or `ABORT`. Confirmed `DANGER` flags (active mint+freeze, Token-2022 `permanentDelegate`, honeypot orderflow, zero supply, `< $10K` reserve) remain `DANGER`.
- **Owner-Level `BigInt` Holder Aggregation and On-Chain LP Vault Verification.** Reads mint supply, sampled token balances, and token owners in one `getMultipleAccounts` snapshot. It merges balances by owner and verifies vault addresses against four on-chain DEX pool layouts (Orca Whirlpool, Raydium CLMM, Meteora DLMM, and PumpSwap AMM).
- **Cryptographically Hashed Decision Evidence Bundles:** Every REST audit and Remote MCP `tools/call` emits an `evidenceBundle` containing exact Solana slot, CoinGecko endpoints queried, raw authorities, Token-2022 extensions, owner-grouped holders, `lpVaultProofs`, `ownershipDisclosure`, and a full 64-hex canonical `evidenceSha256`.

---

## 2. CoinGecko API Integration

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

---

## 3. Solana Mainnet Integration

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

---

## 4. Architecture & Remote MCP Server

- **6 Remote MCP Tools (`POST /mcp`, JSON-RPC `2024-11-05` + `bin/soltail-agent.mjs mcp-stdio`):**
  1. `scan_solana_trending_longtail`
  2. `audit_solana_token`
  3. `autonomous_watchlist_triage`
  4. `simulate_swap_guardrail`
  5. `audit_solana_wallet_exposure`
  6. `inspect_pool_orderflow_forensics`
- **Zero Native Dependencies:** Pure ESM JavaScript (`Node 22/24` + `Cloudflare Workers`).

---

## 5. Local Setup & Verification

### .env.example

Use `.env.example` as a template and set these variables in your local shell before running the live suite or CLI.

| Variable | Purpose |
| --- | --- |
| `COINGECKO_API_KEY` | CoinGecko API key. Use an Analyst+ key for live holder-chart verification. |
| `COINGECKO_API_TIER` | Set to `pro` for a paid key or `demo` for a Demo key. The live suite uses `pro` when a key is supplied. |
| `SOLANA_MAINNET_RPC` | Optional Solana Mainnet RPC URL. The service includes built-in public Mainnet endpoints. |
| `HELIUS_MAINNET_RPC` | Optional Helius Solana Mainnet RPC URL. When configured, the service tries it first. |

```bash
# 1. Run deterministic unit & fail-closed contract suite
npm test

# 2. Run live Solana Mainnet RPC + CoinGecko Analyst+ verification suite
npm run test:live

# 3. Run full suite
npm run test:all

# 4. Run autonomous CLI agent or stdio MCP server
node bin/soltail-agent.mjs audit DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263
node bin/soltail-agent.mjs triage --mode=trending --limit=5
node bin/soltail-agent.mjs mcp-stdio

# 5. Deploy to Cloudflare Workers with buildCommit tagging
npm run deploy
```

### Live Endpoints
- `GET /health` — Service version (`6.1.0`), `failClosed: true`, `buildCommit`, `ownershipDisclosure`
- `GET /api/audit/:mint` — Deep fail-closed audit + owner-grouped LP proofs + `evidenceBundle`
- `GET /api/forensics/:mint` (optional `?pool=<POOL>`) — Live pool orderflow forensics with canonical evidence SHA-256
- `GET /api/triage` — Autonomous fail-closed policy loop (`PASS` / `WATCH` / `REJECT`)
- `GET /api/simulate?mint=...&tradeUsd=...` — Constant-product AMM guardrail (`EXECUTE` / `SPLIT_ORDERS` / `REQUIRE_MANUAL_REVIEW` / `ABORT`)
- `GET /api/wallet/:address` — Read-only SOL + SPL + Token-2022 exposure scan
- `POST /mcp` — Remote MCP JSON-RPC 2.0 server (`/.well-known/mcp/server-card.json`)
- `GET/POST /api/actions/guard` & `GET /api/actions/simulate` — Solana Mainnet Blinks v2.1.3
