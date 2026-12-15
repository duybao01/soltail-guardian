/**
 * SolTail Guardian v6.1 — Interactive Fail-Closed Web Console.
 * Showcases live CoinGecko v3 benchmarks, autonomous fail-closed Solana triage,
 * owner-grouped non-LP holder analysis with on-chain DEX LP vault proofs,
 * CoinGecko Analyst+ holder trend, Solana Mainnet Blinks, and Remote MCP playground.
 */

import { OWNERSHIP_DISCLOSURE } from "./risk-engine.mjs";

export function renderDashboardHtml(origin = "") {
  const safeOrigin = String(origin || "").replace(/\/$/, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SolTail Guardian v6.1 — Fail-Closed Solana AI Security Agent &amp; MCP Server</title>
  <style>
    :root {
      --bg: #f4f7fb;
      --panel: #ffffff;
      --panel2: #f8fafc;
      --border: #dce4ef;
      --text: #0f172a;
      --muted: #475569;
      --green: #059669;
      --cyan: #2563eb;
      --purple: #4f46e5;
      --amber: #d97706;
      --red: #dc2626;
      --cg: #4d7c0f;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: linear-gradient(180deg, #eef4fc 0%, var(--bg) 280px);
      color: var(--text);
      line-height: 1.5;
      font-variant-numeric: tabular-nums;
    }
    a { color: var(--cyan); text-decoration: none; font-weight: 600; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1240px; margin: 0 auto; padding: 20px 18px 56px; }
    .topbar {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
      background: #ffffff; border: 1px solid var(--border); border-radius: 14px;
      padding: 14px 18px; margin-bottom: 12px; box-shadow: 0 2px 10px rgba(15,23,42,0.04);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 42px; height: 42px; border-radius: 11px;
      background: linear-gradient(135deg, #0f172a 0%, #2563eb 100%);
      display: grid; place-items: center; font-weight: 900; color: #ffffff; font-size: 16px;
      box-shadow: 0 4px 12px rgba(37,99,235,0.22);
    }
    h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; display: flex; align-items: center; gap: 8px; color: #0f172a; }
    .sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
    .pills { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .pill {
      font-size: 11.5px; font-weight: 700; padding: 5px 10px; border-radius: 999px;
      background: #f1f5f9; border: 1px solid var(--border); color: #334155;
    }
    .pill.cg { border-color: #bef264; color: #3f6212; background: #f7fee7; }
    .pill.sol { border-color: #bfdbfe; color: #1d4ed8; background: #eff6ff; }
    .disclosure-banner {
      background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 10px;
      padding: 8px 13px; margin-bottom: 12px; font-size: 12px; color: #1e3a8a;
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px;
    }
    .ticker {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px;
      margin-bottom: 16px;
    }
    .tcard {
      background: var(--panel); border: 1px solid var(--border); border-radius: 11px; padding: 10px 13px;
      box-shadow: 0 1px 4px rgba(15,23,42,0.03);
    }
    .tcard .sym { font-size: 11px; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
    .tcard .px { font-size: 17px; font-weight: 800; margin-top: 2px; color: #0f172a; }
    .tcard .chg { font-size: 12px; font-weight: 700; }
    .up { color: var(--green); }
    .down { color: var(--red); }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .tab {
      background: #ffffff; color: #475569; border: 1px solid var(--border);
      padding: 9px 14px; border-radius: 10px; font-weight: 700; font-size: 13px; cursor: pointer;
    }
    .tab:hover { border-color: #93c5fd; color: #0f172a; }
    .tab.active {
      background: #0f172a; color: #ffffff; border-color: #0f172a;
      box-shadow: 0 3px 10px rgba(15,23,42,0.14);
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px;
      margin-bottom: 16px; box-shadow: 0 2px 12px rgba(15,23,42,0.04);
    }
    .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
    input, select {
      background: #ffffff; color: var(--text); border: 1px solid #cbd5e1; border-radius: 8px;
      padding: 8px 11px; font-size: 13px; outline: none;
    }
    input:focus, select:focus { border-color: var(--cyan); box-shadow: 0 0 0 3px rgba(37,99,235,0.12); }
    .grow { flex: 1; min-width: 240px; }
    button.btn {
      background: #2563eb; color: #ffffff; font-weight: 700;
      border: 0; border-radius: 8px; padding: 9px 14px; font-size: 12.5px; cursor: pointer;
    }
    button.btn:hover { background: #1d4ed8; }
    button.btn.sec {
      background: #f8fafc; color: #1e293b; border: 1px solid #cbd5e1;
    }
    button.btn.sec:hover { border-color: #2563eb; color: #1d4ed8; }
    button.btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat { background: var(--panel2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
    .stat .k { font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 700; letter-spacing: 0.04em; }
    .stat .v { font-size: 20px; font-weight: 800; margin-top: 4px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { font-size: 11px; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; background: #f8fafc; }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 800;
    }
    .PASS, .SAFE { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
    .WATCH, .CAUTION, .MEDIUM { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .UNKNOWN, .UNVERIFIED, .REQUIRE_MANUAL_REVIEW { background: #ede9fe; color: #5b21b6; border: 1px solid #c4b5fd; }
    .REJECT, .DANGER, .CRITICAL, .HIGH { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .INFO { background: #dbeafe; color: #1e40af; border: 1px solid #93c5fd; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    pre {
      background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 12px;
      overflow-x: auto; font-size: 12px; max-height: 400px; color: #e2e8f0;
    }
    .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
    .hidden { display: none; }
    .footer {
      margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--border);
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
      color: var(--muted); font-size: 12px;
    }
    .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
    .chip {
      font-size: 11.5px; background: #f1f5f9; border: 1px solid #cbd5e1; color: #1e293b;
      padding: 4px 10px; border-radius: 7px; cursor: pointer; font-weight: 600;
    }
    .chip:hover { border-color: var(--cyan); color: #1d4ed8; background: #eff6ff; }
    .cg-telemetry {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px;
      background: #f7fee7; border: 1px solid #bef264; border-radius: 10px; padding: 8px 13px;
      margin-bottom: 14px; font-size: 12px; color: #365314;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <div class="logo">ST</div>
        <div>
          <h1>SolTail Guardian <span class="badge INFO">v6.1 · FAIL-CLOSED AGENT</span></h1>
          <div class="sub">Owner-Grouped Non-LP Concentration · On-Chain DEX LP Vault Proof · CoinGecko Analyst+ Holders · Hashed 6-Tool MCP</div>
        </div>
      </div>
      <div class="pills">
        <span class="pill sol">Solana Mainnet RPC + Blinks</span>
        <span class="pill cg"><a href="https://www.coingecko.com/en/api" target="_blank" rel="noopener" style="color:#365314">Data provided by CoinGecko ↗</a></span>
        <button id="btn-connect-wallet" class="btn" style="padding:7px 12px;font-size:12px">Connect Phantom / Solflare</button>
      </div>
    </div>

    <div class="disclosure-banner">
      <div><strong>Ownership Disclosure:</strong> ${OWNERSHIP_DISCLOSURE}</div>
      <div><strong>Fail-Closed Policy:</strong> Unverified holders or liquidity -&gt; <code>UNKNOWN</code> (never <code>SAFE</code> / <code>PASS</code>)</div>
    </div>

    <div class="cg-telemetry">
      <div><strong>Live Verification Pipeline:</strong> CoinGecko On-Chain (<code>trending_pools</code>, <code>tokens/{mint}/info</code>, <code>top_holders</code>, <code>holders_chart</code>) -&gt; Solana Mainnet RPC (<code>getAccountInfo</code>, <code>getTokenLargestAccounts</code>, <code>getMultipleAccounts</code> owner/program LP proof)</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        <button id="btn-batch-bluechips" class="chip">Batch RugCheck: JUP·BONK</button>
        <button id="btn-export-triage-csv" class="chip">Export CSV</button>
        <button id="btn-export-triage-json" class="chip">Export JSON</button>
      </div>
    </div>

    <div id="ticker" class="ticker">
      <div class="tcard"><div class="sym">Loading CoinGecko v3...</div><div class="px">—</div></div>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="triage">1. Autonomous Agent Triage</button>
      <button class="tab" data-tab="audit">2. Deep Mint Audit + LP Vault Proof + Blink</button>
      <button class="tab" data-tab="wallet">3. Solana Wallet Exposure Guard</button>
      <button class="tab" data-tab="mcp">4. Live MCP Server Playground</button>
    </div>

    <!-- TAB 1: AUTONOMOUS AGENT TRIAGE -->
    <section id="panel-triage" class="card">
      <div class="controls">
        <select id="triage-mode">
          <option value="trending">CoinGecko Trending Solana Pools</option>
          <option value="new">CoinGecko Newly Created Solana Pools</option>
        </select>
        <input id="triage-min-score" type="number" value="65" min="0" max="100" style="width:115px" title="Min Risk Score" />
        <input id="triage-min-liq" type="number" value="50000" min="0" step="10000" style="width:140px" title="Min Pool Liquidity USD" />
        <select id="triage-limit">
          <option value="3" selected>Audit 3 pools (fast)</option>
          <option value="5">Audit 5 pools</option>
          <option value="8">Audit 8 pools</option>
        </select>
        <button id="btn-triage" class="btn">Run Autonomous Agent Loop</button>
      </div>
      <div class="sub" style="margin-bottom:12px">
        Fetches live Solana long-tail DEX pools from CoinGecko On-Chain API, verifies SPL <code>mintAuthority</code>, <code>freezeAuthority</code>, owner-grouped holder concentration &amp; on-chain DEX LP vault program IDs via Solana Mainnet RPC, then classifies each token into <b>PASS</b>, <b>WATCH</b>, or <b>REJECT</b> (fail-closed on missing proofs).
      </div>
      <div id="triage-stats" class="stats"></div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>Token / Mint</th>
              <th>Price &amp; 24h Vol</th>
              <th>Pool Reserve</th>
              <th>Solana Authorities &amp; Non-LP Top-10</th>
              <th>Score</th>
              <th>Agent Decision</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody id="triage-body">
            <tr><td colspan="7" class="sub">Click "Run Autonomous Agent Loop" or wait for initial live scan...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- TAB 2: DEEP MINT AUDIT + SWAP GUARDRAIL + SOLANA BLINK -->
    <section id="panel-audit" class="card hidden">
      <div class="chip-row">
        <span class="sub" style="padding:4px 4px 0 0">Quick presets:</span>
        <button class="chip" data-mint="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN">JUP (Jupiter)</button>
        <button class="chip" data-mint="DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263">BONK</button>
        <button class="chip" data-mint="4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R">RAY (Raydium)</button>
        <button class="chip" data-mint="jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL">JTO (Jito)</button>
        <button class="chip" data-mint="EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v">USDC (Solana)</button>
      </div>
      <div class="controls">
        <input id="audit-mint" class="grow mono" value="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN" placeholder="Paste any Solana SPL mint address..." />
        <input id="audit-trade-usd" type="number" value="2500" min="10" step="100" style="width:140px" title="Proposed Trade USD" />
        <button id="btn-audit" class="btn">Audit Token &amp; Simulate Guardrail</button>
        <button id="btn-blink-sim" class="btn sec">Simulate Solana Mainnet Blink TX</button>
        <button id="btn-export-audit" class="btn sec">Export Evidence JSON</button>
      </div>
      <div id="token-intel-banner" class="sub" style="margin-bottom:10px"></div>
      <div id="audit-output" class="grid2"></div>
      <div id="lp-proof-output" style="margin-top:14px"></div>
      <div id="blink-output" style="margin-top:14px"></div>
    </section>

    <!-- TAB 3: READ-ONLY SOLANA WALLET GUARD -->
    <section id="panel-wallet" class="card hidden">
      <div class="controls">
        <input id="wallet-addr" class="grow mono" value="vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" placeholder="Paste any public Solana wallet address (read-only, zero signing)..." />
        <button id="btn-wallet" class="btn">Scan Wallet Exposure</button>
      </div>
      <div id="wallet-stats" class="stats"></div>
      <div id="wallet-output"></div>
    </section>

    <!-- TAB 4: LIVE MCP PLAYGROUND -->
    <section id="panel-mcp" class="card hidden">
      <div class="controls">
        <select id="mcp-preset">
          <option value="list">tools/list — Discover all 6 Agent MCP Tools</option>
          <option value="audit">tools/call — audit_solana_token (JUP + Evidence Bundle)</option>
          <option value="sim">tools/call — simulate_swap_guardrail (BONK, $5,000)</option>
          <option value="triage">tools/call — autonomous_watchlist_triage (top 4 trending)</option>
          <option value="forensics">tools/call — inspect_pool_orderflow_forensics (JUP live trades)</option>
        </select>
        <button id="btn-mcp" class="btn">Send Live JSON-RPC 2.0 to /mcp</button>
      </div>
      <div class="sub" style="margin-bottom:10px">
        MCP Endpoint: <code class="mono">${safeOrigin || ""}/mcp</code> · Server Card: <a href="/.well-known/mcp/server-card.json" target="_blank">/.well-known/mcp/server-card.json</a> · Solana Actions Manifest: <a href="/actions.json" target="_blank">/actions.json</a>
      </div>
      <pre id="mcp-out">Click "Send Live JSON-RPC 2.0 to /mcp" to test live tool execution...</pre>
    </section>

    <div class="footer">
      <div>
        <b>SolTail Guardian v6.1</b> · ${OWNERSHIP_DISCLOSURE}
      </div>
      <div>
        Market &amp; On-Chain DEX <a href="https://www.coingecko.com/en/api" target="_blank" rel="noopener">Data provided by CoinGecko</a> · Live SPL &amp; LP Vault verification via Solana Mainnet RPC
      </div>
    </div>
  </div>

<script>
const $ = (id) => document.getElementById(id);
const fmtUsd = (n) => {
  if (n === null || n === undefined || !Number.isFinite(Number(n))) return "Unavailable";
  const v = Number(n);
  if (v >= 1e9) return "$" + (v / 1e9).toFixed(2) + "B";
  if (v >= 1e6) return "$" + (v / 1e6).toFixed(2) + "M";
  if (v >= 1e3) return "$" + (v / 1e3).toFixed(1) + "K";
  if (v >= 1) return "$" + v.toFixed(2);
  if (v > 0) return "$" + v.toPrecision(4);
  return "$0.00";
};
const fmtPct = (n) => (n === null || n === undefined || !Number.isFinite(Number(n))) ? "Unverified" : Number(n).toFixed(2) + "%";
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    ["triage", "audit", "wallet", "mcp"].forEach((t) => $("panel-" + t).classList.toggle("hidden", t !== btn.dataset.tab));
  });
});

document.querySelectorAll(".chip[data-mint]").forEach((c) => {
  c.addEventListener("click", () => {
    $("audit-mint").value = c.dataset.mint;
    runAudit();
  });
});

async function loadTicker() {
  try {
    const r = await fetch("/api/benchmarks");
    const d = await r.json();
    const map = [
      ["SOL", "solana"],
      ["JUP", "jupiter-exchange-solana"],
      ["JTO", "jito-governance-token"],
      ["RAY", "raydium"],
      ["BONK", "bonk"],
      ["PYTH", "pyth-network"],
    ];
    $("ticker").innerHTML = map.map(([sym, id]) => {
      const p = d.prices?.[id];
      if (!p) return "";
      const chg = Number(p.usd_24h_change || 0);
      return '<div class="tcard"><div class="sym">' + sym + ' · CoinGecko</div><div class="px">' + fmtUsd(p.usd) +
        '</div><div class="chg ' + (chg >= 0 ? "up" : "down") + '">' + (chg >= 0 ? "+" : "") + chg.toFixed(2) + '% (24h)</div></div>';
    }).join("");
  } catch (e) {
    $("ticker").innerHTML = '<div class="tcard"><div class="sym">Ticker Error</div><div class="sub">' + esc(e.message) + '</div></div>';
  }
}

async function runTriage() {
  $("btn-triage").disabled = true;
  $("triage-body").innerHTML = '<tr><td colspan="7" class="sub">Running fail-closed CoinGecko On-Chain + Solana Mainnet RPC agent scan...</td></tr>';
  try {
    const mode = $("triage-mode").value;
    const minScore = $("triage-min-score").value;
    const minLiq = $("triage-min-liq").value;
    const limit = $("triage-limit").value;
    const r = await fetch("/api/triage?mode=" + encodeURIComponent(mode) + "&limit=" + encodeURIComponent(limit) + "&minScore=" + encodeURIComponent(minScore) + "&minLiquidityUsd=" + encodeURIComponent(minLiq));
    const d = await r.json();
    if (d.error) throw new Error(d.error);
    window.__LAST_TRIAGE__ = d;
    const s = d.triage.summary;
    $("triage-stats").innerHTML =
      '<div class="stat"><div class="k">Pools Audited</div><div class="v">' + s.evaluated + '</div></div>' +
      '<div class="stat"><div class="k">Autonomous PASS</div><div class="v up">' + s.passed + '</div></div>' +
      '<div class="stat"><div class="k">WATCH (Guardrail)</div><div class="v" style="color:#d97706">' + s.watch + '</div></div>' +
      '<div class="stat"><div class="k">Auto REJECT</div><div class="v down">' + s.rejected + '</div></div>' +
      '<div class="stat"><div class="k">Fail-Closed</div><div class="v" style="color:#5b21b6">' + s.unverifiedFailClosed + '</div></div>';

    $("triage-body").innerHTML = d.triage.decisions.map((item, idx) => {
      const raw = d.items?.[idx];
      const oc = raw?.onchain;
      const firstReason = item.reasons[0];
      const boundsReason = item.holderCheckStatus === "VERIFIED"
        ? [firstReason, ...(raw?.risk?.unverifiedReasons ?? [])].find((reason) => reason?.startsWith("Solana RPC top-20 sample verifies"))
        : undefined;
      const displayReason = boundsReason && firstReason?.startsWith("Fail-closed: holder concentration unverified")
        ? boundsReason : firstReason;
      const authTxt = oc?.found
        ? '<span class="badge ' + (oc.mintAuthorityRevoked ? "PASS" : "REJECT") + '">' + (oc.mintAuthorityRevoked ? "Mint Revoked" : "MINT ACTIVE") + '</span> ' +
          '<span class="badge ' + (oc.freezeAuthorityRevoked ? "PASS" : "REJECT") + '">' + (oc.freezeAuthorityRevoked ? "Freeze Revoked" : "FREEZE ACTIVE") + '</span>' +
          "<br/><span class='sub'>Non-LP Top-10: <b>" + fmtPct(oc.nonLpTop10OwnersPct) + "</b>" +
          (oc.lpVaultProofs?.length ? " (" + oc.lpVaultProofs.length + " LP excl.)" : "") +
          (boundsReason ? " · Top-20 RPC verified · fail-closed bounds" : "") + "</span>"
        : "<span class='badge UNKNOWN'>RPC Unverified</span>";
      return "<tr>" +
        "<td><b>" + esc(item.symbol) + "</b><br/><span class='mono sub'>" + esc(item.mint.slice(0, 6)) + "..." + esc(item.mint.slice(-4)) + "</span></td>" +
        "<td>" + fmtUsd(item.priceUsd) + "<br/><span class='sub'>Vol: " + fmtUsd(item.volume24hUsd) + "</span></td>" +
        "<td>" + fmtUsd(item.reserveUsd) + "<br/><span class='sub'>Max safe: " + (item.maxSafeTradeUsd === null ? "Unverified / Quote Required" : fmtUsd(item.maxSafeTradeUsd)) + "</span></td>" +
        "<td>" + authTxt + "</td>" +
        "<td><b>" + item.score + "/100</b> (" + esc(item.grade) + ")<br/><span class='badge " + esc(item.verdict) + "'>" + esc(item.verdict) + "</span></td>" +
        "<td><span class='badge " + esc(item.decision) + "'>" + esc(item.decision) + "</span><br/><span class='sub'>" + esc(displayReason) + "</span></td>" +
        "<td><button class='chip' data-jump-mint='" + esc(item.mint) + "'>Inspect &amp; Blink</button></td>" +
        "</tr>";
    }).join("");
  } catch (e) {
    $("triage-body").innerHTML = '<tr><td colspan="7" class="down">Error: ' + esc(e.message) + '</td></tr>';
  } finally {
    $("btn-triage").disabled = false;
  }
}

window.jumpAudit = function(mint) {
  $("audit-mint").value = mint;
  document.querySelector('.tab[data-tab="audit"]').click();
  runAudit();
};
document.addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-jump-mint]");
  if (btn) window.jumpAudit(btn.getAttribute("data-jump-mint"));
});

async function runAudit() {
  const mint = $("audit-mint").value.trim();
  const tradeUsd = Number($("audit-trade-usd").value || 2500);
  if (!mint) return;
  $("btn-audit").disabled = true;
  $("audit-output").innerHTML = '<div class="stat">Auditing SPL mint via CoinGecko Analyst+ On-Chain + Solana Mainnet RPC...</div>';
  $("lp-proof-output").innerHTML = "";
  $("blink-output").innerHTML = "";
  try {
    const aRes = await fetch("/api/audit/" + encodeURIComponent(mint));
    const a = await aRes.json();
    const sRes = await fetch("/api/simulate?mint=" + encodeURIComponent(mint) + "&tradeUsd=" + encodeURIComponent(tradeUsd));
    const sim = await sRes.json().catch(() => null);
    const forensic = await fetch("/api/forensics/" + encodeURIComponent(mint))
      .then(async (res) => {
        if (!res.ok) throw new Error("Forensics endpoint returned HTTP " + res.status);
        const body = await res.json();
        if (!body?.forensics) throw new Error(body?.error || "Forensics data is unavailable");
        return body;
      })
      .catch((error) => ({ forensics: { verdict: "UNVERIFIED", tradeCount: 0, uniqueTraders: 0 }, ownershipDisclosure: "Orderflow forensics unavailable: " + error.message }));
    if (a.error) throw new Error(a.error);
    const g = !sRes.ok || sim?.error || !sim?.guardrail ? {
      recommendedAction: "ABORT",
      rationale: sim?.guardrail?.rationale || sim?.error || ("Swap guardrail HTTP " + sRes.status),
      failClosed: true,
    } : sim.guardrail;
    const hc = a.holdersChart7d;
    const cgTh = a.coingeckoTopHolders;
    const holderChartTxt = hc?.status === "AVAILABLE"
      ? (hc.latestCount?.toLocaleString("en-US") + " holders (" + (hc.deltaPct >= 0 ? "+" : "") + hc.deltaPct + "% 7d)")
      : "Unavailable (" + esc(hc?.reason || "n/a") + ")";
    const cgThTxt = cgTh?.status === "AVAILABLE" && cgTh.top10Pct != null
      ? (cgTh.top10Pct + "% across " + cgTh.holdersCount + " CG rows")
      : "Unavailable";

    $("token-intel-banner").innerHTML =
      '<div class="stat" style="padding:10px 14px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">' +
        '<div><span class="badge ' + (a.token.gtScore != null ? "PASS" : "INFO") + '">CoinGecko GT Score: ' + (a.token.gtScore != null ? Number(a.token.gtScore).toFixed(1) + '/100' : 'Unavailable') + '</span> &nbsp;<b>' + esc(a.token.name) + '</b> ' +
        (a.token.coingeckoCoinId ? '(<code class="mono">' + esc(a.token.coingeckoCoinId) + '</code>)' : '') +
        ' · 7D Holders: <b>' + holderChartTxt + '</b> · CG Top-10: <b>' + esc(cgThTxt) + '</b></div>' +
        '<div class="mono sub">Evidence SHA-256: ' + esc(a.evidenceBundle?.evidenceSha256 || "—") + '</div>' +
      '</div>';

    const guardClass = g.recommendedAction === "EXECUTE" ? "PASS" : g.recommendedAction === "SPLIT_ORDERS" ? "WATCH" : g.recommendedAction === "REQUIRE_MANUAL_REVIEW" ? "UNKNOWN" : "REJECT";
    const hasHolderBounds = a.onchain?.holderCheckStatus === "VERIFIED" &&
      a.risk.unverifiedReasons?.some((reason) => reason.startsWith("Solana RPC top-20 sample verifies"));

    $("audit-output").innerHTML =
      '<div class="stat">' +
        '<div class="k">Token &amp; Fail-Closed Risk Verdict</div>' +
        '<div class="v">' + esc(a.token.name) + ' (' + esc(a.token.symbol) + ') · <span class="badge ' + esc(a.risk.verdict) + '">' + a.risk.score + '/100 ' + esc(a.risk.verdict) + ' (' + esc(a.risk.grade) + ')</span></div>' +
        '<div class="sub" style="margin-top:6px">Price: <b>' + fmtUsd(a.token.priceUsd) + '</b> · Pool Liquidity: <b>' + fmtUsd(a.primaryPool ? a.primaryPool.reserveUsd : a.token?.totalReserveUsd) + '</b> · 24h Vol: <b>' + fmtUsd(a.token.volume24hUsd) + '</b></div>' +
        '<div class="sub">Slot #' + esc(a.onchain?.slot ?? "n/a") + ' · Standard: ' + esc(a.onchain?.tokenStandard ?? "n/a") + ' · Holder Check: <b>' + esc(a.onchain?.holderCheckStatus || "UNAVAILABLE") + '</b></div>' +
        '<div class="sub">Non-LP Top-10 Owners: <b>' + fmtPct(a.onchain?.nonLpTop10OwnersPct) + '</b>' +
        (hasHolderBounds ? ' · Top-20 RPC verified · fail-closed bounds' : '') +
        ' · Owner-Grouped Top-10: <b>' + fmtPct(a.onchain?.ownerGroupedTop10Pct) + '</b> · Raw Top-10 Accts: <b>' + fmtPct(a.onchain?.rawTop10AccountsPct) + '</b> · Verified LP Excluded: <b>' + fmtPct(a.onchain?.lpVaultSupplyPct) + '</b></div>' +
        '<div style="margin-top:10px">' + (a.risk.findings || []).map((f) => '<div style="margin:6px 0"><span class="badge ' + esc(f.severity) + '">' + esc(f.severity) + '</span> ' + esc(f.detail) + '</div>').join("") + '</div>' +
      '</div>' +
      '<div class="stat">' +
        '<div class="k">Pool Orderflow Forensics · ' + esc(forensic.forensics?.verdict || "UNVERIFIED") + '</div>' +
        '<div class="sub">' + esc(forensic.forensics?.tradeCount ?? 0) + ' valid trades · ' + esc(forensic.forensics?.uniqueTraders ?? 0) + ' traders · CoinGecko attributed data</div>' +
        '<div class="sub">' + esc(forensic.ownershipDisclosure || "") + '</div>' +
      '</div>' +
      '<div class="stat">' +
        '<div class="k">Autonomous Execution Guardrail ($' + tradeUsd.toLocaleString() + ' Swap)</div>' +
        '<div class="v"><span class="badge ' + guardClass + '">' + esc(g.recommendedAction) + '</span></div>' +
        '<div class="sub" style="margin-top:8px">' + esc(g.rationale) + '</div>' +
        '<div class="sub" style="margin-top:8px">Est. Price Impact: <b>' + (g.estimatedPriceImpactPct != null ? esc(g.estimatedPriceImpactPct) + '%' : 'Unavailable') + '</b> · Suggested Chunks: <b>' + esc(g.suggestedChunks) + ' x ' + fmtUsd(g.suggestedChunkUsd) + '</b></div>' +
        (g.slippageModel ? '<div class="sub">Slippage model: ' + esc(g.slippageModel) + '</div>' : '') +
        (g.slippageModel === "JUPITER_EXECUTABLE_QUOTE"
          ? '<div class="sub">Jupiter route: ' + esc(g.jupiterQuote.routeLabels.join(" → ")) + ' · Price impact: ' + esc(g.jupiterQuote.priceImpactBps) + ' bps</div>'
          : '') +
        '<div style="margin-top:14px;padding-top:10px;border-top:1px solid #dce4ef">' +
          '<div class="k">Executable Solana Mainnet Action / Blink</div>' +
          '<div class="mono sub" style="margin-top:4px;word-break:break-all">' + esc(a.solanaBlink?.actionUrl) + '</div>' +
          '<div style="margin-top:8px"><a href="' + esc(a.solanaBlink?.dialToPreview) + '" target="_blank" rel="noopener">Open in Dialect Blink Inspector →</a></div>' +
        '</div>' +
      '</div>';

    const vaults = a.onchain?.lpVaultProofs || [];
    $("lp-proof-output").innerHTML = vaults.length
      ? '<div class="stat"><div class="k">Cryptographically Verified On-Chain DEX LP Vaults Excluded (' + vaults.length + ')</div>' +
        '<table style="margin-top:8px"><thead><tr><th>DEX Label</th><th>Vault Owner</th><th>On-Chain Program ID</th><th>Verification Method</th><th>% Supply</th></tr></thead><tbody>' +
        vaults.map((v) => '<tr><td><b>' + esc(v.dexLabel) + '</b></td><td class="mono">' + esc(v.owner) + '</td><td class="mono">' + esc(v.dexProgram) + '</td><td>' + esc(v.verificationMethod) + '</td><td><b>' + fmtPct(v.pctOfSupply) + '</b></td></tr>').join("") +
        '</tbody></table></div>'
      : '<div class="stat"><div class="k">Verified On-Chain DEX LP Vaults in Top-20 Accounts</div><div class="sub">No DEX program-owned LP vaults detected among the top 20 token accounts for this mint.</div></div>';

    window.__LAST_AUDIT__ = { audit: a, guardrail: g };
  } catch (e) {
    $("audit-output").innerHTML = '<div class="stat down">Audit Error: ' + esc(e.message) + '</div>';
  } finally {
    $("btn-audit").disabled = false;
  }
}

async function runBlinkSim() {
  const mint = $("audit-mint").value.trim();
  $("btn-blink-sim").disabled = true;
  $("blink-output").innerHTML = '<pre>Building SPL Memo v2 Blink TX and simulating on live Solana Mainnet RPC...</pre>';
  try {
    const r = await fetch("/api/actions/simulate?mint=" + encodeURIComponent(mint));
    const d = await r.json();
    $("blink-output").innerHTML = '<pre>' + esc(JSON.stringify(d, null, 2)) + '</pre>';
  } catch (e) {
    $("blink-output").innerHTML = '<pre>Error: ' + esc(e.message) + '</pre>';
  } finally {
    $("btn-blink-sim").disabled = false;
  }
}

async function runWallet() {
  const addr = $("wallet-addr").value.trim();
  if (!addr) return;
  $("btn-wallet").disabled = true;
  $("wallet-output").innerHTML = '<div class="sub">Scanning Solana Mainnet RPC SPL &amp; Token-2022 accounts + CoinGecko batch prices...</div>';
  try {
    const r = await fetch("/api/wallet/" + encodeURIComponent(addr));
    const d = await r.json();
    if (d.error) throw new Error(d.error);
    $("wallet-stats").innerHTML =
      '<div class="stat"><div class="k">Total Valued Portfolio</div><div class="v">' + fmtUsd(d.totalPortfolioUsd) + '</div></div>' +
      '<div class="stat"><div class="k">SOL Balance</div><div class="v">' + d.solBalance + ' SOL</div></div>' +
      '<div class="stat"><div class="k">SPL + Token-2022 Found</div><div class="v">' + d.tokenCount + '</div></div>' +
      '<div class="stat"><div class="k">Unpriced Long-Tail</div><div class="v" style="color:#d97706">' + d.unpricedLongTailCount + '</div></div>';
    $("wallet-output").innerHTML = '<table><thead><tr><th>SPL Mint</th><th>Standard</th><th>Balance</th><th>CoinGecko Price</th><th>Value (USD)</th><th>Inspect</th></tr></thead><tbody>' +
      (d.holdings || []).slice(0, 15).map((h) =>
        '<tr><td class="mono">' + esc(h.mint) + '</td><td>' + esc(h.tokenStandard || "SPL Token") + '</td><td>' + h.uiAmount.toLocaleString() + '</td><td>' + (h.pricedByCoinGecko ? fmtUsd(h.priceUsd) : '<span class="badge WATCH">Unpriced Long-Tail</span>') +
        '</td><td>' + fmtUsd(h.valueUsd) + '</td><td><button class="chip" data-jump-mint="' + esc(h.mint) + '">Audit Mint</button></td></tr>'
      ).join("") + '</tbody></table>';
  } catch (e) {
    $("wallet-output").innerHTML = '<div class="down">Error: ' + esc(e.message) + '</div>';
  } finally {
    $("btn-wallet").disabled = false;
  }
}

async function runMcp() {
  const preset = $("mcp-preset").value;
  let payload;
  if (preset === "list") payload = { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} };
  else if (preset === "audit") payload = { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "audit_solana_token", arguments: { mint: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN" } } };
  else if (preset === "sim") payload = { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "simulate_swap_guardrail", arguments: { mint: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", tradeUsd: 5000 } } };
  else if (preset === "forensics") payload = { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "inspect_pool_orderflow_forensics", arguments: { mint: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN" } } };
  else payload = { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "autonomous_watchlist_triage", arguments: { mode: "trending", limit: 4 } } };

  $("mcp-out").textContent = "POST /mcp " + JSON.stringify(payload) + "\\n\\nWaiting for live MCP response...";
  try {
    const r = await fetch("/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const d = await r.json();
    $("mcp-out").textContent = JSON.stringify(d, null, 2);
  } catch (e) {
    $("mcp-out").textContent = "Error: " + e.message;
  }
}

$("btn-triage").addEventListener("click", runTriage);
$("btn-batch-bluechips").addEventListener("click", async () => {
  $("triage-body").innerHTML = '<tr><td colspan="7" class="sub">Running parallel live SPL + CoinGecko Pro RugCheck on JUP, BONK...</td></tr>';
  try {
    const res = await fetch("/api/batch-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mints: [
          "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
          "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
        ],
      }),
    });
    const d = await res.json();
    window.__LAST_TRIAGE__ = d;
    const rows = d.results || [];
    $("triage-stats").innerHTML =
      '<div class="stat"><div class="k">Batch Audited</div><div class="v">' + rows.length + '</div></div>' +
      '<div class="stat"><div class="k">SAFE</div><div class="v up">' + rows.filter((x) => x.verdict === "SAFE").length + '</div></div>' +
      '<div class="stat"><div class="k">CAUTION</div><div class="v" style="color:#d97706">' + rows.filter((x) => x.verdict === "CAUTION").length + '</div></div>' +
      '<div class="stat"><div class="k">UNKNOWN</div><div class="v" style="color:#5b21b6">' + rows.filter((x) => x.verdict === "UNKNOWN").length + '</div></div>' +
      '<div class="stat"><div class="k">DANGER</div><div class="v down">' + rows.filter((x) => x.verdict === "DANGER").length + '</div></div>';
    $("triage-body").innerHTML = rows.map((x) =>
      x.error
        ? '<tr><td colspan="7" class="down">' +
          (x.verdict ? '<span class="badge ' + esc(x.verdict) + '">' + esc(x.verdict) + '</span> ' : '') +
          (x.guardrail?.recommendedAction ? '<b>' + esc(x.guardrail.recommendedAction) + '</b> ' : '') +
          esc(x.mint) + ': ' + esc(x.error) + '</td></tr>'
        : '<tr><td><b>' + esc(x.symbol) + '</b><br/><span class="mono sub">' + esc(x.mint.slice(0, 6)) + '...' + esc(x.mint.slice(-4)) + '</span></td>' +
          '<td>' + fmtUsd(x.priceUsd) + '<br/><span class="sub">' + esc(x.name) + '</span></td>' +
          '<td>' + fmtUsd(x.reserveUsd) + '</td>' +
          '<td><span class="badge ' + (x.mintRevoked === true ? "PASS" : x.mintRevoked === false ? "REJECT" : "UNKNOWN") + '">' + (x.mintRevoked === true ? "Mint Revoked" : x.mintRevoked === false ? "MINT ACTIVE" : "Mint ?") + '</span> ' +
          '<span class="badge ' + (x.freezeRevoked === true ? "PASS" : x.freezeRevoked === false ? "REJECT" : "UNKNOWN") + '">' + (x.freezeRevoked === true ? "Freeze Revoked" : x.freezeRevoked === false ? "FREEZE ACTIVE" : "Freeze ?") + '</span><br/><span class="sub">Non-LP Top-10: <b>' + fmtPct(x.nonLpTop10OwnersPct) + '</b></span></td>' +
          '<td><b>' + x.score + '/100</b> (' + esc(x.grade) + ')</td>' +
          '<td><span class="badge ' + esc(x.verdict) + '">' + esc(x.verdict) + '</span></td>' +
          '<td><button class="chip" data-jump-mint="' + esc(x.mint) + '">Inspect &amp; Blink</button></td></tr>'
    ).join("");
  } catch (e) {
    $("triage-body").innerHTML = '<tr><td colspan="7" class="down">Batch error: ' + esc(e.message) + '</td></tr>';
  }
});
$("btn-export-triage-csv").addEventListener("click", () => {
  const data = window.__LAST_TRIAGE__;
  const rows = data?.triage?.decisions || data?.results || [];
  if (!rows.length) { alert("Run a scan first!"); return; }
  const lines = ["symbol,mint,priceUsd,reserveUsd,nonLpTop10OwnersPct,score,grade,decision,evidenceSha256"];
  for (const r of rows) lines.push([r.symbol, r.mint, r.priceUsd ?? "", r.reserveUsd ?? "", r.nonLpTop10OwnersPct ?? "", r.score, r.grade, r.decision || r.verdict, r.evidenceSha256 || ""].join(","));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([lines.join("\\n")], { type: "text/csv" }));
  a.download = "soltail-v6.1-security-audit.csv";
  a.click();
});
$("btn-export-triage-json").addEventListener("click", () => {
  if (!window.__LAST_TRIAGE__) { alert("Run a scan first!"); return; }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(window.__LAST_TRIAGE__, null, 2)], { type: "application/json" }));
  a.download = "soltail-v6.1-security-audit.json";
  a.click();
});
$("btn-audit").addEventListener("click", runAudit);
$("btn-export-audit").addEventListener("click", () => {
  if (!window.__LAST_AUDIT__) { alert("Run an audit first!"); return; }
  const blob = new Blob([JSON.stringify(window.__LAST_AUDIT__, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "soltail-evidence-" + ($("audit-mint").value.trim().slice(0, 8) || "token") + ".json";
  document.body.appendChild(a);
  a.click();
  a.remove();
});
$("btn-blink-sim").addEventListener("click", runBlinkSim);
$("btn-wallet").addEventListener("click", runWallet);
$("btn-mcp").addEventListener("click", runMcp);
$("btn-connect-wallet").addEventListener("click", async () => {
  const provider = window.phantom?.solana?.isPhantom ? window.phantom.solana : window.solflare?.isSolflare ? window.solflare : window.solana;
  if (!provider) {
    alert("No Solana wallet (Phantom / Solflare) detected. You can paste any public Solana wallet address in Tab 3 for instant zero-custody exposure scanning.");
    return;
  }
  try {
    const resp = await provider.connect();
    const pk = resp.publicKey.toString();
    $("btn-connect-wallet").textContent = "Wallet: " + pk.slice(0, 4) + "..." + pk.slice(-4);
    $("wallet-addr").value = pk;
    document.querySelector('.tab[data-tab="wallet"]').click();
    await runWallet();
  } catch (err) {
    alert("Wallet connection cancelled: " + (err?.message || err));
  }
});

loadTicker();
const initTab = new URLSearchParams(location.search).get("tab");
if (initTab === "audit") {
  document.querySelector('.tab[data-tab="audit"]').click();
  runAudit();
} else if (initTab === "wallet") {
  document.querySelector('.tab[data-tab="wallet"]').click();
  runWallet();
} else if (initTab === "mcp") {
  document.querySelector('.tab[data-tab="mcp"]').click();
  runMcp();
} else {
  runTriage();
}
</script>
</body>
</html>`;
}
