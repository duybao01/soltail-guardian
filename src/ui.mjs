/**
 * Sleek dark-mode interactive web console for SolTail Guardian.
 * Showcases live CoinGecko v3 benchmarks, autonomous Solana long-tail triage,
 * deep SPL mint auditing, wallet exposure scanning, Solana Actions/Blinks, and MCP playground.
 */

export function renderDashboardHtml(origin = "") {
  const safeOrigin = String(origin || "").replace(/\/$/, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SolTail Guardian — Autonomous Solana Long-Tail Risk &amp; Liquidity AI Agent</title>
  <style>
    :root {
      --bg: #070b14;
      --panel: #0f172a;
      --panel2: #111c34;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --green: #22c55e;
      --cyan: #06b6d4;
      --purple: #a855f7;
      --amber: #f59e0b;
      --red: #ef4444;
      --cg: #8dc63f;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at 15% 0%, #101b36 0%, var(--bg) 52%);
      color: var(--text);
      line-height: 1.5;
    }
    a { color: var(--cyan); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 20px 18px 56px; }
    .topbar {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
      border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 18px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 42px; height: 42px; border-radius: 12px;
      background: linear-gradient(135deg, #14f195 0%, #9945ff 55%, #8dc63f 100%);
      display: grid; place-items: center; font-weight: 900; color: #050811; font-size: 18px;
    }
    h1 { margin: 0; font-size: 21px; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 13px; margin-top: 2px; }
    .pills { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .pill {
      font-size: 12px; font-weight: 600; padding: 5px 10px; border-radius: 999px;
      background: rgba(255,255,255,0.04); border: 1px solid var(--border); color: var(--text);
    }
    .pill.cg { border-color: rgba(141,198,63,0.45); color: #b7eb73; background: rgba(141,198,63,0.09); }
    .pill.sol { border-color: rgba(20,241,149,0.4); color: #5ef8ba; background: rgba(20,241,149,0.08); }
    .ticker {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px;
      margin-bottom: 18px;
    }
    .tcard {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 10px 12px;
    }
    .tcard .sym { font-size: 11px; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
    .tcard .px { font-size: 17px; font-weight: 800; margin-top: 2px; }
    .tcard .chg { font-size: 12px; font-weight: 600; }
    .up { color: var(--green); }
    .down { color: var(--red); }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    .tab {
      background: var(--panel); color: var(--muted); border: 1px solid var(--border);
      padding: 9px 14px; border-radius: 10px; font-weight: 700; font-size: 13px; cursor: pointer;
    }
    .tab.active {
      background: linear-gradient(135deg, rgba(20,241,149,0.16), rgba(153,69,255,0.18));
      color: #fff; border-color: rgba(20,241,149,0.55);
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px;
      margin-bottom: 16px;
    }
    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; }
    input, select {
      background: #091022; color: var(--text); border: 1px solid #293652; border-radius: 9px;
      padding: 9px 12px; font-size: 13px; outline: none;
    }
    input:focus, select:focus { border-color: var(--cyan); }
    .grow { flex: 1; min-width: 240px; }
    button.btn {
      background: linear-gradient(135deg, #14f195, #06b6d4); color: #041016; font-weight: 800;
      border: 0; border-radius: 9px; padding: 9px 16px; font-size: 13px; cursor: pointer;
    }
    button.btn.sec {
      background: #17233f; color: var(--text); border: 1px solid #2a3b63;
    }
    button.btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat { background: var(--panel2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
    .stat .k { font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 700; }
    .stat .v { font-size: 20px; font-weight: 800; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }
    .badge {
      display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 800;
    }
    .PASS, .SAFE { background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.4); }
    .WATCH, .CAUTION, .MEDIUM { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
    .REJECT, .DANGER, .CRITICAL, .HIGH { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.4); }
    .INFO { background: rgba(6,182,212,0.14); color: #38bdf8; border: 1px solid rgba(6,182,212,0.35); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    pre {
      background: #060a14; border: 1px solid var(--border); border-radius: 10px; padding: 12px;
      overflow-x: auto; font-size: 12px; max-height: 400px; color: #cbd5e1;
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
      font-size: 11px; background: #131f3a; border: 1px solid #26365c; color: #cbd5e1;
      padding: 4px 9px; border-radius: 7px; cursor: pointer;
    }
    .chip:hover { border-color: var(--cyan); color: #fff; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <div class="logo">ST</div>
        <div>
          <h1>SolTail Guardian</h1>
          <div class="sub">Autonomous Solana Long-Tail Token Risk, Liquidity &amp; Execution AI Agent (MCP + Solana Actions/Blinks)</div>
        </div>
      </div>
      <div class="pills">
        <span class="pill sol">Solana Mainnet RPC + Devnet Blinks</span>
        <span class="pill cg"><a href="https://www.coingecko.com/en/api" target="_blank" rel="noopener" style="color:#c9f78d">Powered by CoinGecko API ↗</a></span>
        <button id="btn-connect-wallet" class="btn" style="padding:6px 12px;font-size:12px">Connect Phantom / Solflare</button>
      </div>
    </div>

    <div id="ticker" class="ticker">
      <div class="tcard"><div class="sym">Loading CoinGecko v3...</div><div class="px">—</div></div>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="triage">1. Autonomous Agent Triage</button>
      <button class="tab" data-tab="audit">2. Deep Mint Audit + Swap Guardrail + Blink</button>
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
          <option value="5">Audit 5 pools</option>
          <option value="8">Audit 8 pools</option>
        </select>
        <button id="btn-triage" class="btn">Run Autonomous Agent Loop</button>
      </div>
      <div class="sub" style="margin-bottom:12px">
        Fetches live Solana long-tail DEX pools from CoinGecko On-Chain API, verifies SPL <code>mintAuthority</code>, <code>freezeAuthority</code> &amp; top-10 holder concentration via Solana RPC, then autonomously classifies each token into <b>PASS</b>, <b>WATCH</b>, or <b>REJECT</b>.
      </div>
      <div id="triage-stats" class="stats"></div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>Token / Mint</th>
              <th>Price &amp; 24h Vol</th>
              <th>Pool Reserve</th>
              <th>Solana Authorities &amp; Top-10</th>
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
        <button id="btn-blink-sim" class="btn sec">Simulate Solana Devnet Blink TX</button>
        <button id="btn-export-audit" class="btn sec">Export Audit JSON</button>
      </div>
      <div id="token-intel-banner" class="sub" style="margin-bottom:10px"></div>
      <div id="audit-output" class="grid2"></div>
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
          <option value="list">tools/list — Discover all 5 Agent MCP Tools</option>
          <option value="audit">tools/call — audit_solana_token (JUP)</option>
          <option value="sim">tools/call — simulate_swap_guardrail (BONK, $5,000)</option>
          <option value="triage">tools/call — autonomous_watchlist_triage (top 4 trending)</option>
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
        <b>SolTail Guardian</b> · Built for <i>Long Tail: A CoinGecko API Hackathon on Solana</i> · Zero-custody, deterministic &amp; open-source.
      </div>
      <div>
        Market &amp; On-Chain DEX <a href="https://www.coingecko.com" target="_blank" rel="noopener">Data provided by CoinGecko</a> · Live SPL verification via Solana RPC
      </div>
    </div>
  </div>

<script>
const $ = (id) => document.getElementById(id);
const fmtUsd = (n) => {
  const v = Number(n || 0);
  if (v >= 1e9) return "$" + (v / 1e9).toFixed(2) + "B";
  if (v >= 1e6) return "$" + (v / 1e6).toFixed(2) + "M";
  if (v >= 1e3) return "$" + (v / 1e3).toFixed(1) + "K";
  if (v >= 1) return "$" + v.toFixed(2);
  if (v > 0) return "$" + v.toPrecision(4);
  return "$0.00";
};
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    ["triage", "audit", "wallet", "mcp"].forEach((t) => $("panel-" + t).classList.toggle("hidden", t !== btn.dataset.tab));
  });
});

document.querySelectorAll(".chip").forEach((c) => {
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
  $("triage-body").innerHTML = '<tr><td colspan="7" class="sub">Running autonomous CoinGecko On-Chain + Solana RPC agent scan...</td></tr>';
  try {
    const mode = $("triage-mode").value;
    const minScore = $("triage-min-score").value;
    const minLiq = $("triage-min-liq").value;
    const limit = $("triage-limit").value;
    const r = await fetch("/api/triage?mode=" + encodeURIComponent(mode) + "&limit=" + encodeURIComponent(limit) + "&minScore=" + encodeURIComponent(minScore) + "&minLiquidityUsd=" + encodeURIComponent(minLiq));
    const d = await r.json();
    const s = d.triage.summary;
    $("triage-stats").innerHTML =
      '<div class="stat"><div class="k">Pools Audited</div><div class="v">' + s.evaluated + '</div></div>' +
      '<div class="stat"><div class="k">Autonomous PASS</div><div class="v up">' + s.passed + '</div></div>' +
      '<div class="stat"><div class="k">WATCH (Guardrail)</div><div class="v" style="color:#fbbf24">' + s.watch + '</div></div>' +
      '<div class="stat"><div class="k">Auto REJECT</div><div class="v down">' + s.rejected + '</div></div>';

    $("triage-body").innerHTML = d.triage.decisions.map((item, idx) => {
      const raw = d.items?.[idx];
      const oc = raw?.onchain;
      const authTxt = oc?.found
        ? (oc.mintAuthorityRevoked ? "Mint Revoked" : "MINT ACTIVE") + " · " + (oc.freezeAuthorityRevoked ? "Freeze Revoked" : "FREEZE ACTIVE") + (oc.top10HoldersPct != null ? "<br/><span class='sub'>Top 10: " + oc.top10HoldersPct + "%</span>" : "")
        : "<span class='sub'>RPC unverified</span>";
      return "<tr>" +
        "<td><b>" + esc(item.symbol) + "</b><br/><span class='mono sub'>" + esc(item.mint.slice(0, 6)) + "..." + esc(item.mint.slice(-4)) + "</span></td>" +
        "<td>" + fmtUsd(item.priceUsd) + "<br/><span class='sub'>Vol: " + fmtUsd(item.volume24hUsd) + "</span></td>" +
        "<td>" + fmtUsd(item.reserveUsd) + "<br/><span class='sub'>Max safe: " + fmtUsd(item.maxSafeTradeUsd) + "</span></td>" +
        "<td>" + authTxt + "</td>" +
        "<td><b>" + item.score + "/100</b> (" + esc(item.grade) + ")</td>" +
        "<td><span class='badge " + esc(item.decision) + "'>" + esc(item.decision) + "</span><br/><span class='sub'>" + esc(item.reasons[0]) + "</span></td>" +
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
  $("audit-output").innerHTML = '<div class="stat">Auditing SPL mint via CoinGecko On-Chain + Solana RPC...</div>';
  $("blink-output").innerHTML = "";
  try {
    const [aRes, sRes] = await Promise.all([
      fetch("/api/audit/" + encodeURIComponent(mint)),
      fetch("/api/simulate?mint=" + encodeURIComponent(mint) + "&tradeUsd=" + encodeURIComponent(tradeUsd)),
    ]);
    const a = await aRes.json();
    const sim = await sRes.json();
    if (a.error) throw new Error(a.error);
    const g = sim.guardrail || {};
    $("audit-output").innerHTML =
      '<div class="stat">' +
        '<div class="k">Token &amp; Grounded Risk Verdict</div>' +
        '<div class="v">' + esc(a.token.name) + ' (' + esc(a.token.symbol) + ') · <span class="badge ' + esc(a.risk.verdict) + '">' + a.risk.score + '/100 ' + esc(a.risk.verdict) + '</span></div>' +
        '<div class="sub" style="margin-top:6px">Price: <b>' + fmtUsd(a.token.priceUsd) + '</b> · Total Liquidity: <b>' + fmtUsd(a.token.totalReserveUsd) + '</b> · 24h Vol: <b>' + fmtUsd(a.token.volume24hUsd) + '</b></div>' +
        '<div class="sub">Solana Slot #' + esc(a.onchain?.slot ?? "n/a") + ' · Standard: ' + esc(a.onchain?.tokenStandard ?? "n/a") + ' · Top-10 Holders: <b>' + esc(a.onchain?.top10HoldersPct ?? "n/a") + '%</b></div>' +
        '<div style="margin-top:10px">' + (a.risk.findings || []).map((f) => '<div style="margin:6px 0"><span class="badge ' + esc(f.severity) + '">' + esc(f.severity) + '</span> ' + esc(f.detail) + '</div>').join("") + '</div>' +
      '</div>' +
      '<div class="stat">' +
        '<div class="k">Autonomous Execution Guardrail ($' + tradeUsd.toLocaleString() + ' Swap)</div>' +
        '<div class="v"><span class="badge ' + (g.recommendedAction === "EXECUTE" ? "PASS" : g.recommendedAction === "SPLIT_ORDERS" ? "WATCH" : "REJECT") + '">' + esc(g.recommendedAction) + '</span></div>' +
        '<div class="sub" style="margin-top:8px">' + esc(g.rationale) + '</div>' +
        '<div class="sub" style="margin-top:8px">Est. AMM Price Impact: <b>' + esc(g.estimatedPriceImpactPct) + '%</b> · Suggested Chunks: <b>' + esc(g.suggestedChunks) + ' × ' + fmtUsd(g.suggestedChunkUsd) + '</b></div>' +
        '<div style="margin-top:14px;padding-top:10px;border-top:1px solid #1e293b">' +
          '<div class="k">Executable Solana Action / Blink</div>' +
          '<div class="mono sub" style="margin-top:4px;word-break:break-all">' + esc(a.solanaBlink?.actionUrl) + '</div>' +
          '<div style="margin-top:8px"><a href="' + esc(a.solanaBlink?.dialToPreview) + '" target="_blank" rel="noopener">Open in Dialect Blink Inspector →</a></div>' +
        '</div>' +
      '</div>';
    window.__LAST_AUDIT__ = { audit: a, guardrail: g };
    fetch("/api/token-intel?mint=" + encodeURIComponent(mint))
      .then((x) => x.json())
      .then((ti) => {
        if (!ti || ti.error) { $("token-intel-banner").innerHTML = ""; return; }
        const socials = [
          ti.websites?.[0] ? '<a href="' + esc(ti.websites[0]) + '" target="_blank" rel="noopener">Website ↗</a>' : "",
          ti.twitterHandle ? '<a href="https://x.com/' + esc(ti.twitterHandle) + '" target="_blank" rel="noopener">@' + esc(ti.twitterHandle) + '</a>' : "",
        ].filter(Boolean).join(" · ");
        $("token-intel-banner").innerHTML =
          '<div class="stat" style="padding:10px 14px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">' +
            '<div><span class="badge PASS">CoinGecko GT Score: ' + (ti.gtScore != null ? ti.gtScore.toFixed(1) + '/100' : 'Verified') + '</span> &nbsp;<b>' + esc(ti.name || a.token.name) + '</b> ' + (ti.coingeckoCoinId ? '(<code class="mono">' + esc(ti.coingeckoCoinId) + '</code>)' : '') + '</div>' +
            '<div>' + (socials || "Powered by CoinGecko API") + '</div>' +
          '</div>';
      }).catch(() => {});
  } catch (e) {
    $("audit-output").innerHTML = '<div class="stat down">Audit Error: ' + esc(e.message) + '</div>';
  } finally {
    $("btn-audit").disabled = false;
  }
}

async function runBlinkSim() {
  const mint = $("audit-mint").value.trim();
  $("btn-blink-sim").disabled = true;
  $("blink-output").innerHTML = '<pre>Building SPL Memo v2 Blink TX and simulating on live Solana Devnet RPC...</pre>';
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
  $("wallet-output").innerHTML = '<div class="sub">Scanning Solana RPC token accounts &amp; CoinGecko batch prices...</div>';
  try {
    const r = await fetch("/api/wallet/" + encodeURIComponent(addr));
    const d = await r.json();
    if (d.error) throw new Error(d.error);
    $("wallet-stats").innerHTML =
      '<div class="stat"><div class="k">Total Valued Portfolio</div><div class="v">' + fmtUsd(d.totalPortfolioUsd) + '</div></div>' +
      '<div class="stat"><div class="k">SOL Balance</div><div class="v">' + d.solBalance + ' SOL</div></div>' +
      '<div class="stat"><div class="k">SPL Tokens Found</div><div class="v">' + d.tokenCount + '</div></div>' +
      '<div class="stat"><div class="k">Unpriced Long-Tail</div><div class="v" style="color:#fbbf24">' + d.unpricedLongTailCount + '</div></div>';
    $("wallet-output").innerHTML = '<table><thead><tr><th>SPL Mint</th><th>Balance</th><th>CoinGecko Price</th><th>Value (USD)</th><th>Inspect</th></tr></thead><tbody>' +
      (d.holdings || []).slice(0, 15).map((h) =>
        '<tr><td class="mono">' + esc(h.mint) + '</td><td>' + h.uiAmount.toLocaleString() + '</td><td>' + (h.pricedByCoinGecko ? fmtUsd(h.priceUsd) : '<span class="badge WATCH">Unpriced Long-Tail</span>') +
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
$("btn-audit").addEventListener("click", runAudit);
$("btn-export-audit").addEventListener("click", () => {
  if (!window.__LAST_AUDIT__) { alert("Run an audit first!"); return; }
  const blob = new Blob([JSON.stringify(window.__LAST_AUDIT__, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "soltail-audit-" + ($("audit-mint").value.trim().slice(0, 8) || "token") + ".json";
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
  $("mcp-preset").value = "audit";
  runMcp();
} else {
  runTriage();
}
</script>
</body>
</html>`;
}
