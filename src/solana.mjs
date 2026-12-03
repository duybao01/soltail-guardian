/**
 * Live Solana RPC Inspector + Pure-JS Solana Actions/Blinks SPL Memo Transaction Builder.
 * Zero native dependencies: runs identically in Node 24 and Cloudflare Workers.
 */

export const SOLANA_MAINNET_RPC = "https://solana-rpc.publicnode.com";
export const SOLANA_MAINNET_FALLBACK_RPC = "https://api.mainnet-beta.solana.com";
export const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com";
export const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const SPL_MEMO_PROGRAM_V2 = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, idx]));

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
 * Build a spec-compliant unsigned legacy Solana wire Transaction calling SPL Memo v2.
 * Can be returned directly by a Solana Action / Blink endpoint for Phantom/Solflare signing
 * and verified on-chain via `simulateTransaction` with zero funds transferred!
 */
export function buildUnsignedMemoTransaction({ feePayerBase58, recentBlockhashBase58, memoText }) {
  const feePayer = decodeBase58(feePayerBase58);
  const memoProg = decodeBase58(SPL_MEMO_PROGRAM_V2);
  const blockhash = decodeBase58(recentBlockhashBase58);
  if (feePayer.length !== 32) throw new Error("Invalid feePayer public key length");
  if (memoProg.length !== 32) throw new Error("Invalid Memo program key length");
  if (blockhash.length !== 32) throw new Error("Invalid recentBlockhash length");

  const memoBytes = new TextEncoder().encode(String(memoText || "").slice(0, 480));

  // Legacy wire format:
  // [sig_count=1][64B zero sig][header: 1,0,1][keys_count=2][feePayer][memoProg][blockhash][ix_count=1][ix]
  const parts = [
    ...encodeCompactU16(1), // 1 signature slot
    ...new Uint8Array(64),  // 64-byte empty signature slot (populated by wallet on sign)
    1, // numRequiredSignatures
    0, // numReadonlySignedAccounts
    1, // numReadonlyUnsignedAccounts (SPL Memo program)
    ...encodeCompactU16(2), // 2 account keys
    ...feePayer,
    ...memoProg,
    ...blockhash,
    ...encodeCompactU16(1), // 1 instruction
    1, // programIdIndex = 1 (MemoSq4...)
    ...encodeCompactU16(1), // 1 account index in instruction
    0, // account[0] = feePayer (signer)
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

export async function solanaRpc(method, params = [], rpcUrl = SOLANA_MAINNET_RPC, fallbackUrl = null) {
  const endpoints = [rpcUrl, ...(fallbackUrl && fallbackUrl !== rpcUrl ? [fallbackUrl] : [])];
  let lastErr;
  for (const url of endpoints) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: AbortSignal.timeout(9_000),
      });
      if (!res.ok) throw new Error(`Solana RPC HTTP ${res.status} (${url})`);
      const payload = await res.json();
      if (payload.error) {
        throw new Error(`Solana RPC ${method}: ${payload.error.message || JSON.stringify(payload.error)}`);
      }
      return payload.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Solana RPC ${method} failed`);
}

/**
 * Inspect an SPL Mint account live on Solana Mainnet RPC:
 * checks mintAuthority, freezeAuthority, Token-2022 extensions, supply, and top-10 holder concentration.
 */
export async function inspectSolanaMintOnChain(mintAddress, env = {}) {
  const rpcUrl = env.SOLANA_MAINNET_RPC || SOLANA_MAINNET_RPC;
  if (!isValidSolanaAddress(mintAddress)) {
    throw new Error(`Invalid Solana mint address: ${mintAddress}`);
  }

  const [acctRes, largestRes] = await Promise.all([
    solanaRpc("getAccountInfo", [mintAddress, { encoding: "jsonParsed" }], rpcUrl, SOLANA_MAINNET_FALLBACK_RPC),
    solanaRpc("getTokenLargestAccounts", [mintAddress], rpcUrl, SOLANA_MAINNET_FALLBACK_RPC).catch(() => null),
  ]);

  const val = acctRes?.value;
  if (!val) {
    return {
      found: false,
      mint: mintAddress,
      slot: acctRes?.context?.slot ?? null,
      error: "Mint account not found on Solana Mainnet",
    };
  }

  const ownerProgram = val.owner;
  const parsed = val.data?.parsed;
  const info = parsed?.info || {};
  const isToken2022 = ownerProgram === SPL_TOKEN_2022_PROGRAM;
  const supplyRaw = Number(info.supply || 0);
  const decimals = Number(info.decimals || 0);
  const uiSupply = decimals > 0 ? supplyRaw / 10 ** decimals : supplyRaw;

  const extensions = Array.isArray(info.extensions)
    ? info.extensions.map((e) => e.extension || "unknown")
    : [];

  let top1Pct = null;
  let top10Pct = null;
  let largestHolders = [];
  if (largestRes?.value && Array.isArray(largestRes.value) && supplyRaw > 0) {
    largestHolders = largestRes.value.slice(0, 10).map((h) => {
      const amt = Number(h.amount || 0);
      return {
        address: h.address,
        uiAmount: Number(h.uiAmount || 0),
        pctOfSupply: Number(((amt / supplyRaw) * 100).toFixed(2)),
      };
    });
    top1Pct = largestHolders[0]?.pctOfSupply ?? 0;
    top10Pct = Number(
      largestHolders.reduce((acc, h) => acc + h.pctOfSupply, 0).toFixed(2)
    );
  }

  return {
    found: true,
    mint: mintAddress,
    slot: acctRes?.context?.slot ?? null,
    ownerProgram,
    tokenStandard: isToken2022 ? "SPL Token-2022" : ownerProgram === SPL_TOKEN_PROGRAM ? "SPL Token" : "Other",
    isToken2022,
    isInitialized: Boolean(info.isInitialized),
    decimals,
    supplyRaw: String(info.supply || "0"),
    uiSupply,
    mintAuthority: info.mintAuthority || null,
    freezeAuthority: info.freezeAuthority || null,
    mintAuthorityRevoked: !info.mintAuthority,
    freezeAuthorityRevoked: !info.freezeAuthority,
    extensions,
    top1HolderPct: top1Pct,
    top10HoldersPct: top10Pct,
    largestHolders: largestHolders.slice(0, 5),
  };
}

/**
 * Inspect any public Solana wallet's SOL + SPL token holdings (read-only, zero signing).
 */
export async function inspectSolanaWalletHoldings(walletAddress, env = {}) {
  const rpcUrl = env.SOLANA_MAINNET_RPC || SOLANA_MAINNET_RPC;
  if (!isValidSolanaAddress(walletAddress)) {
    throw new Error(`Invalid Solana wallet address: ${walletAddress}`);
  }

  const [balRes, splRes] = await Promise.all([
    solanaRpc("getBalance", [walletAddress], rpcUrl, SOLANA_MAINNET_FALLBACK_RPC),
    solanaRpc(
      "getTokenAccountsByOwner",
      [walletAddress, { programId: SPL_TOKEN_PROGRAM }, { encoding: "jsonParsed" }],
      rpcUrl,
      SOLANA_MAINNET_FALLBACK_RPC
    ).catch(() => ({ value: [] })),
  ]);

  const solBalance = Number(balRes?.value || 0) / 1e9;
  const holdings = [];
  for (const item of splRes?.value || []) {
    const info = item?.account?.data?.parsed?.info;
    const uiAmount = Number(info?.tokenAmount?.uiAmount || 0);
    if (!info?.mint || uiAmount <= 0) continue;
    holdings.push({
      mint: info.mint,
      uiAmount,
      decimals: Number(info.tokenAmount?.decimals || 0),
    });
  }

  return {
    wallet: walletAddress,
    slot: balRes?.context?.slot ?? null,
    solBalance: Number(solBalance.toFixed(6)),
    tokenCount: holdings.length,
    holdings: holdings.slice(0, 25),
  };
}

/**
 * Fetch latest Devnet blockhash and optionally verify our Memo TX via Solana Devnet `simulateTransaction`.
 */
export async function buildVerifiedDevnetAttestationTx({ feePayerBase58, memoText, simulate = false, env = {} }) {
  const rpcUrl = env.SOLANA_MAINNET_RPC || SOLANA_MAINNET_RPC;
  const bhRes = await solanaRpc("getLatestBlockhash", [{ commitment: "finalized" }], rpcUrl, env.SOLANA_DEVNET_RPC || SOLANA_DEVNET_RPC);
  const recentBlockhash = bhRes?.value?.blockhash;
  if (!recentBlockhash) throw new Error("Failed to fetch Solana latest blockhash");

  const tx = buildUnsignedMemoTransaction({
    feePayerBase58,
    recentBlockhashBase58: recentBlockhash,
    memoText,
  });

  let simulation = null;
  if (simulate) {
    const simRes = await solanaRpc(
      "simulateTransaction",
      [tx.transactionBase64, { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true }],
      rpcUrl,
      env.SOLANA_DEVNET_RPC || SOLANA_DEVNET_RPC
    );
    simulation = {
      err: simRes?.value?.err ?? null,
      unitsConsumed: simRes?.value?.unitsConsumed ?? null,
      logs: simRes?.value?.logs ?? [],
    };
  }

  return {
    network: "solana-mainnet-beta",
    recentBlockhash,
    lastValidBlockHeight: bhRes?.value?.lastValidBlockHeight ?? null,
    ...tx,
    simulation,
  };
}
