"""
TokenGuard x402 (v3 — x402 v2 + CDP Bazaar Auto-Discovery + EVM & Solana)
FastAPI pay-per-request token risk & liquidity API designed for AI agents.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

load_dotenv()

app = FastAPI(
    title="TokenGuard x402",
    version="3.0.0",
    description=(
        "Pay-per-request crypto token risk, honeypot, and liquidity intelligence API "
        "for AI agents. Supports EVM chains (Base, Ethereum, BSC, Arbitrum, Polygon) "
        "via GoPlus and Solana via RugCheck, enriched with DexScreener liquidity data."
    ),
)

# --- Configuration via Environment Variables ---
PAY_TO_ADDRESS = os.getenv("PAY_TO_ADDRESS", "0x0000000000000000000000000000000000000000").strip()
RAW_NETWORK = os.getenv("X402_NETWORK", "base").strip().lower()

NETWORK_MAP = {
    "base": ("base", "eip155:8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD Coin"),
    "eip155:8453": ("base", "eip155:8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD Coin"),
    "base-sepolia": ("base-sepolia", "eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "USDC"),
    "eip155:84532": ("base-sepolia", "eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "USDC"),
}

NETWORK_NAME, NETWORK_CAIP2, DEFAULT_USDC_ASSET, USDC_DOMAIN_NAME = NETWORK_MAP.get(
    RAW_NETWORK,
    ("base", "eip155:8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD Coin"),
)

PRICE_USDC = os.getenv("PRICE_USDC", "0.05").strip()
PRICE_ATOMIC_USDC = os.getenv("PRICE_ATOMIC_USDC", "50000").strip()  # 0.05 USDC (6 decimals)
USDC_ASSET = os.getenv("USDC_CONTRACT_ADDRESS", DEFAULT_USDC_ASSET).strip()

DEFAULT_FACILITATOR = (
    "https://api.cdp.coinbase.com/platform/v2/x402"
    if NETWORK_CAIP2 == "eip155:8453"
    else "https://x402.org/facilitator"
)
FACILITATOR_URL = os.getenv("X402_FACILITATOR_URL", DEFAULT_FACILITATOR).strip().rstrip("/")
CDP_API_KEY_ID = os.getenv("CDP_API_KEY_ID", "").strip()
CDP_API_KEY_SECRET = os.getenv("CDP_API_KEY_SECRET", "").strip()
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
MOCK_PAYMENT = os.getenv("MOCK_PAYMENT", "false").lower() == "true"
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))

GOPLUS_CHAIN_IDS = {
    "ethereum": "1",
    "eth": "1",
    "bsc": "56",
    "bnb": "56",
    "polygon": "137",
    "matic": "137",
    "arbitrum": "42161",
    "arb": "42161",
    "base": "8453",
    "base-sepolia": "84532",
}

SOLANA_ALIASES = {"solana", "sol"}
SUPPORTED_CHAINS = ["base", "ethereum", "bsc", "arbitrum", "polygon", "solana"]

EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
SOL_ADDRESS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

_request_log: dict[str, list[float]] = defaultdict(list)

ENDPOINT_DESCRIPTION = (
    "Real-time crypto token risk, honeypot, and liquidity check for AI agents. "
    "Supports Base, Ethereum, BSC, Arbitrum, Polygon (via GoPlus) and Solana (via RugCheck), "
    "enriched with DexScreener USD liquidity, 24h volume, and token metadata. "
    "Returns structured risk level (LOW_RISK, CAUTION, HIGH_RISK), factual flags, and market data."
)


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    window_start = now - 60.0
    timestamps = [t for t in _request_log[client_ip] if t > window_start]
    if len(timestamps) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please retry in 1 minute.",
        )
    timestamps.append(now)
    _request_log[client_ip] = timestamps


def get_clean_resource_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return f"{PUBLIC_BASE_URL}/api/token-risk"
    return f"{request.url.scheme}://{request.url.netloc}/api/token-risk"


def get_bazaar_extension() -> dict[str, Any]:
    return {
        "bazaar": {
            "discoverable": True,
            "info": {
                "input": {
                    "type": "http",
                    "method": "GET",
                    "discoverable": True,
                    "queryParams": {
                        "chain": "base",
                        "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    },
                },
                "output": {
                    "type": "json",
                    "example": {
                        "chain": "base",
                        "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                        "token_name": "USD Coin",
                        "token_symbol": "USDC",
                        "risk_level": "LOW_RISK",
                        "risk_flags": [],
                        "summary": "No critical risk flags detected from automated on-chain contract checks (not a guarantee of safety).",
                        "market": {
                            "price_usd": 1.0,
                            "liquidity_usd": 50000000.0,
                            "volume_24h_usd": 120000000.0,
                            "fdv_usd": 3500000000.0,
                            "dex_url": "https://dexscreener.com/base/...",
                        },
                        "data_source": "goplus+dexscreener",
                        "checked_at": "2026-12-31T00:00:00+00:00",
                    },
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "input": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "const": "http"},
                            "method": {"type": "string", "enum": ["GET"]},
                            "queryParams": {
                                "type": "object",
                                "properties": {
                                    "chain": {
                                        "type": "string",
                                        "enum": SUPPORTED_CHAINS,
                                        "description": "Target blockchain network (default: base).",
                                    },
                                    "address": {
                                        "type": "string",
                                        "description": "EVM contract address (0x...) or Solana SPL mint address.",
                                    },
                                },
                                "required": ["address"],
                            },
                        },
                        "required": ["type", "method", "queryParams"],
                    },
                    "output": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "const": "json"},
                        },
                    },
                },
            },
        }
    }


def encode_b64_json(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def build_v2_payment_requirements() -> dict[str, Any]:
    return {
        "scheme": "exact",
        "network": NETWORK_CAIP2,
        "amount": PRICE_ATOMIC_USDC,
        "asset": USDC_ASSET,
        "payTo": PAY_TO_ADDRESS,
        "maxTimeoutSeconds": 60,
        "extra": {
            "name": USDC_DOMAIN_NAME,
            "version": "2",
        },
    }


def build_x402_v2_challenge(resource_url: str, error_msg: str | None = None) -> dict[str, Any]:
    challenge: dict[str, Any] = {
        "x402Version": 2,
        "error": error_msg or "Payment required",
        "resource": {
            "url": resource_url,
            "description": ENDPOINT_DESCRIPTION,
            "mimeType": "application/json",
        },
        "accepts": [build_v2_payment_requirements()],
        "extensions": get_bazaar_extension(),
    }
    return challenge


def build_402_response(resource_url: str, error_msg: str | None = None) -> JSONResponse:
    challenge = build_x402_v2_challenge(resource_url, error_msg=error_msg)
    header_value = encode_b64_json(challenge)
    return JSONResponse(
        status_code=402,
        content=challenge,
        headers={
            "PAYMENT-REQUIRED": header_value,
            "Cache-Control": "no-store",
        },
    )


def _load_cdp_private_key(secret: str) -> tuple[Any, str]:
    """
    Loads a Coinbase CDP private key (Ed25519 PEM, Ed25519 raw base64 32/64-byte, or ECDSA PEM).
    Returns (private_key_obj, jwt_algorithm).
    """
    cleaned = secret.replace("\\n", "\n").strip()
    if "BEGIN" in cleaned:
        key = serialization.load_pem_private_key(cleaned.encode("utf-8"), password=None)
        alg = "EdDSA" if isinstance(key, Ed25519PrivateKey) else "ES256"
        return key, alg

    # Raw base64 Ed25519 key (as displayed in newer CDP Portal modals)
    raw = base64.b64decode(cleaned)
    if len(raw) >= 32:
        seed = raw[:32]
        key = Ed25519PrivateKey.from_private_bytes(seed)
        return key, "EdDSA"
    raise ValueError("Unsupported CDP_API_KEY_SECRET format.")


def build_cdp_auth_headers(method: str, url: str) -> dict[str, str]:
    if "api.cdp.coinbase.com" not in url:
        return {}
    if not CDP_API_KEY_ID or not CDP_API_KEY_SECRET:
        return {}
    parsed = urlparse(url)
    host = parsed.netloc
    path = parsed.path
    now = int(time.time())
    private_key, algorithm = _load_cdp_private_key(CDP_API_KEY_SECRET)
    claims = {
        "sub": CDP_API_KEY_ID,
        "iss": "cdp",
        "nbf": now,
        "exp": now + 120,
        "uri": f"{method.upper()} {host}{path}",
    }
    token = jwt.encode(
        claims,
        private_key,
        algorithm=algorithm,
        headers={"kid": CDP_API_KEY_ID, "nonce": secrets.token_hex(16)},
    )
    return {"Authorization": f"Bearer {token}"}


def decode_payment_header(header_value: str) -> dict[str, Any]:
    return json.loads(base64.b64decode(header_value, validate=True))


async def call_facilitator(
    action: str,
    payment_header: str,
    payment_version: int,
    resource_url: str,
) -> tuple[bool, dict[str, Any], str]:
    """
    action = "verify" or "settle".
    Returns (ok, raw_response_dict, encoded_receipt_or_error).
    """
    if MOCK_PAYMENT:
        mock_payload = {"success": True, "transaction": "mock-tx", "network": NETWORK_CAIP2}
        return True, mock_payload, encode_b64_json(mock_payload)

    if PAY_TO_ADDRESS == "0x0000000000000000000000000000000000000000":
        err = {"success": False, "errorReason": "PAY_TO_ADDRESS is not configured on server."}
        return False, err, encode_b64_json(err)

    try:
        payment_payload = decode_payment_header(payment_header)
    except ValueError:
        err = {"success": False, "errorReason": "Invalid base64 JSON in payment signature header."}
        return False, err, encode_b64_json(err)

    target_url = f"{FACILITATOR_URL}/{action}"
    try:
        auth_headers = build_cdp_auth_headers("POST", target_url)
    except Exception as exc:
        err = {"success": False, "errorReason": f"CDP auth configuration error: {exc}"}
        return False, err, encode_b64_json(err)

    if "api.cdp.coinbase.com" in target_url and not auth_headers:
        err = {"success": False, "errorReason": "Missing CDP_API_KEY_ID or CDP_API_KEY_SECRET for CDP facilitator."}
        return False, err, encode_b64_json(err)

    requirements = build_v2_payment_requirements()
    if payment_version == 1:
        requirements = {
            "scheme": "exact",
            "network": NETWORK_NAME,
            "maxAmountRequired": PRICE_ATOMIC_USDC,
            "resource": resource_url,
            "description": ENDPOINT_DESCRIPTION,
            "mimeType": "application/json",
            "payTo": PAY_TO_ADDRESS,
            "maxTimeoutSeconds": 60,
            "asset": USDC_ASSET,
            "extra": {"name": USDC_DOMAIN_NAME, "version": "2"},
        }

    body = {
        "x402Version": payment_version,
        "paymentPayload": payment_payload,
        "paymentRequirements": requirements,
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(target_url, json=body, headers=auth_headers)
        if resp.status_code != 200:
            reason = f"Facilitator {action} failed (HTTP {resp.status_code})."
            err = {"success": False, "errorReason": reason, "network": NETWORK_CAIP2}
            return False, err, encode_b64_json(err)

        data = resp.json()
        if action == "verify":
            if data.get("isValid") is True:
                return True, data, "verified"
            reason = data.get("invalidReason") or "Payment signature rejected by facilitator."
            err = {"success": False, "errorReason": reason, "network": NETWORK_CAIP2}
            return False, err, encode_b64_json(err)

        if data.get("success") is True:
            return True, data, encode_b64_json(data)

        reason = data.get("errorReason") or "Settlement rejected by facilitator."
        err = {"success": False, "errorReason": reason, "network": NETWORK_CAIP2}
        return False, err, encode_b64_json(err)
    except Exception as exc:
        err = {"success": False, "errorReason": f"Facilitator connection error: {exc}", "network": NETWORK_CAIP2}
        return False, err, encode_b64_json(err)


async def fetch_goplus_data(chain: str, token_address: str) -> dict[str, Any]:
    chain_id = GOPLUS_CHAIN_IDS.get(chain.lower())
    if not chain_id:
        return {"source": "unsupported-chain", "raw": {}}

    url = f"https://api.gopluslabs.io/api/v1/token_security/{chain_id}"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url, params={"contract_addresses": token_address})
            resp.raise_for_status()
            payload = resp.json()
            token_info = (payload.get("result") or {}).get(token_address.lower(), {})
            return {"source": "goplus", "raw": token_info}
    except Exception as exc:
        return {"source": "goplus-unavailable", "error": str(exc), "raw": {}}


async def fetch_rugcheck_data(token_address: str) -> dict[str, Any]:
    url = f"https://api.rugcheck.xyz/v1/tokens/{token_address}/report/summary"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            payload = resp.json()
            if not isinstance(payload, dict) or not payload:
                return {"source": "rugcheck", "raw": {}}
            return {"source": "rugcheck", "raw": payload}
    except Exception as exc:
        return {"source": "rugcheck-unavailable", "error": str(exc), "raw": {}}


async def fetch_dexscreener_market(chain: str, token_address: str) -> dict[str, Any]:
    url = f"https://api.dexscreener.com/latest/dex/tokens/{token_address}"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            pairs = (resp.json() or {}).get("pairs") or []
        if not pairs:
            return {}
        target = "solana" if chain.lower() in SOLANA_ALIASES else chain.lower()
        chain_pairs = [p for p in pairs if (p.get("chainId") or "").lower() == target]
        chosen = max(
            chain_pairs or pairs,
            key=lambda p: float(((p.get("liquidity") or {}).get("usd") or 0)),
        )
        base_token = chosen.get("baseToken") or {}
        return {
            "token_name": base_token.get("name"),
            "token_symbol": base_token.get("symbol"),
            "market": {
                "price_usd": float(chosen["priceUsd"]) if chosen.get("priceUsd") else None,
                "liquidity_usd": float(((chosen.get("liquidity") or {}).get("usd") or 0)),
                "volume_24h_usd": float(((chosen.get("volume") or {}).get("h24") or 0)),
                "fdv_usd": float(chosen["fdv"]) if chosen.get("fdv") is not None else None,
                "dex_url": chosen.get("url"),
                "dex_id": chosen.get("dexId"),
            },
        }
    except Exception:
        return {}


def analyze_evm_risk(chain: str, token_address: str, raw: dict[str, Any], market_info: dict[str, Any]) -> dict[str, Any]:
    flags: list[str] = []
    severity = 0

    if raw.get("is_honeypot") == "1":
        flags.append("honeypot_detected")
        severity += 60
    if raw.get("cannot_sell_all") == "1":
        flags.append("cannot_sell_all")
        severity += 30
    if raw.get("is_open_source") == "0":
        flags.append("unverified_contract")
        severity += 25
    if raw.get("is_mintable") == "1":
        flags.append("mintable_supply")
        severity += 15
    if raw.get("hidden_owner") == "1":
        flags.append("hidden_owner")
        severity += 20
    if raw.get("owner_change_balance") == "1":
        flags.append("owner_can_modify_balance")
        severity += 35
    if raw.get("is_proxy") == "1":
        flags.append("upgradeable_proxy_contract")
        severity += 10
    if raw.get("is_blacklisted") == "1":
        flags.append("blacklist_function_present")
        severity += 15

    buy_tax = 0.0
    sell_tax = 0.0
    try:
        buy_tax = float(raw.get("buy_tax") or 0) * 100
        sell_tax = float(raw.get("sell_tax") or 0) * 100
        if buy_tax >= 10:
            flags.append(f"high_buy_tax_{buy_tax:.1f}pct")
            severity += 15
        if sell_tax >= 10:
            flags.append(f"high_sell_tax_{sell_tax:.1f}pct")
            severity += 25
    except ValueError:
        pass

    if severity >= 50:
        risk_level = "HIGH_RISK"
    elif severity >= 20:
        risk_level = "CAUTION"
    else:
        risk_level = "LOW_RISK"

    if not flags:
        summary = (
            f"No critical risk flags detected for {token_address} on {chain} from "
            "automated contract and tax checks (not a guarantee of safety)."
        )
    else:
        summary = (
            f"Detected {len(flags)} risk flag(s) on {token_address} ({chain}). "
            f"Classification: {risk_level}. Review flags and liquidity before transacting."
        )

    return {
        "chain": chain.lower(),
        "token_address": token_address,
        "token_name": market_info.get("token_name") or raw.get("token_name"),
        "token_symbol": market_info.get("token_symbol") or raw.get("token_symbol"),
        "risk_level": risk_level,
        "risk_flags": flags,
        "contract_metrics": {
            "is_open_source": raw.get("is_open_source") == "1",
            "is_honeypot": raw.get("is_honeypot") == "1",
            "buy_tax_pct": round(buy_tax, 2),
            "sell_tax_pct": round(sell_tax, 2),
            "holder_count": int(raw["holder_count"]) if str(raw.get("holder_count", "")).isdigit() else None,
        },
        "market": market_info.get("market") or {},
        "summary": summary,
        "data_source": "goplus+dexscreener" if market_info else "goplus",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def analyze_solana_risk(token_address: str, raw: dict[str, Any], market_info: dict[str, Any]) -> dict[str, Any]:
    risks = raw.get("risks") or []
    flags: list[str] = []
    has_danger = False
    has_warn = False

    for item in risks:
        if not isinstance(item, dict):
            continue
        name = (item.get("name") or "").strip()
        level = (item.get("level") or "").lower()
        if name:
            slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
            flags.append(slug)
        if level in {"danger", "high", "critical"}:
            has_danger = True
        elif level in {"warn", "medium"}:
            has_warn = True

    rc_score = raw.get("score_normalised")
    if has_danger or (isinstance(rc_score, (int, float)) and rc_score >= 50):
        risk_level = "HIGH_RISK"
    elif has_warn or flags:
        risk_level = "CAUTION"
    else:
        risk_level = "LOW_RISK"

    if not flags:
        summary = (
            f"No critical risk flags detected for Solana mint {token_address} from "
            "automated RugCheck analysis (not a guarantee of safety)."
        )
    else:
        summary = (
            f"Detected {len(flags)} risk flag(s) on Solana mint {token_address}. "
            f"Classification: {risk_level}. Review flags and liquidity before transacting."
        )

    return {
        "chain": "solana",
        "token_address": token_address,
        "token_name": market_info.get("token_name"),
        "token_symbol": market_info.get("token_symbol"),
        "risk_level": risk_level,
        "risk_flags": flags,
        "contract_metrics": {
            "rugcheck_score_normalised": rc_score,
            "lp_locked_pct": raw.get("lpLockedPct"),
            "risk_count": len(flags),
        },
        "market": market_info.get("market") or {},
        "summary": summary,
        "data_source": "rugcheck+dexscreener" if market_info else "rugcheck",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    mode_badge = "FREE TEST MODE (MOCK)" if MOCK_PAYMENT else f"x402 v2 ACTIVE ({NETWORK_NAME})"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TokenGuard x402 — Token Risk & Liquidity API</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px 16px; }}
  .wrap {{ max-width:740px; margin:0 auto; }}
  h1 {{ margin:0 0 8px; font-size:28px; color:#f8fafc; }}
  .badge {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#065f46; color:#a7f3d0; margin-bottom:20px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:14px; padding:20px; margin-bottom:16px; }}
  .row {{ display:flex; gap:10px; flex-wrap:wrap; }}
  select, input {{ background:#0f172a; color:#f8fafc; border:1px solid #334155; border-radius:8px; padding:11px 12px; font-size:14px; }}
  input {{ flex:1; min-width:220px; }}
  button {{ background:#10b981; color:#052e16; border:none; border-radius:8px; padding:11px 18px; font-weight:700; cursor:pointer; }}
  button:hover {{ background:#34d399; }}
  pre {{ background:#0f172a; padding:14px; border-radius:8px; overflow-x:auto; font-size:13px; border:1px solid #1e293b; }}
  .muted {{ color:#94a3b8; font-size:13px; }}
  a {{ color:#38bdf8; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>TokenGuard x402</h1>
  <div class="badge">{mode_badge} &middot; {PRICE_USDC} USDC / check</div>
  <div class="card">
    <div class="row">
      <select id="chain">
        <option value="base">Base</option>
        <option value="ethereum">Ethereum</option>
        <option value="bsc">BSC</option>
        <option value="arbitrum">Arbitrum</option>
        <option value="polygon">Polygon</option>
        <option value="solana">Solana</option>
      </select>
      <input id="addr" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="Token contract / mint address" />
      <button onclick="checkToken()">Check Risk</button>
    </div>
    <p class="muted">Powered by GoPlus (EVM), RugCheck (Solana), and DexScreener liquidity data. Discovery manifest: <a href="/.well-known/x402.json">/.well-known/x402.json</a> &middot; <a href="/health">/health</a></p>
  </div>
  <div class="card" id="resultCard" style="display:none;">
    <div id="statusLabel" class="muted" style="margin-bottom:8px;"></div>
    <pre id="output"></pre>
  </div>
</div>
<script>
async function checkToken() {{
  const chain = document.getElementById('chain').value;
  const addr = document.getElementById('addr').value.trim();
  const card = document.getElementById('resultCard');
  const status = document.getElementById('statusLabel');
  const out = document.getElementById('output');
  card.style.display = 'block';
  status.textContent = 'Checking...';
  out.textContent = '';
  try {{
    const res = await fetch(`/api/token-risk?chain=${{encodeURIComponent(chain)}}&address=${{encodeURIComponent(addr)}}`);
    const data = await res.json();
    status.textContent = res.status === 402
      ? 'HTTP 402 — x402 v2 payment required (AI agents sign and retry with PAYMENT-SIGNATURE header)'
      : `HTTP ${{res.status}}`;
    out.textContent = JSON.stringify(data, null, 2);
  }} catch (e) {{
    status.textContent = 'Request failed';
    out.textContent = String(e);
  }}
}}
</script>
</body>
</html>"""


@app.get("/health")
async def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "x402_version": 2,
        "network": NETWORK_NAME,
        "network_caip2": NETWORK_CAIP2,
        "price_usdc": PRICE_USDC,
        "price_atomic_usdc": PRICE_ATOMIC_USDC,
        "supported_chains": SUPPORTED_CHAINS,
        "facilitator_url": FACILITATOR_URL,
        "cdp_auth_configured": bool(CDP_API_KEY_ID and CDP_API_KEY_SECRET),
        "mock_payment": MOCK_PAYMENT,
        "pay_to_configured": PAY_TO_ADDRESS != "0x0000000000000000000000000000000000000000",
    }


@app.get("/.well-known/x402.json")
async def well_known_x402(request: Request) -> JSONResponse:
    resource_url = get_clean_resource_url(request)
    manifest = {
        "x402Version": 2,
        "service": "TokenGuard x402",
        "description": ENDPOINT_DESCRIPTION,
        "resources": [
            {
                "url": resource_url,
                "method": "GET",
                "description": ENDPOINT_DESCRIPTION,
                "mimeType": "application/json",
                "accepts": [build_v2_payment_requirements()],
                "extensions": get_bazaar_extension(),
            }
        ],
    }
    return JSONResponse(status_code=200, content=manifest, headers={"Cache-Control": "public, max-age=300"})


@app.get("/api/token-risk")
async def get_token_risk(
    request: Request,
    chain: str = Query("base", description="base, ethereum, bsc, polygon, arbitrum, solana"),
    address: str = Query(..., description="EVM contract address (0x...) or Solana SPL mint address"),
):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)

    normalized_chain = chain.strip().lower()
    is_solana = normalized_chain in SOLANA_ALIASES

    if is_solana:
        if not SOL_ADDRESS_RE.match(address.strip()):
            raise HTTPException(
                status_code=400,
                detail="Invalid Solana mint address format (expected base58 string, 32-44 chars).",
            )
    else:
        if normalized_chain not in GOPLUS_CHAIN_IDS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported chain '{chain}'. Supported chains: {', '.join(SUPPORTED_CHAINS)}.",
            )
        if not EVM_ADDRESS_RE.match(address.strip()):
            raise HTTPException(
                status_code=400,
                detail="Invalid EVM contract address format (expected 0x followed by 40 hex chars).",
            )

    resource_url = get_clean_resource_url(request)
    payment_sig_v2 = request.headers.get("PAYMENT-SIGNATURE")
    payment_sig_v1 = request.headers.get("X-PAYMENT")
    payment_header = payment_sig_v2 or payment_sig_v1
    payment_version = 2 if payment_sig_v2 else (1 if payment_sig_v1 else 2)

    if not payment_header and not MOCK_PAYMENT:
        return build_402_response(resource_url)

    ok, _verify_data, verify_err_or_b64 = await call_facilitator(
        "verify", payment_header or "", payment_version, resource_url
    )
    if not ok:
        challenge = build_x402_v2_challenge(resource_url, error_msg="Payment verification failed")
        headers = {
            "PAYMENT-REQUIRED": encode_b64_json(challenge),
            "PAYMENT-RESPONSE": verify_err_or_b64,
            "Cache-Control": "no-store",
        }
        if payment_version == 1:
            headers["X-PAYMENT-RESPONSE"] = verify_err_or_b64
        return JSONResponse(status_code=402, content=challenge, headers=headers)

    clean_addr = address.strip()
    if is_solana:
        security_data = await fetch_rugcheck_data(clean_addr)
    else:
        security_data = await fetch_goplus_data(normalized_chain, clean_addr)

    if not security_data.get("raw"):
        # Lookup failed: do NOT settle / charge the buyer
        raise HTTPException(
            status_code=503,
            detail="Token security data is temporarily unavailable. You have not been charged.",
        )

    market_info = await fetch_dexscreener_market(normalized_chain, clean_addr)
    if is_solana:
        result = analyze_solana_risk(clean_addr, security_data["raw"], market_info)
    else:
        result = analyze_evm_risk(normalized_chain, clean_addr, security_data["raw"], market_info)

    settled, _settle_data, settle_b64 = await call_facilitator(
        "settle", payment_header or "", payment_version, resource_url
    )
    if not settled:
        challenge = build_x402_v2_challenge(resource_url, error_msg="Payment settlement failed")
        headers = {
            "PAYMENT-REQUIRED": encode_b64_json(challenge),
            "PAYMENT-RESPONSE": settle_b64,
            "Cache-Control": "no-store",
        }
        if payment_version == 1:
            headers["X-PAYMENT-RESPONSE"] = settle_b64
        return JSONResponse(status_code=402, content=challenge, headers=headers)

    response_headers = {"PAYMENT-RESPONSE": settle_b64}
    if payment_version == 1:
        response_headers["X-PAYMENT-RESPONSE"] = settle_b64

    return JSONResponse(status_code=200, content=result, headers=response_headers)
