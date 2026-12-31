"""
TokenGuard x402 (v5 — Premium Trading Safety Suite)
Deep contract risk + holder concentration + exit-liquidity + Copycat Detector
+ Safe Trade-Size Calculator + parallel 10-token batch screening over x402 v2.
"""
from __future__ import annotations

import asyncio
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
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

load_dotenv()

app = FastAPI(
    title="TokenGuard x402",
    version="6.0.0",
    description=(
        "Premium crypto token risk and trading-safety intelligence API for AI agents. "
        "Combines contract security (GoPlus EVM / RugCheck Solana), holder concentration, "
        "exit-liquidity checks, fake copycat detection, safe trade-size estimation, and "
        "parallel 10-token batch screening over x402 v2."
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

# Single deep report: $0.03 USDC | Batch up to 10 tokens: $0.08 USDC ($0.008/token)
PRICE_USDC = os.getenv("PRICE_USDC", "0.01").strip()
PRICE_ATOMIC_USDC = os.getenv("PRICE_ATOMIC_USDC", "10000").strip()
BATCH_PRICE_USDC = os.getenv("BATCH_PRICE_USDC", "0.03").strip()
BATCH_PRICE_ATOMIC_USDC = os.getenv("BATCH_PRICE_ATOMIC_USDC", "30000").strip()
FREE_MCP_PER_HOUR = int(os.getenv("FREE_MCP_PER_HOUR", "5"))
MAX_BATCH_SIZE = 10

USDC_ASSET = os.getenv("USDC_CONTRACT_ADDRESS", DEFAULT_USDC_ASSET).strip()

DEFAULT_FACILITATOR = (
    "https://facilitator.payai.network"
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

SINGLE_DESCRIPTION = (
    "Premium crypto token trading-safety check for AI agents. Includes GoPlus (EVM) / "
    "RugCheck (Solana) contract risk, top-10 holder concentration, exit-liquidity/FDV checks, "
    "Copycat/Impersonation Detector (compares same-symbol tokens on DexScreener), Safe Trade-Size "
    "Calculator (estimated max buy for 1%/2% price impact + round-trip tax), and machine-readable "
    "agent_action_hint (BLOCK, REVIEW, PROCEED_WITH_LIMITS)."
)

BATCH_DESCRIPTION = (
    "Parallel batch screening for up to 10 crypto tokens (mixed EVM & Solana) in one x402 call. "
    "Runs contract risk, holder concentration, exit-liquidity, Copycat Detector, and Safe Trade-Size "
    "calculations for every token and returns batch_summary with passed_filter_addresses."
)


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    window_start = now - 60.0
    timestamps = [t for t in _request_log[client_ip] if t > window_start]
    if len(timestamps) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Please retry in 1 minute.")
    timestamps.append(now)
    _request_log[client_ip] = timestamps


def get_clean_resource_url(request: Request, path: str) -> str:
    if PUBLIC_BASE_URL:
        return f"{PUBLIC_BASE_URL}{path}"
    return f"{request.url.scheme}://{request.url.netloc}{path}"


def encode_b64_json(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def get_single_bazaar_extension() -> dict[str, Any]:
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
                        "agent_action_hint": "PROCEED_WITH_LIMITS",
                        "risk_flags": [],
                        "copycat_check": {
                            "checked": True,
                            "is_possible_copycat": False,
                            "larger_same_symbol_found": None,
                        },
                        "trade_sizing": {
                            "model": "constant_product_amm_estimate",
                            "max_trade_1pct_impact_usd": 250000.0,
                            "max_trade_2pct_impact_usd": 500000.0,
                            "round_trip_tax_pct": 0.0,
                            "estimated_net_after_tax_on_100usd": 100.0,
                        },
                        "exit_check": {
                            "liquidity_usd": 50000000.0,
                            "liquidity_to_fdv_pct": 1.43,
                            "pair_age_hours": 18000.0,
                            "buys_24h": 45000,
                            "sells_24h": 44200,
                            "buy_sell_ratio_24h": 1.02,
                            "exit_warning_flags": [],
                        },
                        "data_source": "goplus+dexscreener",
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
                                    "chain": {"type": "string", "enum": SUPPORTED_CHAINS},
                                    "address": {"type": "string"},
                                },
                                "required": ["address"],
                            },
                        },
                        "required": ["type", "method", "queryParams"],
                    },
                    "output": {"type": "object", "properties": {"type": {"type": "string", "const": "json"}}},
                },
            },
        }
    }


def get_batch_bazaar_extension() -> dict[str, Any]:
    return {
        "bazaar": {
            "discoverable": True,
            "info": {
                "input": {
                    "type": "http",
                    "method": "POST",
                    "discoverable": True,
                    "bodyType": "json",
                    "body": {
                        "tokens": [
                            {"chain": "base", "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
                            {"chain": "bsc", "address": "0x87230146E138d3F296a9a77e497A2A83012e9Bc5"},
                        ]
                    },
                },
                "output": {
                    "type": "json",
                    "example": {
                        "batch_summary": {
                            "total_checked": 2,
                            "low_risk_count": 1,
                            "caution_count": 0,
                            "high_risk_count": 1,
                            "copycat_count": 0,
                            "unavailable_count": 0,
                            "passed_filter_addresses": ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"],
                        },
                        "results": [],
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
                            "method": {"type": "string", "enum": ["POST", "GET"]},
                            "body": {
                                "type": "object",
                                "properties": {
                                    "tokens": {
                                        "type": "array",
                                        "minItems": 1,
                                        "maxItems": MAX_BATCH_SIZE,
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "chain": {"type": "string", "enum": SUPPORTED_CHAINS},
                                                "address": {"type": "string"},
                                            },
                                            "required": ["chain", "address"],
                                        },
                                    }
                                },
                                "required": ["tokens"],
                            },
                        },
                    },
                    "output": {"type": "object", "properties": {"type": {"type": "string", "const": "json"}}},
                },
            },
        }
    }


def build_v2_payment_requirements(amount_atomic: str) -> dict[str, Any]:
    return {
        "scheme": "exact",
        "network": NETWORK_CAIP2,
        "amount": amount_atomic,
        "asset": USDC_ASSET,
        "payTo": PAY_TO_ADDRESS,
        "maxTimeoutSeconds": 60,
        "extra": {"name": USDC_DOMAIN_NAME, "version": "2"},
    }


def build_x402_v2_challenge(
    resource_url: str,
    description: str,
    amount_atomic: str,
    extensions: dict[str, Any],
    error_msg: str | None = None,
) -> dict[str, Any]:
    return {
        "x402Version": 2,
        "error": error_msg or "Payment required",
        "resource": {
            "url": resource_url,
            "description": description,
            "mimeType": "application/json",
        },
        "accepts": [build_v2_payment_requirements(amount_atomic)],
        "extensions": extensions,
    }


def build_402_response(
    resource_url: str,
    description: str,
    amount_atomic: str,
    extensions: dict[str, Any],
    error_msg: str | None = None,
) -> JSONResponse:
    challenge = build_x402_v2_challenge(resource_url, description, amount_atomic, extensions, error_msg)
    return JSONResponse(
        status_code=402,
        content=challenge,
        headers={
            "PAYMENT-REQUIRED": encode_b64_json(challenge),
            "Cache-Control": "no-store",
        },
    )


def _load_cdp_private_key(secret: str) -> tuple[Any, str]:
    cleaned = secret.replace("\\n", "\n").strip()
    if "BEGIN" in cleaned:
        key = serialization.load_pem_private_key(cleaned.encode("utf-8"), password=None)
        alg = "EdDSA" if isinstance(key, Ed25519PrivateKey) else "ES256"
        return key, alg
    raw = base64.b64decode(cleaned)
    if len(raw) >= 32:
        return Ed25519PrivateKey.from_private_bytes(raw[:32]), "EdDSA"
    raise ValueError("Unsupported CDP_API_KEY_SECRET format.")


def build_cdp_auth_headers(method: str, url: str) -> dict[str, str]:
    if "api.cdp.coinbase.com" not in url or not CDP_API_KEY_ID or not CDP_API_KEY_SECRET:
        return {}
    parsed = urlparse(url)
    now = int(time.time())
    private_key, algorithm = _load_cdp_private_key(CDP_API_KEY_SECRET)
    claims = {
        "sub": CDP_API_KEY_ID,
        "iss": "cdp",
        "nbf": now,
        "exp": now + 120,
        "uri": f"{method.upper()} {parsed.netloc}{parsed.path}",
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
    description: str,
    amount_atomic: str,
) -> tuple[bool, dict[str, Any], str]:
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

    requirements = build_v2_payment_requirements(amount_atomic)
    if payment_version == 1:
        requirements = {
            "scheme": "exact",
            "network": NETWORK_NAME,
            "maxAmountRequired": amount_atomic,
            "resource": resource_url,
            "description": description,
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
        txns_24h = (chosen.get("txns") or {}).get("h24") or {}
        price_change = chosen.get("priceChange") or {}
        liq_usd = float(((chosen.get("liquidity") or {}).get("usd") or 0))
        fdv_usd = float(chosen["fdv"]) if chosen.get("fdv") is not None else None
        pair_created_ms = chosen.get("pairCreatedAt")
        pair_age_hours = None
        if isinstance(pair_created_ms, (int, float)) and pair_created_ms > 0:
            pair_age_hours = round(max(0.0, time.time() - (pair_created_ms / 1000.0)) / 3600.0, 2)

        buys_24h = int(txns_24h.get("buys") or 0)
        sells_24h = int(txns_24h.get("sells") or 0)
        buy_sell_ratio = round(buys_24h / sells_24h, 2) if sells_24h > 0 else (None if buys_24h == 0 else float(buys_24h))
        liq_to_fdv_pct = round((liq_usd / fdv_usd) * 100.0, 2) if fdv_usd and fdv_usd > 0 else None

        exit_flags: list[str] = []
        if liq_usd < 10000:
            exit_flags.append("thin_liquidity_under_10k_usd")
        if liq_to_fdv_pct is not None and liq_to_fdv_pct < 1.0:
            exit_flags.append("low_liquidity_to_fdv_under_1pct")
        if pair_age_hours is not None and pair_age_hours < 24:
            exit_flags.append("brand_new_pair_under_24h")
        if buys_24h >= 20 and sells_24h == 0:
            exit_flags.append("zero_sells_24h_possible_trap")

        return {
            "token_name": base_token.get("name"),
            "token_symbol": base_token.get("symbol"),
            "market": {
                "price_usd": float(chosen["priceUsd"]) if chosen.get("priceUsd") else None,
                "liquidity_usd": liq_usd,
                "volume_24h_usd": float(((chosen.get("volume") or {}).get("h24") or 0)),
                "fdv_usd": fdv_usd,
                "price_change_1h_pct": price_change.get("h1"),
                "price_change_24h_pct": price_change.get("h24"),
                "dex_url": chosen.get("url"),
                "dex_id": chosen.get("dexId"),
            },
            "exit_check": {
                "liquidity_usd": liq_usd,
                "fdv_usd": fdv_usd,
                "liquidity_to_fdv_pct": liq_to_fdv_pct,
                "pair_age_hours": pair_age_hours,
                "buys_24h": buys_24h,
                "sells_24h": sells_24h,
                "buy_sell_ratio_24h": buy_sell_ratio,
                "exit_warning_flags": exit_flags,
            },
        }
    except Exception:
        return {}


async def check_copycat_on_dexscreener(
    chain: str,
    token_address: str,
    token_symbol: str | None,
    own_liquidity_usd: float,
) -> dict[str, Any]:
    """
    Compares this token against other DexScreener pairs sharing the exact same symbol
    on the target chain to detect potential fake copycat/impersonator tokens.
    """
    sym = (token_symbol or "").strip()
    if not sym or len(sym) < 2:
        return {"checked": False, "is_possible_copycat": False, "larger_same_symbol_found": None}

    url = "https://api.dexscreener.com/latest/dex/search"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url, params={"q": sym})
            resp.raise_for_status()
            pairs = (resp.json() or {}).get("pairs") or []
    except Exception:
        return {"checked": False, "is_possible_copycat": False, "larger_same_symbol_found": None}

    target_chain = "solana" if chain.lower() in SOLANA_ALIASES else chain.lower()
    sym_lower = sym.lower()
    addr_lower = token_address.lower()

    best_rival: dict[str, Any] | None = None
    best_rival_liq = 0.0

    for p in pairs:
        if (p.get("chainId") or "").lower() != target_chain:
            continue
        base = p.get("baseToken") or {}
        if (base.get("symbol") or "").strip().lower() != sym_lower:
            continue
        rival_addr = (base.get("address") or "").strip()
        if not rival_addr or rival_addr.lower() == addr_lower:
            continue
        rival_liq = float(((p.get("liquidity") or {}).get("usd") or 0))
        if rival_liq > best_rival_liq:
            best_rival_liq = rival_liq
            best_rival = {
                "address": rival_addr,
                "name": base.get("name"),
                "symbol": base.get("symbol"),
                "liquidity_usd": rival_liq,
                "dex_url": p.get("url"),
            }

    # Flag as possible copycat if another same-symbol token on the same chain has
    # >= $50k liquidity AND >= 10x this token's liquidity.
    is_copycat = False
    if best_rival and best_rival_liq >= 50000.0:
        if own_liquidity_usd <= 0 or (best_rival_liq / max(own_liquidity_usd, 1.0)) >= 10.0:
            is_copycat = True

    return {
        "checked": True,
        "is_possible_copycat": is_copycat,
        "liquidity_multiple_vs_largest_rival": (
            round(best_rival_liq / max(own_liquidity_usd, 1.0), 1)
            if best_rival and own_liquidity_usd > 0
            else None
        ),
        "larger_same_symbol_found": best_rival if is_copycat else None,
    }


def calculate_trade_sizing(liquidity_usd: float, buy_tax_pct: float = 0.0, sell_tax_pct: float = 0.0) -> dict[str, Any]:
    """
    Conservative constant-product AMM estimate (x*y=k) assuming a 2-sided pool
    where one side's quote reserve is approximately liquidity_usd / 2.
    For 1% price impact -> trade ≈ 0.5% of total USD liquidity.
    For 2% price impact -> trade ≈ 1.0% of total USD liquidity.
    """
    liq = max(0.0, float(liquidity_usd or 0.0))
    max_1pct = round(liq * 0.005, 2)
    max_2pct = round(liq * 0.01, 2)

    b_tax = max(0.0, min(100.0, float(buy_tax_pct or 0.0)))
    s_tax = max(0.0, min(100.0, float(sell_tax_pct or 0.0)))
    net_factor = (1.0 - b_tax / 100.0) * (1.0 - s_tax / 100.0)
    round_trip_tax_pct = round((1.0 - net_factor) * 100.0, 2)
    net_on_100 = round(100.0 * net_factor, 2)

    return {
        "model": "constant_product_amm_estimate",
        "max_trade_1pct_impact_usd": max_1pct,
        "max_trade_2pct_impact_usd": max_2pct,
        "buy_tax_pct": round(b_tax, 2),
        "sell_tax_pct": round(s_tax, 2),
        "round_trip_tax_pct": round_trip_tax_pct,
        "estimated_net_after_tax_on_100usd": net_on_100,
    }


def _calc_top10_holder_pct(raw: dict[str, Any]) -> float | None:
    holders = raw.get("holders") or []
    if not isinstance(holders, list) or not holders:
        return None
    total = 0.0
    for h in holders[:10]:
        if isinstance(h, dict):
            try:
                total += float(h.get("percent") or 0) * 100.0
            except ValueError:
                pass
    return round(total, 2) if total > 0 else None


def _action_hint(risk_level: str) -> str:
    if risk_level == "HIGH_RISK":
        return "BLOCK"
    if risk_level == "CAUTION":
        return "REVIEW"
    return "PROCEED_WITH_LIMITS"


def analyze_evm_risk(
    chain: str,
    token_address: str,
    raw: dict[str, Any],
    market_info: dict[str, Any],
    copycat_check: dict[str, Any],
) -> dict[str, Any]:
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

    top10_pct = _calc_top10_holder_pct(raw)
    if top10_pct is not None and top10_pct >= 50.0:
        flags.append(f"high_top10_holder_concentration_{top10_pct:.1f}pct")
        severity += 20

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

    if copycat_check.get("is_possible_copycat"):
        flags.append("possible_copycat_of_larger_token")
        severity += 35

    exit_check = market_info.get("exit_check") or {}
    if "zero_sells_24h_possible_trap" in (exit_check.get("exit_warning_flags") or []):
        severity += 25

    liq_usd = float((market_info.get("market") or {}).get("liquidity_usd") or 0.0)
    trade_sizing = calculate_trade_sizing(liq_usd, buy_tax, sell_tax)

    if severity >= 50:
        risk_level = "HIGH_RISK"
    elif severity >= 20:
        risk_level = "CAUTION"
    else:
        risk_level = "LOW_RISK"

    if not flags:
        summary = (
            f"No critical contract, tax, or copycat flags detected for {token_address} on {chain} "
            "(not a guarantee of safety). Review trade_sizing and exit_check before executing."
        )
    else:
        summary = (
            f"Detected {len(flags)} risk flag(s) on {token_address} ({chain}). "
            f"Classification: {risk_level}. Action hint: {_action_hint(risk_level)}."
        )

    def _safe_pct(val: Any) -> float | None:
        try:
            return round(float(val) * 100.0, 2) if val not in (None, "") else None
        except ValueError:
            return None

    return {
        "chain": chain.lower(),
        "token_address": token_address,
        "token_name": market_info.get("token_name") or raw.get("token_name"),
        "token_symbol": market_info.get("token_symbol") or raw.get("token_symbol"),
        "risk_level": risk_level,
        "agent_action_hint": _action_hint(risk_level),
        "risk_flags": flags,
        "contract_metrics": {
            "is_open_source": raw.get("is_open_source") == "1",
            "is_honeypot": raw.get("is_honeypot") == "1",
            "buy_tax_pct": round(buy_tax, 2),
            "sell_tax_pct": round(sell_tax, 2),
            "holder_count": int(raw["holder_count"]) if str(raw.get("holder_count", "")).isdigit() else None,
            "top_10_holder_pct": top10_pct,
            "creator_percent": _safe_pct(raw.get("creator_percent")),
            "owner_percent": _safe_pct(raw.get("owner_percent")),
        },
        "copycat_check": copycat_check,
        "trade_sizing": trade_sizing,
        "market": market_info.get("market") or {},
        "exit_check": exit_check,
        "summary": summary,
        "data_source": "goplus+dexscreener" if market_info else "goplus",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def analyze_solana_risk(
    token_address: str,
    raw: dict[str, Any],
    market_info: dict[str, Any],
    copycat_check: dict[str, Any],
) -> dict[str, Any]:
    risks = raw.get("risks") or []
    flags: list[str] = []
    risk_details: list[dict[str, str]] = []
    has_danger = False
    has_warn = False

    for item in risks:
        if not isinstance(item, dict):
            continue
        name = (item.get("name") or "").strip()
        level = (item.get("level") or "").lower()
        desc = (item.get("description") or "").strip()
        if name:
            slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
            flags.append(slug)
            risk_details.append({"name": name, "level": level, "description": desc})
        if level in {"danger", "high", "critical"}:
            has_danger = True
        elif level in {"warn", "medium"}:
            has_warn = True

    if copycat_check.get("is_possible_copycat"):
        flags.append("possible_copycat_of_larger_token")
        has_warn = True

    rc_score = raw.get("score_normalised")
    if has_danger or (isinstance(rc_score, (int, float)) and rc_score >= 50):
        risk_level = "HIGH_RISK"
    elif has_warn or flags:
        risk_level = "CAUTION"
    else:
        risk_level = "LOW_RISK"

    liq_usd = float((market_info.get("market") or {}).get("liquidity_usd") or 0.0)
    trade_sizing = calculate_trade_sizing(liq_usd, 0.0, 0.0)

    if not flags:
        summary = (
            f"No critical risk or copycat flags detected for Solana mint {token_address} "
            "(not a guarantee of safety). Review trade_sizing and exit_check before executing."
        )
    else:
        summary = (
            f"Detected {len(flags)} risk flag(s) on Solana mint {token_address}. "
            f"Classification: {risk_level}. Action hint: {_action_hint(risk_level)}."
        )

    return {
        "chain": "solana",
        "token_address": token_address,
        "token_name": market_info.get("token_name"),
        "token_symbol": market_info.get("token_symbol"),
        "risk_level": risk_level,
        "agent_action_hint": _action_hint(risk_level),
        "risk_flags": flags,
        "risk_details": risk_details,
        "contract_metrics": {
            "rugcheck_score_normalised": rc_score,
            "lp_locked_pct": raw.get("lpLockedPct"),
            "risk_count": len(flags),
        },
        "copycat_check": copycat_check,
        "trade_sizing": trade_sizing,
        "market": market_info.get("market") or {},
        "exit_check": market_info.get("exit_check") or {},
        "summary": summary,
        "data_source": "rugcheck+dexscreener" if market_info else "rugcheck",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def validate_token_target(chain: str, address: str) -> tuple[str, str, bool]:
    norm_chain = chain.strip().lower()
    clean_addr = address.strip()
    is_sol = norm_chain in SOLANA_ALIASES
    if is_sol:
        if not SOL_ADDRESS_RE.match(clean_addr):
            raise ValueError(f"Invalid Solana mint address: {clean_addr}")
        return "solana", clean_addr, True
    if norm_chain not in GOPLUS_CHAIN_IDS:
        raise ValueError(f"Unsupported chain '{chain}'. Supported: {', '.join(SUPPORTED_CHAINS)}.")
    if not EVM_ADDRESS_RE.match(clean_addr):
        raise ValueError(f"Invalid EVM address: {clean_addr}")
    return norm_chain, clean_addr, False


async def inspect_single_token(chain: str, address: str) -> dict[str, Any]:
    norm_chain, clean_addr, is_sol = validate_token_target(chain, address)
    sec_task = fetch_rugcheck_data(clean_addr) if is_sol else fetch_goplus_data(norm_chain, clean_addr)
    mkt_task = fetch_dexscreener_market(norm_chain, clean_addr)
    security_data, market_info = await asyncio.gather(sec_task, mkt_task)
    if not security_data.get("raw"):
        return {
            "chain": norm_chain,
            "token_address": clean_addr,
            "status": "unavailable",
            "risk_level": "UNKNOWN",
            "agent_action_hint": "REVIEW",
            "error": "Token security data is temporarily unavailable.",
        }

    symbol = market_info.get("token_symbol") or security_data["raw"].get("token_symbol")
    own_liq = float((market_info.get("market") or {}).get("liquidity_usd") or 0.0)
    copycat_check = await check_copycat_on_dexscreener(norm_chain, clean_addr, symbol, own_liq)

    if is_sol:
        return analyze_solana_risk(clean_addr, security_data["raw"], market_info, copycat_check)
    return analyze_evm_risk(norm_chain, clean_addr, security_data["raw"], market_info, copycat_check)


async def handle_x402_gate(
    request: Request,
    resource_url: str,
    description: str,
    amount_atomic: str,
    extensions: dict[str, Any],
) -> tuple[str | None, int, JSONResponse | None]:
    sig_v2 = request.headers.get("PAYMENT-SIGNATURE")
    sig_v1 = request.headers.get("X-PAYMENT")
    payment_header = sig_v2 or sig_v1
    payment_version = 2 if sig_v2 else (1 if sig_v1 else 2)

    if not payment_header and not MOCK_PAYMENT:
        return None, payment_version, build_402_response(resource_url, description, amount_atomic, extensions)

    ok, _verify_data, verify_err_b64 = await call_facilitator(
        "verify", payment_header or "", payment_version, resource_url, description, amount_atomic
    )
    if not ok:
        challenge = build_x402_v2_challenge(
            resource_url, description, amount_atomic, extensions, error_msg="Payment verification failed"
        )
        headers = {
            "PAYMENT-REQUIRED": encode_b64_json(challenge),
            "PAYMENT-RESPONSE": verify_err_b64,
            "Cache-Control": "no-store",
        }
        if payment_version == 1:
            headers["X-PAYMENT-RESPONSE"] = verify_err_b64
        return None, payment_version, JSONResponse(status_code=402, content=challenge, headers=headers)

    return payment_header, payment_version, None


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    mode_badge = "FREE TEST MODE (MOCK)" if MOCK_PAYMENT else f"x402 v2 ACTIVE ({NETWORK_NAME})"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TokenGuard x402 v6 — Premium Trading Safety API</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px 16px; }}
  .wrap {{ max-width:780px; margin:0 auto; }}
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
  li {{ margin:4px 0; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>TokenGuard x402 v6</h1>
  <div class="badge">{mode_badge} &middot; {PRICE_USDC} USDC single &middot; {BATCH_PRICE_USDC} USDC batch (up to 10)</div>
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
    <ul class="muted">
      <li><code>GET /api/token-risk</code> — Contract risk, holder concentration, Copycat Detector, Safe Trade-Size &amp; exit-liquidity ({PRICE_USDC} USDC)</li>
      <li><code>POST/GET /api/batch-risk</code> — Parallel screening up to 10 EVM/Solana tokens ({BATCH_PRICE_USDC} USDC)</li>
      <li><code>POST /mcp</code> — MCP Server (freemium tool + x402 paid deep/batch tools)</li>
      <li>Discovery: <a href="/.well-known/x402.json">/.well-known/x402.json</a> &middot; <a href="/health">/health</a></li>
    </ul>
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
      ? 'HTTP 402 — x402 v2 payment required (AI agents sign and retry with PAYMENT-SIGNATURE)'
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
        "version": "6.0.0",
        "mcp_endpoint": "/mcp",
        "mcp_tools": ["check_token_risk_free", "check_token_risk_deep", "batch_check_tokens"],
        "x402_version": 2,
        "network": NETWORK_NAME,
        "network_caip2": NETWORK_CAIP2,
        "price_usdc": PRICE_USDC,
        "price_atomic_usdc": PRICE_ATOMIC_USDC,
        "batch_price_usdc": BATCH_PRICE_USDC,
        "batch_price_atomic_usdc": BATCH_PRICE_ATOMIC_USDC,
        "max_batch_size": MAX_BATCH_SIZE,
        "features": [
            "contract_risk_goplus_rugcheck",
            "holder_concentration",
            "exit_liquidity_check",
            "copycat_detector",
            "safe_trade_sizing",
            "batch_10_parallel",
            "mcp_freemium_and_x402",
        ],
        "supported_chains": SUPPORTED_CHAINS,
        "facilitator_url": FACILITATOR_URL,
        "cdp_auth_configured": bool(CDP_API_KEY_ID and CDP_API_KEY_SECRET),
        "mock_payment": MOCK_PAYMENT,
        "pay_to_configured": PAY_TO_ADDRESS != "0x0000000000000000000000000000000000000000",
    }


@app.get("/.well-known/x402.json")
async def well_known_x402(request: Request) -> JSONResponse:
    single_url = get_clean_resource_url(request, "/api/token-risk")
    batch_url = get_clean_resource_url(request, "/api/batch-risk")
    manifest = {
        "x402Version": 2,
        "service": "TokenGuard x402",
        "version": "6.0.0",
        "mcp_endpoint": "/mcp",
        "mcp_tools": ["check_token_risk_free", "check_token_risk_deep", "batch_check_tokens"],
        "description": SINGLE_DESCRIPTION,
        "mcp_endpoint": get_clean_resource_url(request, "/mcp"),
        "resources": [
            {
                "url": single_url,
                "method": "GET",
                "description": SINGLE_DESCRIPTION,
                "mimeType": "application/json",
                "accepts": [build_v2_payment_requirements(PRICE_ATOMIC_USDC)],
                "extensions": get_single_bazaar_extension(),
            },
            {
                "url": batch_url,
                "method": "POST",
                "description": BATCH_DESCRIPTION,
                "mimeType": "application/json",
                "accepts": [build_v2_payment_requirements(BATCH_PRICE_ATOMIC_USDC)],
                "extensions": get_batch_bazaar_extension(),
            },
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

    try:
        norm_chain, clean_addr, _is_sol = validate_token_target(chain, address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    resource_url = get_clean_resource_url(request, "/api/token-risk")
    extensions = get_single_bazaar_extension()

    payment_header, payment_version, fail_resp = await handle_x402_gate(
        request, resource_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC, extensions
    )
    if fail_resp is not None:
        return fail_resp

    result = await inspect_single_token(norm_chain, clean_addr)
    if result.get("status") == "unavailable":
        raise HTTPException(
            status_code=503,
            detail="Token security data is temporarily unavailable. You have not been charged.",
        )

    settled, _settle_data, settle_b64 = await call_facilitator(
        "settle", payment_header or "", payment_version, resource_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC
    )
    if not settled:
        challenge = build_x402_v2_challenge(
            resource_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC, extensions, error_msg="Payment settlement failed"
        )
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


async def _run_batch(request: Request, token_items: list[tuple[str, str]]) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)

    if not token_items:
        raise HTTPException(status_code=400, detail="Provide at least 1 token to check.")
    if len(token_items) > MAX_BATCH_SIZE:
        raise HTTPException(status_code=400, detail=f"Maximum {MAX_BATCH_SIZE} tokens per batch request.")

    validated: list[tuple[str, str]] = []
    for c, a in token_items:
        try:
            nc, na, _ = validate_token_target(c, a)
            validated.append((nc, na))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    resource_url = get_clean_resource_url(request, "/api/batch-risk")
    extensions = get_batch_bazaar_extension()

    payment_header, payment_version, fail_resp = await handle_x402_gate(
        request, resource_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC, extensions
    )
    if fail_resp is not None:
        return fail_resp

    results = await asyncio.gather(*(inspect_single_token(c, a) for c, a in validated))
    unavailable = sum(1 for r in results if r.get("status") == "unavailable")
    if unavailable == len(results):
        raise HTTPException(
            status_code=503,
            detail="Security data unavailable for all requested tokens. You have not been charged.",
        )

    low_count = sum(1 for r in results if r.get("risk_level") == "LOW_RISK")
    caution_count = sum(1 for r in results if r.get("risk_level") == "CAUTION")
    high_count = sum(1 for r in results if r.get("risk_level") == "HIGH_RISK")
    copycat_count = sum(1 for r in results if (r.get("copycat_check") or {}).get("is_possible_copycat"))
    passed_addrs = [r["token_address"] for r in results if r.get("risk_level") == "LOW_RISK"]

    payload = {
        "batch_summary": {
            "total_checked": len(results),
            "low_risk_count": low_count,
            "caution_count": caution_count,
            "high_risk_count": high_count,
            "copycat_count": copycat_count,
            "unavailable_count": unavailable,
            "passed_filter_addresses": passed_addrs,
        },
        "results": results,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    settled, _settle_data, settle_b64 = await call_facilitator(
        "settle", payment_header or "", payment_version, resource_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC
    )
    if not settled:
        challenge = build_x402_v2_challenge(
            resource_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC, extensions, error_msg="Payment settlement failed"
        )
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
    return JSONResponse(status_code=200, content=payload, headers=response_headers)


@app.post("/api/batch-risk")
async def post_batch_risk(request: Request, payload: dict[str, Any] = Body(default={})):
    raw_tokens = payload.get("tokens")
    if not isinstance(raw_tokens, list):
        raise HTTPException(
            status_code=400,
            detail="JSON body must include 'tokens': [{'chain': 'base', 'address': '0x...'}, ...].",
        )
    items: list[tuple[str, str]] = []
    for entry in raw_tokens:
        if not isinstance(entry, dict) or not entry.get("address"):
            raise HTTPException(status_code=400, detail="Each token item must include 'chain' and 'address'.")
        items.append((str(entry.get("chain") or "base"), str(entry["address"])))
    return await _run_batch(request, items)


@app.get("/api/batch-risk")
async def get_batch_risk(
    request: Request,
    tokens: str = Query(..., description="Comma-separated list of chain:address pairs (max 10)"),
):
    items: list[tuple[str, str]] = []
    for chunk in tokens.split(","):
        part = chunk.strip()
        if not part:
            continue
        if ":" in part:
            c, a = part.split(":", 1)
            items.append((c.strip(), a.strip()))
        else:
            items.append(("base", part))
    return await _run_batch(request, items)


# --- MCP Server (Freemium + x402 Paid Tools on /mcp) ---
_free_mcp_log: dict[str, list[float]] = defaultdict(list)


def check_free_mcp_quota(client_ip: str) -> tuple[bool, int]:
    now = time.time()
    window_start = now - 3600.0
    hits = [t for t in _free_mcp_log[client_ip] if t > window_start]
    if len(hits) >= FREE_MCP_PER_HOUR:
        _free_mcp_log[client_ip] = hits
        return False, 0
    hits.append(now)
    _free_mcp_log[client_ip] = hits
    return True, FREE_MCP_PER_HOUR - len(hits)


def get_mcp_tools_manifest() -> list[dict[str, Any]]:
    return [
        {
            "name": "check_token_risk_free",
            "description": (
                f"FREE quick token risk preview (up to {FREE_MCP_PER_HOUR} calls/hour per IP). "
                "Returns risk_level, agent_action_hint, top 3 risk flags, basic liquidity_usd, and "
                "whether a larger same-symbol copycat token exists. For full holder concentration, "
                "exit-liquidity traps, Safe Trade-Size Calculator, and dominant copycat address, "
                f"use check_token_risk_deep ({PRICE_USDC} USDC via x402)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain": {"type": "string", "enum": SUPPORTED_CHAINS, "default": "base"},
                    "address": {"type": "string", "description": "EVM contract (0x...) or Solana SPL mint."},
                },
                "required": ["address"],
            },
        },
        {
            "name": "check_token_risk_deep",
            "description": (
                f"PAID ({PRICE_USDC} USDC via x402 on Base Mainnet) deep trading-safety check. "
                "Returns full contract metrics, top-10 holder concentration, exit-liquidity/FDV checks, "
                "Copycat Detector with dominant token address, Safe Trade-Size Calculator (1%/2% impact "
                "+ round-trip tax), and agent_action_hint. Pass x402 signature in HTTP header "
                "PAYMENT-SIGNATURE or params._meta.payment_signature."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain": {"type": "string", "enum": SUPPORTED_CHAINS, "default": "base"},
                    "address": {"type": "string", "description": "EVM contract (0x...) or Solana SPL mint."},
                },
                "required": ["address"],
            },
        },
        {
            "name": "batch_check_tokens",
            "description": (
                f"PAID ({BATCH_PRICE_USDC} USDC via x402 on Base Mainnet) parallel screening for up to "
                f"{MAX_BATCH_SIZE} tokens (mixed EVM & Solana). Returns per-token deep reports plus "
                "batch_summary with copycat_count and passed_filter_addresses."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tokens": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_BATCH_SIZE,
                        "items": {
                            "type": "object",
                            "properties": {
                                "chain": {"type": "string", "enum": SUPPORTED_CHAINS},
                                "address": {"type": "string"},
                            },
                            "required": ["chain", "address"],
                        },
                    }
                },
                "required": ["tokens"],
            },
        },
    ]


def build_free_preview(full_report: dict[str, Any], remaining_quota: int, single_url: str, batch_url: str) -> dict[str, Any]:
    flags = full_report.get("risk_flags") or []
    copycat = full_report.get("copycat_check") or {}
    market = full_report.get("market") or {}
    return {
        "tier": "free_preview",
        "free_quota_remaining_this_hour": remaining_quota,
        "chain": full_report.get("chain"),
        "token_address": full_report.get("token_address"),
        "token_name": full_report.get("token_name"),
        "token_symbol": full_report.get("token_symbol"),
        "risk_level": full_report.get("risk_level"),
        "agent_action_hint": full_report.get("agent_action_hint"),
        "risk_flag_count": len(flags),
        "top_risk_flags": flags[:3],
        "is_possible_copycat": bool(copycat.get("is_possible_copycat")),
        "liquidity_usd": market.get("liquidity_usd"),
        "upgrade_for_full_data": {
            "missing_in_free_tier": [
                "trade_sizing (max buy 1%/2% impact + round-trip tax)",
                "top_10_holder_pct & creator/owner share",
                "exit_check (liquidity/FDV ratio, pair age, buy/sell trap flags)",
                "larger_same_symbol_found (dominant copycat token address)",
                "full risk descriptions & remaining flags",
            ],
            "deep_single_x402": {"tool": "check_token_risk_deep", "url": single_url, "price_usdc": PRICE_USDC},
            "batch_10_x402": {"tool": "batch_check_tokens", "url": batch_url, "price_usdc": BATCH_PRICE_USDC},
        },
    }


def _mcp_result(req_id: Any, payload: dict[str, Any], is_error: bool = False) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "isError": is_error,
            },
        },
    )


@app.get("/mcp/.well-known/glama.json")
@app.get("/.well-known/glama.json")
async def glama_ownership_verification() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "$schema": "https://glama.ai/mcp/schemas/connector.json",
            "claim": "glama_claim_ZJt1FJwgz42xKDfc6bCR9YZaD7ma-aMW",
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/mcp")
async def mcp_info(request: Request) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "name": "tokenguard-x402",
            "version": "6.0.0",
            "protocol": "MCP Streamable HTTP (JSON-RPC 2.0 via POST /mcp)",
            "freemium_quota_per_hour": FREE_MCP_PER_HOUR,
            "paid_rail": {"protocol": "x402 v2", "network": NETWORK_CAIP2, "single_usdc": PRICE_USDC, "batch_usdc": BATCH_PRICE_USDC},
            "tools": [t["name"] for t in get_mcp_tools_manifest()],
        },
    )


@app.post("/mcp")
async def mcp_rpc(request: Request, body: dict[str, Any] = Body(default={})):
    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}

    if method == "initialize":
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tokenguard-x402", "version": "6.0.0"},
                },
            },
        )
    if method == "ping":
        return JSONResponse(status_code=200, content={"jsonrpc": "2.0", "id": req_id, "result": {}})
    if method == "notifications/initialized":
        return JSONResponse(status_code=200, content={"jsonrpc": "2.0", "id": req_id, "result": {}})
    if method == "tools/list":
        return JSONResponse(
            status_code=200,
            content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": get_mcp_tools_manifest()}},
        )
    if method != "tools/call":
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
        )

    tool_name = params.get("name")
    args = params.get("arguments") or {}
    meta = params.get("_meta") or {}
    client_ip = request.client.host if request.client else "unknown"
    single_url = get_clean_resource_url(request, "/api/token-risk")
    batch_url = get_clean_resource_url(request, "/api/batch-risk")

    if tool_name == "check_token_risk_free":
        allowed, remaining = check_free_mcp_quota(client_ip)
        if not allowed:
            return _mcp_result(
                req_id,
                {
                    "error": f"Free hourly quota ({FREE_MCP_PER_HOUR}/hr) reached.",
                    "upgrade": {
                        "deep_single_x402": {"tool": "check_token_risk_deep", "url": single_url, "price_usdc": PRICE_USDC},
                        "batch_10_x402": {"tool": "batch_check_tokens", "url": batch_url, "price_usdc": BATCH_PRICE_USDC},
                    },
                },
                is_error=True,
            )
        try:
            nc, na, _ = validate_token_target(str(args.get("chain") or "base"), str(args.get("address") or ""))
        except ValueError as exc:
            return _mcp_result(req_id, {"error": str(exc)}, is_error=True)
        full = await inspect_single_token(nc, na)
        if full.get("status") == "unavailable":
            return _mcp_result(req_id, full, is_error=True)
        return _mcp_result(req_id, build_free_preview(full, remaining, single_url, batch_url))

    # Paid MCP tools accept x402 signature via HTTP header OR params._meta.payment_signature
    sig_v2 = meta.get("payment_signature") or meta.get("x402/payment") or request.headers.get("PAYMENT-SIGNATURE")
    sig_v1 = request.headers.get("X-PAYMENT")
    payment_header = sig_v2 or sig_v1
    payment_version = 2 if sig_v2 else (1 if sig_v1 else 2)

    if tool_name == "check_token_risk_deep":
        try:
            nc, na, _ = validate_token_target(str(args.get("chain") or "base"), str(args.get("address") or ""))
        except ValueError as exc:
            return _mcp_result(req_id, {"error": str(exc)}, is_error=True)
        extensions = get_single_bazaar_extension()
        if not payment_header and not MOCK_PAYMENT:
            challenge = build_x402_v2_challenge(single_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC, extensions)
            return _mcp_result(req_id, challenge, is_error=True)
        ok, _vd, verify_err = await call_facilitator(
            "verify", payment_header or "", payment_version, single_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC
        )
        if not ok:
            challenge = build_x402_v2_challenge(
                single_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC, extensions, error_msg="Payment verification failed"
            )
            return _mcp_result(req_id, {**challenge, "payment_response": verify_err}, is_error=True)
        result = await inspect_single_token(nc, na)
        if result.get("status") == "unavailable":
            return _mcp_result(req_id, {**result, "note": "Not charged."}, is_error=True)
        settled, _sd, settle_b64 = await call_facilitator(
            "settle", payment_header or "", payment_version, single_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC
        )
        if not settled:
            challenge = build_x402_v2_challenge(
                single_url, SINGLE_DESCRIPTION, PRICE_ATOMIC_USDC, extensions, error_msg="Payment settlement failed"
            )
            return _mcp_result(req_id, {**challenge, "payment_response": settle_b64}, is_error=True)
        return _mcp_result(req_id, {**result, "payment_response": settle_b64})

    if tool_name == "batch_check_tokens":
        raw_tokens = args.get("tokens")
        if not isinstance(raw_tokens, list) or not raw_tokens or len(raw_tokens) > MAX_BATCH_SIZE:
            return _mcp_result(req_id, {"error": f"Provide 1-{MAX_BATCH_SIZE} tokens in 'tokens' array."}, is_error=True)
        validated: list[tuple[str, str]] = []
        for entry in raw_tokens:
            if not isinstance(entry, dict) or not entry.get("address"):
                return _mcp_result(req_id, {"error": "Each item needs 'chain' and 'address'."}, is_error=True)
            try:
                nc, na, _ = validate_token_target(str(entry.get("chain") or "base"), str(entry["address"]))
                validated.append((nc, na))
            except ValueError as exc:
                return _mcp_result(req_id, {"error": str(exc)}, is_error=True)
        extensions = get_batch_bazaar_extension()
        if not payment_header and not MOCK_PAYMENT:
            challenge = build_x402_v2_challenge(batch_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC, extensions)
            return _mcp_result(req_id, challenge, is_error=True)
        ok, _vd, verify_err = await call_facilitator(
            "verify", payment_header or "", payment_version, batch_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC
        )
        if not ok:
            challenge = build_x402_v2_challenge(
                batch_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC, extensions, error_msg="Payment verification failed"
            )
            return _mcp_result(req_id, {**challenge, "payment_response": verify_err}, is_error=True)
        results = await asyncio.gather(*(inspect_single_token(c, a) for c, a in validated))
        unavailable = sum(1 for r in results if r.get("status") == "unavailable")
        if unavailable == len(results):
            return _mcp_result(req_id, {"error": "Data unavailable for all tokens. Not charged."}, is_error=True)
        settled, _sd, settle_b64 = await call_facilitator(
            "settle", payment_header or "", payment_version, batch_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC
        )
        if not settled:
            challenge = build_x402_v2_challenge(
                batch_url, BATCH_DESCRIPTION, BATCH_PRICE_ATOMIC_USDC, extensions, error_msg="Payment settlement failed"
            )
            return _mcp_result(req_id, {**challenge, "payment_response": settle_b64}, is_error=True)
        batch_payload = {
            "batch_summary": {
                "total_checked": len(results),
                "low_risk_count": sum(1 for r in results if r.get("risk_level") == "LOW_RISK"),
                "caution_count": sum(1 for r in results if r.get("risk_level") == "CAUTION"),
                "high_risk_count": sum(1 for r in results if r.get("risk_level") == "HIGH_RISK"),
                "copycat_count": sum(1 for r in results if (r.get("copycat_check") or {}).get("is_possible_copycat")),
                "unavailable_count": unavailable,
                "passed_filter_addresses": [r["token_address"] for r in results if r.get("risk_level") == "LOW_RISK"],
            },
            "results": results,
            "payment_response": settle_b64,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        return _mcp_result(req_id, batch_payload)

    return _mcp_result(req_id, {"error": f"Unknown tool: {tool_name}"}, is_error=True)