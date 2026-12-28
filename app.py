"""
TokenGuard x402 (v2 Deploy-Ready)
FastAPI backend + halaman web scanner + verifikasi & settlement x402 (/verify & /settle).
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

load_dotenv()

app = FastAPI(
    title="TokenGuard x402",
    version="2.0.0",
    description="API & Web Scanner deteksi risiko/honeypot token dengan pembayaran micro-fee x402 (USDC).",
)

# --- Konfigurasi via Environment Variables (WAJIB diatur di hosting/file .env) ---
PAY_TO_ADDRESS = os.getenv("PAY_TO_ADDRESS", "0x0000000000000000000000000000000000000000")
NETWORK = os.getenv("X402_NETWORK", "base-sepolia")  # Ubah ke "base" saat siap menerima USDC asli
PRICE_USDC = os.getenv("PRICE_USDC", "0.02")
PRICE_ATOMIC_USDC = os.getenv("PRICE_ATOMIC_USDC", "20000")  # 0.02 USDC (6 desimal)
USDC_ASSET = os.getenv(
    "USDC_CONTRACT_ADDRESS",
    "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia Testnet USDC
)
FACILITATOR_URL = os.getenv("X402_FACILITATOR_URL", "https://x402.org/facilitator").rstrip("/")
MOCK_PAYMENT = os.getenv("MOCK_PAYMENT", "false").lower() == "true"
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))

GOPLUS_CHAIN_IDS = {
    "ethereum": "1",
    "eth": "1",
    "bsc": "56",
    "polygon": "137",
    "arbitrum": "42161",
    "base": "8453",
    "base-sepolia": "84532",
}

EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_request_log: dict[str, list[float]] = defaultdict(list)


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    window_start = now - 60.0
    timestamps = [t for t in _request_log[client_ip] if t > window_start]
    if len(timestamps) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=429,
            detail="Terlalu banyak permintaan. Coba lagi dalam 1 menit.",
        )
    timestamps.append(now)
    _request_log[client_ip] = timestamps


def build_payment_requirements(resource_url: str) -> dict[str, Any]:
    return {
        "scheme": "exact",
        "network": NETWORK,
        "maxAmountRequired": PRICE_ATOMIC_USDC,
        "resource": resource_url,
        "description": f"Token Risk & Honeypot Check ({PRICE_USDC} USDC)",
        "mimeType": "application/json",
        "payTo": PAY_TO_ADDRESS,
        "maxTimeoutSeconds": 60,
        "asset": USDC_ASSET,
        # Nama domain EIP-712 USDC berbeda antara mainnet dan testnet
        "extra": {"name": "USD Coin" if NETWORK == "base" else "USDC", "version": "2"},
    }


def build_x402_challenge(resource_url: str) -> dict[str, Any]:
    return {
        "x402Version": 1,
        "error": "Payment Required",
        "accepts": [build_payment_requirements(resource_url)],
    }


async def call_facilitator(action: str, payment_header: str, resource_url: str) -> tuple[bool, str]:
    """action = "verify" (cek tanda tangan) atau "settle" (tarik pembayaran)."""
    if MOCK_PAYMENT:
        return True, "mock-verified"
    if PAY_TO_ADDRESS == "0x0000000000000000000000000000000000000000":
        return False, "Server belum mengatur PAY_TO_ADDRESS (alamat wallet penerima)."
    try:
        payment = json.loads(base64.b64decode(payment_header, validate=True))
    except ValueError:
        return False, "Header X-PAYMENT tidak valid (harus JSON ber-encode base64)."
    body = {
        "x402Version": 1,
        "paymentPayload": payment,
        "paymentRequirements": build_payment_requirements(resource_url),
    }
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(f"{FACILITATOR_URL}/{action}", json=body)
        if resp.status_code != 200:
            return False, f"Facilitator {action} gagal (HTTP {resp.status_code})."
        data = resp.json()
        if action == "verify":
            if data.get("isValid") is True:
                return True, "verified"
            return False, data.get("invalidReason") or "Bukti pembayaran tidak valid."
        if data.get("success") is True:
            receipt = base64.b64encode(json.dumps(data).encode()).decode()
            return True, receipt
        return False, data.get("errorReason") or "Settlement ditolak facilitator."
    except Exception as exc:
        return False, f"Gagal terhubung ke facilitator x402: {exc}"


async def fetch_onchain_security_data(chain: str, token_address: str) -> dict[str, Any]:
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
        return {"source": "unavailable", "error": str(exc), "raw": {}}


def score_token_risk(chain: str, token_address: str, security_data: dict[str, Any]) -> dict[str, Any]:
    raw = security_data.get("raw") or {}
    flags: list[str] = []
    score = 0

    if not raw:
        flags.append("data_onchain_belum_tersedia")
        score = 50
        risk_level = "MEDIUM"
        summary = (
            f"Data keamanan otomatis untuk {token_address} di jaringan {chain} "
            "belum ditemukan (umum pada testnet atau token baru). Lakukan pengecekan manual."
        )
    else:
        if raw.get("is_honeypot") == "1":
            flags.append("terindikasi_honeypot")
            score += 60
        if raw.get("is_open_source") == "0":
            flags.append("kontrak_belum_terverifikasi")
            score += 25
        if raw.get("is_mintable") == "1":
            flags.append("token_bisa_dicetak_ulang_mintable")
            score += 15
        if raw.get("cannot_sell_all") == "1":
            flags.append("ada_batas_jual_cannot_sell_all")
            score += 25

        try:
            buy_tax = float(raw.get("buy_tax") or 0) * 100
            sell_tax = float(raw.get("sell_tax") or 0) * 100
            if buy_tax >= 10:
                flags.append(f"pajak_beli_tinggi_{buy_tax:.1f}%")
                score += 15
            if sell_tax >= 10:
                flags.append(f"pajak_jual_tinggi_{sell_tax:.1f}%")
                score += 20
        except ValueError:
            pass

        score = min(score, 100)
        if score >= 60:
            risk_level = "HIGH"
        elif score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if not flags:
            flags.append("tidak_ada_bendera_merah_kritis")
            summary = f"Token {token_address} di {chain} terlihat relatif aman dari pemeriksaan dasar kontrak dan pajak."
        else:
            summary = (
                f"Terdeteksi {len(flags)} indikator risiko pada token {token_address} di {chain} "
                f"(level {risk_level}, skor {score}/100). Periksa daftar flags sebelum bertransaksi."
            )

    return {
        "chain": chain.lower(),
        "token_address": token_address,
        "risk_score": score,
        "risk_level": risk_level,
        "flags": flags,
        "summary": summary,
        "data_source": security_data.get("source", "unknown"),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    mode_badge = "MODE TES GRATIS (MOCK)" if MOCK_PAYMENT else f"x402 AKTIF ({NETWORK})"
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TokenGuard x402 — Cek Risiko Token</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px 16px; }}
  .wrap {{ max-width:720px; margin:0 auto; }}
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
</style>
</head>
<body>
<div class="wrap">
  <h1>TokenGuard x402</h1>
  <div class="badge">{mode_badge} · {PRICE_USDC} USDC / cek</div>
  <div class="card">
    <div class="row">
      <select id="chain">
        <option value="base">Base</option>
        <option value="ethereum">Ethereum</option>
        <option value="bsc">BSC</option>
        <option value="arbitrum">Arbitrum</option>
        <option value="polygon">Polygon</option>
      </select>
      <input id="addr" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="Alamat kontrak token (0x...)" />
      <button onclick="checkToken()">Cek Risiko</button>
    </div>
    <p class="muted">Jika paywall x402 aktif (<code>MOCK_PAYMENT=false</code>), server akan mengembalikan tantangan HTTP 402 berisi tagihan USDC.</p>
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
  status.textContent = 'Memeriksa...';
  out.textContent = '';
  try {{
    const res = await fetch(`/api/token-risk?chain=${{encodeURIComponent(chain)}}&address=${{encodeURIComponent(addr)}}`);
    const data = await res.json();
    status.textContent = res.status === 402
      ? 'HTTP 402 — Pembayaran x402 Diperlukan (klien AI Agent harus membayar lalu ulangi dengan header X-PAYMENT)'
      : `HTTP ${{res.status}}`;
    out.textContent = JSON.stringify(data, null, 2);
  }} catch (e) {{
    status.textContent = 'Terjadi kesalahan';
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
        "network": NETWORK,
        "mock_payment": MOCK_PAYMENT,
        "pay_to_configured": PAY_TO_ADDRESS != "0x0000000000000000000000000000000000000000",
    }


@app.get("/api/token-risk")
async def get_token_risk(
    request: Request,
    chain: str = Query("base", description="base, ethereum, bsc, polygon, arbitrum, base-sepolia"),
    address: str = Query(..., description="Alamat smart contract token (0x...)"),
):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)

    if not EVM_ADDRESS_RE.match(address):
        raise HTTPException(
            status_code=400,
            detail="Format alamat kontrak tidak valid. Harus diawali 0x diikuti 40 karakter heksadesimal.",
        )

    resource_url = str(request.url)
    payment_header = request.headers.get("X-PAYMENT")

    if not payment_header and not MOCK_PAYMENT:
        return JSONResponse(
            status_code=402,
            content=build_x402_challenge(resource_url),
        )

    def rejected(reason: str) -> JSONResponse:
        return JSONResponse(
            status_code=402,
            content={**build_x402_challenge(resource_url), "verification_error": reason},
        )

    ok, reason = await call_facilitator("verify", payment_header or "", resource_url)
    if not ok:
        return rejected(reason)

    security_data = await fetch_onchain_security_data(chain, address)
    if not security_data.get("raw"):
        # Data tidak ada: jangan tarik uang pembeli
        raise HTTPException(status_code=503, detail="Data token belum tersedia. Anda tidak dikenai biaya.")
    result = score_token_risk(chain, address, security_data)

    ok, receipt = await call_facilitator("settle", payment_header or "", resource_url)
    if not ok:
        return rejected(receipt)

    return JSONResponse(status_code=200, content=result, headers={"X-PAYMENT-RESPONSE": receipt})
