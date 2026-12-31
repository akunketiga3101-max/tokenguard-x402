# TokenGuard x402 (v3 — x402 v2 + CDP Bazaar + EVM & Solana)

Pay-per-request crypto token risk, honeypot, and liquidity intelligence API designed to be discovered and paid automatically by AI agents over **x402 v2**.

## What's New in v3
- **x402 v2 headers:** emits base64 `PAYMENT-REQUIRED` header synced identically with JSON body, accepts `PAYMENT-SIGNATURE` (plus legacy `X-PAYMENT` fallback), and always emits `PAYMENT-RESPONSE`.
- **Auto-discovery metadata:** full `extensions.bazaar` schema (`discoverable: true`, input params, realistic JSON example) + `/.well-known/x402.json`.
- **Coinbase CDP Facilitator JWT auth:** built-in Ed25519 / ECDSA JWT signer for Base Mainnet (`eip155:8453`). Free for the first 1,000 transactions/month.
- **Multi-chain value:** EVM (`base`, `ethereum`, `bsc`, `arbitrum`, `polygon`) via **GoPlus** + **Solana** via **RugCheck**, enriched with **DexScreener** USD liquidity, 24h volume, FDV, and token name/symbol.
- **Honest billing:** if security data is unavailable, returns `503` **without settling/charging** the buyer.

## Required Vercel Environment Variables
1. `PAY_TO_ADDRESS` — your USDC receiving wallet (`0x...`) on Base Mainnet.
2. `X402_NETWORK` — `base` (mainnet) or `base-sepolia` (testnet).
3. `PRICE_USDC` — `0.05`
4. `PRICE_ATOMIC_USDC` — `50000`
5. `X402_FACILITATOR_URL` — `https://api.cdp.coinbase.com/platform/v2/x402`
6. `CDP_API_KEY_ID` — Secret API Key ID from Coinbase Developer Platform (`portal.cdp.coinbase.com`).
7. `CDP_API_KEY_SECRET` — Secret API Key private key (Ed25519 recommended, or ECDSA PEM).
8. `PUBLIC_BASE_URL` — `https://tokenguard-x4022.vercel.app` (clean base URL, no trailing slash).
9. `MOCK_PAYMENT` — `false`

## Test Commands
```cmd
curl -i "https://tokenguard-x4022.vercel.app/api/token-risk?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
curl -s "https://tokenguard-x4022.vercel.app/.well-known/x402.json"
curl -s "https://tokenguard-x4022.vercel.app/health"
```
