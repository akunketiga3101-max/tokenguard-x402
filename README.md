# TokenGuard x402 (v6 — Freemium MCP Server + x402 v2)

One Vercel server exposing both **MCP (`/mcp`)** and **x402 v2 REST endpoints** (`/api/token-risk`, `/api/batch-risk`).

## MCP Tools (`POST /mcp`)
1. `check_token_risk_free` — Free preview (5 calls/hour per IP): `risk_level`, `agent_action_hint`, top 3 flags, liquidity, copycat boolean.
2. `check_token_risk_deep` — Paid `$0.01 USDC` via x402: full report including `trade_sizing`, `top_10_holder_pct`, `exit_check`, and dominant copycat address.
3. `batch_check_tokens` — Paid `$0.03 USDC` via x402: parallel screening up to 10 mixed EVM & Solana tokens.
