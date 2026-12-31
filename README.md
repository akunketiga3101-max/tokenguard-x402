# TokenGuard x402 (v5 — Premium Trading Safety Suite)

## Features Included
- **Contract risk:** EVM (GoPlus: Base, Ethereum, BSC, Arbitrum, Polygon) + Solana (RugCheck with full risk descriptions).
- **Holder concentration (EVM):** computes `top_10_holder_pct`, `creator_percent`, `owner_percent`.
- **Exit-liquidity & trap check (`exit_check`):** `liquidity_to_fdv_pct`, `pair_age_hours`, `buys_24h`, `sells_24h`, `buy_sell_ratio_24h`, trap warning flags.
- **Copycat / Impersonation Detector (`copycat_check`):** compares same-symbol pairs on DexScreener and flags `possible_copycat_of_larger_token` with the dominant token's address and liquidity.
- **Safe Trade-Size Calculator (`trade_sizing`):** estimates `max_trade_1pct_impact_usd`, `max_trade_2pct_impact_usd`, `round_trip_tax_pct`, and `estimated_net_after_tax_on_100usd`.
- **Parallel 10-token batch API (`POST/GET /api/batch-risk`):** `$0.08 USDC` default (`$0.008/token`) with `batch_summary`.
- **Single deep report (`GET /api/token-risk`):** `$0.03 USDC` default.
- **Decision hint:** `agent_action_hint` (`BLOCK`, `REVIEW`, `PROCEED_WITH_LIMITS`) — never claims `"safe"`.
