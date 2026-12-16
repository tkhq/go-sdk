---
module: "root"
bump: "minor"
title: "Request ERC-8021 builder codes when quoting swaps"
date: "2026-12-14"
---

Set `evmDataSuffix` on `CreateSwapQuoteIntentV3` for bound quotes or on the market terms of `ExecuteSwapIntentV4` for market swaps. EVM swaps with a builder code use a Relay solver deposit and incur a solver execution fee.
