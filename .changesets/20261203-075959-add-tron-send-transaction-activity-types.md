---
module: "root"
bump: "minor"
title: "Add Tron send transaction activity types"
date: "2026-12-03"
---

Adds the `ACTIVITY_TYPE_TRON_SEND_TRANSACTION` activity type and the `TronSendTransactionIntent` and `TronSendTransactionResult` models to the generated types. These are additive only. The Tron send route is not yet exposed in the SDK client, so there is no callable Tron send method in this release.
