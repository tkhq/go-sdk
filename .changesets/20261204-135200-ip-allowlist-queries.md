---
module: "root"
bump: "minor"
title: "IP allowlist list and get"
date: "2026-12-04"
---

GetIpAllowlist and ListIpAllowlists return an IP allowlist policy with its type, whether it is enforced, and its rules. GetIpAllowlist now requires `allowlistType`. Pass `publicKey` with `IP_ALLOWLIST_TYPE_API_KEY`. Omit `publicKey` for `IP_ALLOWLIST_TYPE_ORGANIZATION`.
