---
module: "crypto"
bump: "minor"
title: "add external signer P-256 API key scheme"
date: "2026-12-08"
---

Adds `SchemeExternalSignerP256` (`SIGNATURE_SCHEME_EXTERNAL_SIGNER_P256`). It loads and signs exactly like `SchemeP256`, so external signers can stamp requests with `WithSignatureScheme(tkcrypto.SchemeExternalSignerP256)`.
