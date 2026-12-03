---
module: "root"
bump: "minor"
title: "Add `ExternalSignerEncryptedPrivateKeys` to `CreatePrivateKeysResultV2`"
date: "2026-12-07"
---

Adds `CreatePrivateKeysResultV2.ExternalSignerEncryptedPrivateKeys` and the `ExternalSignerEncryptedPrivateKey` type. For keys created by an external signer, each entry carries the private key ID, the wrapping key ID, the wrapped private key, and the signed key record the external signer returned, so the signer's operator can back up the keys from the activity result or the activity webhook.

These results now carry wrapped private key material. Anyone in the organization who can read activities can read it, read-only users included, and so can every activity webhook endpoint. Activity results are kept indefinitely and cannot be redacted. The keys are encrypted under the external signer's wrapping key, which Turnkey never holds. Their confidentiality rests on that key alone.
