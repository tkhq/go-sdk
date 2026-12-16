---
module: "root"
bump: "minor"
title: "Add verification token claim types"
date: "2026-10-29"
---

Adds `VerificationClaims`, `Confirmation`, `JSONWebKey`, and `SubjectIdentifier`. These describe the payload of an enclave-signed generic verification JWT. JSON names match the token (`jti`, `iss`, `aud`, `cnf`, `nonce`, `auth_method`, `sub_id`, `scope`, `iat`, `exp`). `format` on `SubjectIdentifier` selects which subject fields are set:

- `email`: `email`
- `phone_number`: `phone_number`
- `webauthn`: `credential_id`, `rp_id`
- `api_key`: `jwk`
- `oauth`: `iss`, `sub`, `aud`
- `wallet`: `type`, `address`, `domain`
