# webhooklint

Zero-dependency local **Webhook Handler & Signature Security Auditor** — catches missing HMAC verification, non-timing-safe `===` comparisons, missing replay timestamp checks, hardcoded `whsec_` secrets, parsed `req.body` verification bugs, and weak MD5/SHA-1 HMACs in CI.

## Quick Start

```bash
npx @farryq/webhooklint --demo
npx @farryq/webhooklint src/ --sarif > webhooklint.sarif
```

## License
MIT
