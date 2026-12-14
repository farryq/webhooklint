# webhooklint

Zero-dependency local **Webhook Handler & Signature Security Auditor** — catches missing HMAC verification, non-timing-safe `===` comparisons, missing replay timestamp checks, hardcoded `whsec_` secrets, parsed `req.body` verification bugs, and weak MD5/SHA-1 HMACs in CI.

## Quick Start

```bash
npx @farryq/webhooklint --demo
npx @farryq/webhooklint src/ --sarif > webhooklint.sarif
```

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/webhooklint . --save-baseline .webhooklint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/webhooklint . --baseline .webhooklint-baseline.json --fail-on high --markdown
```

Supports optional `.webhooklintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// webhooklint-disable-next-line RULE_ID
# webhooklint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/webhooklint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: webhooklint.sarif
```
