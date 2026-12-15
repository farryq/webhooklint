import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php"]);

export function lintWebhookSource(content: string, fileLabel = "webhook.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  const isWebhookFile = /\/webhooks?\b|stripe-signature|x-hub-signature|x-webhook-signature|constructEvent/i.test(content);
  const hasSigVerify = /createHmac|constructEvent|timingSafeEqual|compare_digest|verifySignature|hmac\.New/i.test(content);
  const hasTimestampCheck = /timestamp|tolerance|replay|t=\d|svix-timestamp|stripe-signature/i.test(content);

  if (isWebhookFile && !hasSigVerify) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "WHK001-MISSING-SIGNATURE-VERIFY",
      severity: "critical",
      message: "Webhook handler lacks cryptographic HMAC/signature verification.",
      fix: "Verify the provider's HMAC signature (e.g. stripe.webhooks.constructEvent or crypto.createHmac + timingSafeEqual).",
    });
  }

  if (isWebhookFile && hasSigVerify && !hasTimestampCheck) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "WHK003-MISSING-TIMESTAMP-REPLAY",
      severity: "high",
      message: "Webhook signature verification lacks a timestamp tolerance / replay-attack check.",
      fix: "Reject webhook events whose signed timestamp is older than 5 minutes (300s).",
    });
  }

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\b(?:sig|signature|digest|expectedSig|computed)\b[^;\n]*(?:===|==|!==|!=)[^;\n]*\b(?:sig|signature|digest|header|expected)/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "WHK002-NON-TIMING-SAFE-COMPARE",
        severity: "high",
        message: "Webhook signature compared with ==/=== instead of constant-time comparison (timing-attack risk).",
        fix: "Use crypto.timingSafeEqual() (Node) or hmac.compare_digest() (Python).",
      });
    }

    if (/\bwhsec_[A-Za-z0-9]{16,}\b/.test(raw) || /\bwebhook[_-]?secret\s*[:=]\s*['"][^'"]{8,}['"]/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "WHK004-HARDCODED-WEBHOOK-SECRET",
        severity: "critical",
        message: "Hardcoded webhook signing secret detected in source code.",
        fix: "Load the webhook secret from environment variables or a secret manager.",
      });
    }

    if (/constructEvent\s*\(\s*(?:req\.body|JSON\.stringify\(req\.body\))/.test(raw) && !/rawBody/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "WHK005-PARSED-BODY-VERIFY",
        severity: "medium",
        message: "Passing parsed req.body to constructEvent() breaks or weakens raw-payload HMAC verification.",
        fix: "Pass the raw Buffer (e.g. express.raw({ type: 'application/json' })) to constructEvent().",
      });
    }

    if (/createHmac\s*\(\s*['"](?:md5|sha1)['"]/i.test(raw) || /hashlib\.(?:md5|sha1)\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "WHK006-WEAK-HMAC-ALGO",
        severity: "high",
        message: "Weak HMAC hash algorithm (MD5/SHA-1) used for webhook signature verification.",
        fix: 'Upgrade webhook signing to HMAC-SHA256 ("sha256").',
      });
    }
  });

  if (isWebhookFile && !/event\.type|x-github-event|eventType|switch\s*\(/i.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "WHK008-UNVALIDATED-EVENT-TYPE",
      severity: "low",
      message: "Webhook handler does not explicitly dispatch or allowlist event types.",
      fix: "Check event.type / x-github-event against an explicit allowlist and ignore unexpected events.",
    });
  }

  if (isWebhookFile && !/idempoten|event\.id|deliveryId|x-github-delivery|svix-id|dedup/i.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "WHK007-MISSING-IDEMPOTENCY-CHECK",
      severity: "medium",
      message: "Webhook handler lacks event.id / delivery-id idempotency check (at-least-once retries can cause duplicate side effects).",
      fix: "Store processed event.id / x-github-delivery keys in a unique-indexed store and skip duplicates.",
    });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && CODE_EXTS.has(path.extname(entry.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintWebhookSource(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): AuditReport {
  const demo = `app.post("/webhook/stripe", (req, res) => {
  const webhookSecret = "whsec_DemoSecretABCDEFGHIJKLMNOP";
  const digest = crypto.createHmac("sha1", webhookSecret).update(req.body).digest("hex");
  if (digest === req.headers["x-signature"]) {
    stripe.webhooks.constructEvent(req.body, sig, webhookSecret);
  }
  res.sendStatus(200);
});`;
  return buildReport(lintWebhookSource(demo, "src/webhook.ts"), 1);
}
