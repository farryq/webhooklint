import { describe, expect, it } from "vitest";
import { buildDemoReport, lintWebhookSource } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("webhooklint", () => {
  it("catches hardcoded whsec_, weak sha1 HMAC, non-timing-safe compare, parsed body, and missing replay check", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("WHK002-NON-TIMING-SAFE-COMPARE")).toBe(true);
    expect(rules.has("WHK003-MISSING-TIMESTAMP-REPLAY")).toBe(true);
    expect(rules.has("WHK004-HARDCODED-WEBHOOK-SECRET")).toBe(true);
    expect(rules.has("WHK005-PARSED-BODY-VERIFY")).toBe(true);
    expect(rules.has("WHK006-WEAK-HMAC-ALGO")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });

  it("flags webhook handler missing any signature verification", () => {
    const findings = lintWebhookSource('app.post("/webhook/github", (req, res) => res.json({ ok: true }));', "gh.ts");
    expect(findings.some((f) => f.rule === "WHK001-MISSING-SIGNATURE-VERIFY")).toBe(true);
  });
});
