import { describe, expect, it } from "vitest";
import { lintWebhookSource } from "../src/auditor.js";

describe("webhooklint v0.5.0 idempotency check", () => {
  it("flags webhook handlers missing event.id / delivery-id deduplication", () => {
    const src = `app.post("/webhook/stripe", (req, res) => {\n  const event = stripe.webhooks.constructEvent(req.rawBody, sig, secret);\n  if (event.type === "invoice.paid") chargeUser();\n  res.sendStatus(200);\n});`;
    expect(lintWebhookSource(src, "webhook.ts").some((f) => f.rule === "WHK007-MISSING-IDEMPOTENCY-CHECK")).toBe(true);
  });
});
