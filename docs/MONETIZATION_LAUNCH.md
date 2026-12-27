# SlopGuard Pro — Monetization & Launch Playbook

SlopGuard now ships with production API-key authentication (SHA-256 hashed, constant-time verified), tiered daily rate limiting, and signed idempotent **Razorpay** (India UPI/Cards) + **Stripe** (Global USD) webhooks.

## Pricing Tiers
| Tier | Price (India / Global) | Daily API Scans | Key Endpoints |
| :--- | :--- | :--- | :--- |
| **Free** | `₹0` / `$0` | `25` / day (per IP) | `/api/verify`, `/api/scan-github`, `/api/scan-manifest`, `/api/inspect-hook` |
| **Pro** | `₹799/mo` / `$9/mo` | `2,500` / day | Dedicated `sg_live_...` API key, SARIF export |
| **Team** | `₹2,999/mo` / `$39/mo` | `25,000` / day | Multi-repo CI/CD & MCP policy keys |

## 5-Minute Go-Live Checklist (Vercel Env Vars)

1. **Generate a strong admin secret** (store ONLY in Vercel, never in Git):
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `SLOPGUARD_ADMIN_SECRET` in **Vercel → Project Settings → Environment Variables**.

2. **India Payments (Razorpay — UPI, Cards, Netbanking, no US LLC needed):**
   - Create two Payment Links in Razorpay Dashboard:
     - `SlopGuard Pro` (`₹799/mo`, add note `plan=pro`) → set `RAZORPAY_PRO_URL`
     - `SlopGuard Team` (`₹2,999/mo`, add note `plan=team`) → set `RAZORPAY_TEAM_URL`
   - Create a Razorpay webhook pointing to:
     `https://slopguard-fawn.vercel.app/api/webhooks/razorpay`
     Events: `payment.captured`, `subscription.charged`
   - Set `RAZORPAY_WEBHOOK_SECRET` in Vercel.

3. **Global Payments (Stripe — USD):**
   - Create two Payment Links in Stripe Dashboard (add metadata `plan=pro` / `plan=team`):
     - Set `STRIPE_PRO_URL` and `STRIPE_TEAM_URL`
   - Point a Stripe webhook to:
     `https://slopguard-fawn.vercel.app/api/webhooks/stripe`
     Events: `checkout.session.completed`, `invoice.paid`
   - Set `STRIPE_WEBHOOK_SECRET` in Vercel.

4. **Important Persistence Note for Production Scale:**
   - On Vercel serverless, `/tmp/slopguard_billing.db` is ephemeral per instance. Before scaling past your first handful of paying customers, set `SLOPGUARD_BILLING_DB` on a persistent host (Render/Railway/Fly.io volume) or swap `BillingStore` to Turso/Postgres/Supabase for durable shared keys & quotas across cold starts.

5. **Issue a Customer Key Manually (Anytime):**
   ```powershell
   Invoke-RestMethod -Method Post -Uri "https://slopguard-fawn.vercel.app/api/billing/keys" `
     -Headers @{ "X-Admin-Secret" = "<YOUR_ADMIN_SECRET>" } `
     -ContentType "application/json" `
     -Body '{"email":"customer@example.com","plan":"pro"}'
   ```

## First 10 Customers Playbook
1. Post a short technical write-up + demo GIF on **Hacker News (`Show HN`)**, **r/Python**, **r/AppSec**, and **X/LinkedIn**:
   - Lead with the problem (*AI coding agents hallucinate packages → slopsquatting before CVEs exist*).
   - Link your **6 live open-source PRs** (`golang/tools`, `huggingface/transformers`, `microsoft/pyright`, `grafana/otel-profiling-go`, `opentofu/opentofu`, `corvus`) for instant engineering credibility.
2. Give **Pro free for 30 days** to 5 indie devs / DevOps teams in exchange for feedback & testimonials.
3. Convert CI/MCP power users hitting the `25/day` free limit (`429`) straight to `₹799/mo` / `$9/mo`!
