# Stripe Dashboard — Restricted Test API Key Recipe

- **Console URL**: `https://dashboard.stripe.com/test/apikeys`
- **Auth**: Email + Password + 2FA (handle via `HUMAN_ACTION_REQUIRED` -> `kuroko browser focus` or `watch`).

## Steps to create a Restricted Test Key
1. Open `https://dashboard.stripe.com/test/apikeys` (always prefer `/test/` mode for development).
2. Run `kuroko browser snapshot` and click `"Create restricted key"`.
3. Name the key (e.g. `kuroko-local-dev`) and grant minimum required scopes (`Read` / `Write` per resource).
4. Submit `"Create key"`. If Stripe prompts for 2FA re-verification, pause for human handoff.
5. Stripe renders the key masked behind a click-to-copy control (`rk_test_...`).
6. Blind-capture via memory clipboard hook:
   - `kuroko act vault-capture --click-copy <@ref> --as STRIPE_SECRET_KEY --snap <id>`
7. Test with `kuroko run --with STRIPE_SECRET_KEY -- <test-cmd>`.
