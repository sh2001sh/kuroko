# Cloudflare Dashboard — API Token Recipe

- **Console URL**: `https://dash.cloudflare.com/profile/api-tokens`
- **Auth**: Email + Password, Google SSO, or Apple SSO. (Often triggers Cloudflare Turnstile -> wait for `HUMAN_ACTION_REQUIRED` handoff.)

## Steps to create a least-privilege API Token
1. Open `https://dash.cloudflare.com/profile/api-tokens` and run `kuroko browser snapshot`.
2. Click `"Create Token"` (`kuroko act browser-click <@ref> --snap <id> --expect "Create Token"`).
3. Choose a scoped template (e.g. `"Edit Cloudflare Workers"` or `"Create Custom Token"`) — avoid Global API Key.
4. Set Account/Zone resources and optional TTL, click `"Continue to summary"` -> `"Create Token"`.
5. Cloudflare displays the token once (redacted as `[REDACTED_SECRET]`).
6. Blind-capture directly into Vault:
   - `kuroko act vault-capture --click-copy <@ref> --as CLOUDFLARE_API_TOKEN --snap <id>`
7. Verify with `kuroko run --with CLOUDFLARE_API_TOKEN -- npx wrangler whoami`.
