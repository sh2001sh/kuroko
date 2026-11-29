# Vercel Dashboard — Scoped Access Token Recipe

- **Console URL**: `https://vercel.com/account/tokens`
- **Auth**: GitHub / GitLab / Bitbucket / Email Magic Link (use `kuroko act mail-open-link --from vercel.com` for blind magic-link sign-in).

## Steps to create a Vercel Token
1. Open `https://vercel.com/account/tokens` and run `kuroko browser snapshot`.
2. Fill `"Token Name"`, select `"Scope"` (specific team/hobby scope) and `"Expiration"` (e.g. 30 days).
3. Click `"Create"` (`--snap <id> --expect "Create"`).
4. Vercel shows the generated token once behind a `"Copy"` button.
5. Capture blindly into Vault:
   - `kuroko act vault-capture --click-copy <@ref> --as VERCEL_TOKEN --snap <id>`
6. Verify with `kuroko run --with VERCEL_TOKEN -- npx vercel whoami`.
