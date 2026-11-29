# Resend Console — API Key Recipe

- **Console URL**: `https://resend.com/api-keys`
- **Auth**: Supports Google SSO or Email + Password.

## Steps to create a test API Key
1. Open `https://resend.com/api-keys` and run `kuroko browser snapshot`.
2. Click the `"Create API Key"` button using `kuroko act browser-click <@ref> --snap <id> --expect "Create API Key"`.
3. Fill the key name textbox (`kuroko act browser-type <@ref> "kuroko-test-key"`).
4. Choose sending permission if prompted (`kuroko act browser-select <@ref> "Sending access"`).
5. Submit (`"Add"` / `"Create"`).
6. Resend displays the generated `re_...` token once (masked or redacted in snapshot as `[REDACTED_SECRET]`).
7. Blind-capture directly into Vault:
   - If plaintext textbox is rendered: `kuroko act vault-capture --from <@ref> --as RESEND_API_KEY --snap <id>`
   - If behind a Copy button: `kuroko act vault-capture --click-copy <@ref> --as RESEND_API_KEY --snap <id>`
8. Verify with `kuroko run --with RESEND_API_KEY -- <test-command>`.
