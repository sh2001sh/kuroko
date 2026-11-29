# OpenAI Platform — Scoped Project API Key Recipe

- **Console URL**: `https://platform.openai.com/api-keys`
- **Auth**: Google SSO / Microsoft SSO / Email + Password.

## Steps to create a Project API Key
1. Open `https://platform.openai.com/api-keys` and run `kuroko browser snapshot`.
2. Click `"Create new secret key"` (`--snap <id> --expect "Create new secret key"`).
3. Enter a descriptive name (e.g. `kuroko-dev`), choose the target Project and Restricted permissions if needed.
4. Click `"Create secret key"`.
5. OpenAI shows the `sk-proj-...` token once (automatically redacted as `[REDACTED_SECRET]` in snapshot).
6. Capture directly into Vault:
   - `kuroko act vault-capture --click-copy <@ref> --as OPENAI_API_KEY --snap <id>` (or `--from <@ref>` on the readonly textbox).
7. Verify with `kuroko run --with OPENAI_API_KEY -- <test-cmd>`.
