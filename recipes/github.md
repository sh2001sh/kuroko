# GitHub — Fine-Grained Personal Access Token Recipe

- **Note**: By default `~/.kuroko/policy.yaml` blocks `github.com/settings/tokens` as a high-security safety guardrail. Only remove or narrow that rule intentionally if you explicitly want Agent-assisted token setup.
- **Console URL**: `https://github.com/settings/personal-access-tokens/new`

## Steps
1. Ensure user has explicitly permitted the path in `policy.yaml` and authenticated with 2FA/Passkey in the isolated profile.
2. Fill Token Name, Expiration (prefer 7–30 days), and select **"Only select repositories"**.
3. Grant minimum Repository Permissions needed (e.g. `Contents: Read`, `Issues: Read/Write`).
4. Click `"Generate token"`.
5. Capture `github_pat_...` blindly:
   - `kuroko act vault-capture --click-copy <@ref> --as GITHUB_TOKEN --snap <id>`
6. Use via `kuroko run --with GITHUB_TOKEN -- <cmd>` or a declarative YAML API proxy.
