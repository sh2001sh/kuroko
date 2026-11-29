# kuroko Session Handoff (Companion Chrome Extension)

Optional Manifest V3 extension to hand off a **single logged-in site** from your daily Chrome/Edge/Brave browser into an isolated local `kuroko` profile — without touching your main `User Data` folder or decrypting OS cookies.

## Security Properties

- **Least-privilege permissions**: uses `activeTab`, `cookies`, `scripting`, and `optional_host_permissions`. No blanket `<all_urls>` access at install time; Chrome asks permission strictly for the single active site on click.
- **Single-use local pairing**: connects only to an ephemeral `127.0.0.1:<random_port>` listener opened by `kuroko browser handoff` using a 256-bit one-time token that closes immediately after import.
- **Daemon-side policy & domain fencing**: `kuroko-daemon` validates the site against `~/.kuroko/policy.yaml` (blocking banking/vault/security domains) and rejects any cookie whose domain does not belong to the active tab host.

## Load Unpacked

1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select this `extensions/session-handoff` folder.
3. In your terminal, run:
   ```bash
   kuroko browser handoff
   ```
4. On the logged-in tab you want `kuroko` to use, click the extension icon, paste the one-time pairing code, and click **Handoff This Site to kuroko**.
