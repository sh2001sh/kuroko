#!/usr/bin/env node
// Minimal kuroko-exec-v1 plugin (works identically in Python, Go, Rust, Bash, etc.)
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));

const token = req.secrets?.SAMPLE_TOKEN ?? '';

if (req.action === 'status') {
  process.stdout.write(
    JSON.stringify({
      ok: true,
      text: `sample-exec status OK (env=${req.params?.env ?? 'default'}, secret_len=${token.length})`,
      data: { env: req.params?.env ?? 'default', secretLength: token.length },
    }) + '\n',
  );
  process.exit(0);
}

if (req.action === 'trigger') {
  process.stdout.write(
    JSON.stringify({
      ok: true,
      text: `Triggered "${req.params?.target}" using Vault-injected token (len=${token.length})`,
    }) + '\n',
  );
  process.exit(0);
}

process.stdout.write(JSON.stringify({ ok: false, error: `Unknown action: ${req.action}` }) + '\n');
process.exit(1);
