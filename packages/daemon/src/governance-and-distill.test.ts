import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ensureKurokoDirs, getKurokoPaths } from '@kuroko/core';
import { ConnectorRegistry } from '@kuroko/connectors';
import { ApprovalQueue } from './approval-queue.js';
import {
  DistillStore,
  instantiateMacroSteps,
  parameterizeRestPath,
  synthesizeYamlApiDraft,
} from './distiller.js';
import { resolveDesiredEngine } from './engines/index.js';
import {
  planContainsWriteStep,
  summarizeExecPlanForApproval,
  validateExecPlan,
} from './plan-types.js';

describe('@kuroko/daemon v1.0 governance, distiller, engine routing & plan validation', () => {
  it('handles ApprovalQueue approve, deny, timeout auto-expiry, history & live subscribers', async () => {
    const queue = new ApprovalQueue();
    const events: string[] = [];
    const unsubscribe = queue.subscribe((event, req) => {
      events.push(`${event}:${req.id}:${req.status}`);
    });

    // 1. Approve flow
    const req1 = queue.create({
      agentId: 'claude-writer',
      accountId: 'github',
      action: 'exec.plan',
      target: 'github',
      summary: 'Create repo',
      timeoutMs: 5_000,
    });
    assert.equal(queue.list().pending.length, 1);
    const wait1 = queue.waitForDecision(req1.id);
    queue.approve(req1.id, 'human-ui');
    const dec1 = await wait1;
    assert.equal(dec1.status, 'approved');
    assert.equal(dec1.decidedBy, 'human-ui');

    // 2. Deny flow
    const req2 = queue.create({
      agentId: 'codex-bot',
      accountId: 'cloudflare',
      action: 'act.connectorExec',
      target: 'cloudflare',
      summary: 'Delete DNS record',
      timeoutMs: 5_000,
    });
    const wait2 = queue.waitForDecision(req2.id);
    queue.deny(req2.id, 'Too risky right now', 'human-cli');
    const dec2 = await wait2;
    assert.equal(dec2.status, 'denied');
    assert.equal(dec2.reason, 'Too risky right now');

    // 3. Timeout auto-expiry flow
    const req3 = queue.create({
      agentId: 'auto-bot',
      action: 'webmcp.call',
      target: 'site',
      summary: 'Short timeout test',
      timeoutMs: 80,
    });
    const dec3 = await queue.waitForDecision(req3.id);
    assert.equal(dec3.status, 'expired');

    const snapshot = queue.list(true);
    assert.equal(snapshot.pending.length, 0);
    assert.equal(snapshot.recent.length, 3);
    assert.ok(events.some((e) => e.startsWith('created:')));
    assert.ok(events.some((e) => e.includes(':approved')));
    assert.ok(events.some((e) => e.includes(':denied')));
    assert.ok(events.some((e) => e.includes(':expired')));

    unsubscribe();
    queue.clearAll();
  });

  it('parameterizes REST paths, strips all plaintext secrets in distilled YAML drafts, approves into ConnectorRegistry, and instantiates Macros', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-distill-test-'));
    try {
      const paths = getKurokoPaths(tmp);
      ensureKurokoDirs(paths);

      // Path parameterization
      const p1 = parameterizeRestPath('/api/v1/repos/48291/deployments/550e8400-e29b-41d4-a716-446655440000');
      assert.equal(p1.template, '/api/v1/repos/{id}/deployments/{id_2}');
      assert.deepEqual(p1.pathParams, ['id', 'id_2']);

      // Distill YAML draft from schema-only exchanges -> zero-plaintext!
      const synth = synthesizeYamlApiDraft({
        name: 'acme-billing',
        agentId: 'claude-dev',
        exchanges: [
          {
            method: 'GET',
            url: 'https://api.acme.dev/v1/invoices/1042?status=open',
            origin: 'https://api.acme.dev',
            pathname: '/v1/invoices/1042',
            queryKeys: ['status'],
            requestBodyKeys: [],
            authStyle: 'bearer',
            status: 200,
            mimeType: 'application/json',
            ts: new Date().toISOString(),
          },
          {
            method: 'POST',
            url: 'https://api.acme.dev/v1/invoices',
            origin: 'https://api.acme.dev',
            pathname: '/v1/invoices',
            queryKeys: [],
            requestBodyKeys: ['customer_id', 'amount'],
            authStyle: 'bearer',
            status: 201,
            mimeType: 'application/json',
            ts: new Date().toISOString(),
          },
          // Cross-origin request MUST be excluded from primary origin draft!
          {
            method: 'POST',
            url: 'https://analytics.thirdparty.example/track',
            origin: 'https://analytics.thirdparty.example',
            pathname: '/track',
            queryKeys: [],
            requestBodyKeys: ['event'],
            authStyle: 'none',
            status: 200,
            mimeType: 'application/json',
            ts: new Date().toISOString(),
          },
        ],
      });

      assert.equal(synth.origin, 'https://api.acme.dev');
      assert.equal(synth.actionCount, 2);
      assert.ok(!synth.yamlText.includes('analytics.thirdparty.example'), 'Third-party origin leaked!');
      assert.ok(synth.yamlText.includes('ACME_BILLING_API_KEY'));
      assert.ok(synth.yamlText.includes('/v1/invoices/{id}'));

      // DistillStore save -> read -> approve -> ConnectorRegistry loads it immediately!
      const store = new DistillStore(paths);
      const draft = store.saveApiDraft({
        name: 'acme-billing',
        yamlText: synth.yamlText,
        origin: synth.origin,
        actionCount: synth.actionCount,
        agentId: 'claude-dev',
      });
      assert.equal(store.listDrafts().length, 1);
      const read = store.readDraft(draft.name);
      assert.ok(read.content.includes('base_url: https://api.acme.dev'));

      const registry = new ConnectorRegistry(paths);
      const approved = store.approveApiDraft(draft.name, registry);
      assert.equal(approved.connectorName, 'acme-billing');
      assert.equal(store.listDrafts().length, 0);
      const spec = registry.spec('acme-billing');
      assert.ok(spec, 'Approved YAML draft was not loaded by ConnectorRegistry');
      assert.equal(spec.actions.length, 2);

      // Macro save, variable substitution & delete
      const macro = store.saveMacro({
        name: 'deploy-site',
        summary: 'Deploy project',
        origin: 'https://dash.acme.dev',
        createdByAgent: 'claude-dev',
        variables: ['project'],
        steps: [
          { op: 'open', url: 'https://dash.acme.dev/projects/{{project}}' },
          { op: 'type', ref: '@e1', text: 'release-{{project}}' },
          { op: 'click', ref: '@e2', expect: 'Deploy' },
        ],
      });
      assert.equal(store.listMacros().length, 1);
      const instantiated = instantiateMacroSteps(macro.steps, { project: 'webapp' });
      assert.equal((instantiated[0] as Record<string, unknown>).url, 'https://dash.acme.dev/projects/webapp');
      assert.equal((instantiated[1] as Record<string, unknown>).text, 'release-webapp');
      assert.equal(store.deleteMacro('deploy-site'), true);
      assert.equal(store.listMacros().length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('routes dual-engine selection cleanly and validates ExecPlan steps and read/write classification', () => {
    // Engine routing rules
    assert.equal(
      resolveDesiredEngine({
        requested: 'auto',
        configEngine: 'auto',
        requiresAuth: false,
        lightpandaAvailable: true,
      }),
      'lightpanda',
    );
    assert.equal(
      resolveDesiredEngine({
        requested: 'auto',
        configEngine: 'auto',
        requiresAuth: true,
        lightpandaAvailable: true,
      }),
      'chromium',
    );
    assert.equal(
      resolveDesiredEngine({
        requested: 'auto',
        configEngine: 'auto',
        requiresAuth: false,
        lightpandaAvailable: false,
      }),
      'chromium',
    );
    assert.equal(
      resolveDesiredEngine({
        requested: 'lightpanda',
        configEngine: 'auto',
        requiresAuth: false,
        lightpandaAvailable: true,
      }),
      'lightpanda',
    );

    // Plan validation & read/write classification
    assert.throws(() => validateExecPlan([]), /non-empty/);
    assert.throws(() => validateExecPlan([{ op: 'eval_js', code: '1' }]), /Invalid op/);

    const readOnlyPlan = validateExecPlan([
      { op: 'open', url: 'https://example.com' },
      { op: 'scroll', direction: 'down', amount: 400 },
      { op: 'wait', ms: 100 },
      { op: 'read', format: 'markdown' },
    ]);
    assert.equal(planContainsWriteStep(readOnlyPlan), false);

    const writePlan = validateExecPlan([
      { op: 'fill_secret', ref: '@e1', site: 'example.com', field: 'password' },
      { op: 'click', ref: '@e2', expect: 'Login' },
    ]);
    assert.equal(planContainsWriteStep(writePlan), true);
    const summary = summarizeExecPlanForApproval(writePlan);
    assert.ok(summary.includes('fill_secret @e1'));
    assert.ok(summary.includes('click @e2 ("Login")'));

    // Read-only WebMCP step is treated as read-only when declared readOnly
    const webmcpRead = validateExecPlan([{ op: 'webmcp', tool: 'list_items', args: {} }]);
    assert.equal(planContainsWriteStep(webmcpRead, new Set(['list_items'])), false);
    assert.equal(planContainsWriteStep(webmcpRead, new Set()), true);
  });
});
