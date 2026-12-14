import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  AgentManager,
  getKurokoPaths,
  minPermission,
  normalizeAgentId,
  resolveEffectiveAccountPermission,
} from './index.js';

describe('@kuroko/core multi-agent identity & permission matrix', () => {
  it('issues hashed Agent Tokens, verifies constant-time auth, prevents spoofing, and enforces strict min-privilege matrix', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-agents-test-'));
    try {
      const paths = getKurokoPaths(tmp);
      const mgr = new AgentManager(paths);

      // Reserved & malformed IDs rejected
      assert.throws(() => normalizeAgentId('anonymous'));
      assert.throws(() => normalizeAgentId('default-local'));
      assert.throws(() => normalizeAgentId('!!!'));

      // Zero registered agents -> unauthenticated local caller runs as default-local (zero-friction)
      const localCaller = mgr.resolveCallerIdentity(undefined, false);
      assert.equal(localCaller.agentId, 'default-local');
      assert.equal(localCaller.isDefaultLocal, true);
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: localCaller,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'autonomous',
      );

      // When requireAgentToken=true with 0 agents -> anonymous -> paused on accounts
      const strictAnon = mgr.resolveCallerIdentity(undefined, true);
      assert.equal(strictAnon.isAnonymous, true);
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: strictAnon,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'paused',
      );

      // Create Agent A (read-only default) and Agent B (require-approval on github, autonomous on resend)
      const { record: recA, token: tokA } = mgr.create({
        id: 'research-bot',
        label: 'Research Agent',
        defaultPermission: 'read-only',
      });
      const { token: tokB } = mgr.create({
        id: 'deploy-bot',
        label: 'Deploy Agent',
        defaultPermission: 'paused',
        accountPermissions: { github: 'require-approval', resend: 'autonomous' },
      });

      assert.ok(tokA.startsWith('krk_ag_'));
      assert.equal(recA.id, 'research-bot');

      // Plaintext token MUST NEVER be stored on disk!
      const rawDisk = fs.readFileSync(paths.agentsFile, 'utf8');
      assert.ok(!rawDisk.includes(tokA), 'Agent A plaintext token leaked to agents.json!');
      assert.ok(!rawDisk.includes(tokB), 'Agent B plaintext token leaked to agents.json!');

      // Once >=1 agent is registered, unauthenticated caller automatically downgrades to anonymous!
      const anonAfterReg = mgr.resolveCallerIdentity(undefined, false);
      assert.equal(anonAfterReg.isAnonymous, true);
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: anonAfterReg,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'paused',
      );

      // Forged token fails with authError
      const forged = mgr.resolveCallerIdentity('krk_ag_forged_token_123456', false);
      assert.ok(Boolean(forged.authError));
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: forged,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'paused',
      );

      // Valid Token A -> read-only even on autonomous account
      const callerA = mgr.resolveCallerIdentity(tokA, false);
      assert.equal(callerA.agentId, 'research-bot');
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: callerA,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'read-only',
      );

      // Valid Token B -> min(account, matrix): require-approval on autonomous github; read-only if github is read-only; paused on ungranted stripe
      const callerB = mgr.resolveCallerIdentity(tokB, false);
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: callerB,
          account: { id: 'github', permission: 'autonomous' },
        }),
        'require-approval',
      );
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: callerB,
          account: { id: 'github', permission: 'read-only' },
        }),
        'read-only',
      );
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: callerB,
          account: { id: 'stripe', permission: 'autonomous' },
        }),
        'paused',
      );

      // Per-agent Kill-Switch pauses ONLY Agent B, leaving Agent A unaffected!
      mgr.setPaused('deploy-bot', true);
      const callerBPaused = mgr.resolveCallerIdentity(tokB, false);
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: callerBPaused,
          account: { id: 'resend', permission: 'autonomous' },
        }),
        'paused',
      );
      assert.equal(
        resolveEffectiveAccountPermission({
          globalPaused: false,
          caller: mgr.resolveCallerIdentity(tokA, false),
          account: { id: 'resend', permission: 'autonomous' },
        }),
        'read-only',
      );

      // Token rotation invalidates old token immediately
      const { token: tokB2 } = mgr.rotateToken('deploy-bot');
      assert.equal(mgr.authenticateToken(tokB), null);
      assert.equal(mgr.authenticateToken(tokB2)?.id, 'deploy-bot');

      // Matrix mutation & minPermission ordering
      assert.equal(minPermission('autonomous', 'require-approval'), 'require-approval');
      assert.equal(minPermission('require-approval', 'read-only'), 'read-only');
      assert.equal(minPermission('read-only', 'paused'), 'paused');

      mgr.setAccountPermission('research-bot', 'github', 'require-approval');
      assert.equal(mgr.get('research-bot')?.accountPermissions.github, 'require-approval');
      mgr.setAccountPermission('research-bot', 'github', null);
      assert.equal(mgr.get('research-bot')?.accountPermissions.github, undefined);

      // Revoke removes agent cleanly
      assert.equal(mgr.revoke('deploy-bot').deleted, true);
      assert.equal(mgr.authenticateToken(tokB2), null);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
