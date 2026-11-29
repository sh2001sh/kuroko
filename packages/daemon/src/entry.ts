#!/usr/bin/env node
import { getKurokoPaths } from '@kuroko/core';
import { KurokoDaemonServer } from './daemon-server.js';

const paths = getKurokoPaths();
const daemon = new KurokoDaemonServer(paths);

const shutdown = async () => {
  await daemon.stop();
  process.exit(0);
};

process.on('SIGINT', () => {
  void shutdown();
});
process.on('SIGTERM', () => {
  void shutdown();
});

daemon.start().catch((err) => {
  process.stderr.write(`kuroko-daemon failed to start: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
