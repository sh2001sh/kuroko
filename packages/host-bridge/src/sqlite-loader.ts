import type { DatabaseSync } from 'node:sqlite';

type SqliteModule = {
  DatabaseSync: typeof DatabaseSync;
};

let cachedSqlite: SqliteModule | null = null;

/**
 * Loads Node 22+ built-in `node:sqlite` while suppressing its noisy ExperimentalWarning
 * so CLI stdout/stderr stays clean for Coding Harnesses.
 */
export async function loadNodeSqlite(): Promise<SqliteModule> {
  if (cachedSqlite) return cachedSqlite;

  const originalEmitWarning = process.emitWarning.bind(process);
  const filteredEmitWarning: typeof process.emitWarning = ((
    warning: string | Error,
    ...args: unknown[]
  ) => {
    const message = typeof warning === 'string' ? warning : warning.message;
    if (message.includes('SQLite is an experimental feature')) {
      return;
    }
    return (originalEmitWarning as (...a: unknown[]) => void)(warning, ...args);
  }) as typeof process.emitWarning;

  process.emitWarning = filteredEmitWarning;
  try {
    cachedSqlite = (await import('node:sqlite')) as unknown as SqliteModule;
    return cachedSqlite;
  } finally {
    process.emitWarning = originalEmitWarning;
  }
}
