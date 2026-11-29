export interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
  passthrough: string[];
}

export function parseArgv(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let passthrough: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--') {
      passthrough = argv.slice(i + 1);
      break;
    }

    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags[key] = val;
        continue;
      }

      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        // Known boolean flags don't consume positional arguments
        if (isBooleanFlag(key)) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i++;
        }
      } else {
        flags[key] = true;
      }
      continue;
    }

    positional.push(arg);

    // For "kuroko run --with KEY <cmd> [--child-flag ...]", stop parsing kuroko flags
    // as soon as the child executable appears (handles PowerShell stripping "--").
    if (positional[0] === 'run' && positional.length === 2) {
      passthrough = argv.slice(i);
      positional.pop();
      break;
    }
  }

  return { positional, flags, passthrough };
}

function isBooleanFlag(name: string): boolean {
  return (
    name === 'json' ||
    name === 'help' ||
    name === 'version' ||
    name === 'create-if-missing' ||
    name === 'no-clear' ||
    name === 'clear' ||
    name === 'all' ||
    name === 'no-tls' ||
    name === 'no-open' ||
    name === 'open' ||
    name === 'client-secret-stdin' ||
    name === 'full-page' ||
    name === 'dry-run' ||
    name === 'use-managed' ||
    name === 'login' ||
    name === 'yolo' ||
    name === 'keep' ||
    name === 'errors-only' ||
    name === 'no-bypass-policy'
  );
}

export function getStringFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const val = flags[name];
  return typeof val === 'string' ? val : undefined;
}

export function getNumberFlag(flags: Record<string, string | boolean>, name: string): number | undefined {
  const val = flags[name];
  if (typeof val !== 'string') return undefined;
  const num = Number(val);
  return Number.isFinite(num) ? num : undefined;
}

export function getBoolFlag(flags: Record<string, string | boolean>, name: string): boolean {
  return flags[name] === true || flags[name] === 'true';
}
