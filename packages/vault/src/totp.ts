import { createHmac } from 'node:crypto';

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

export interface TotpSpec {
  secret: string; // normalized Base32 (uppercase, no padding/spaces)
  digits: number;
  period: number;
  algorithm: TotpAlgorithm;
  issuer?: string;
  label?: string;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  if (!cleaned) {
    throw new Error('Empty Base32 TOTP secret.');
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i]!;
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character "${ch}" in TOTP secret.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }

  if (bytes.length < 4) {
    throw new Error('TOTP secret is too short after Base32 decoding.');
  }
  return Buffer.from(bytes);
}

/**
 * Accepts either a raw Base32 secret ("JBSWY3DPEHPK3PXP") or an otpauth://totp/... URI.
 */
export function parseTotpInput(raw: string): TotpSpec {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('TOTP secret or otpauth:// URI cannot be empty.');
  }

  if (/^otpauth:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    if (parsed.hostname.toLowerCase() !== 'totp') {
      throw new Error(`Only otpauth://totp/ URIs are supported (got "${parsed.hostname}").`);
    }
    const secretParam = parsed.searchParams.get('secret') ?? '';
    decodeBase32(secretParam); // validate

    const algRaw = (parsed.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
    const algorithm: TotpAlgorithm =
      algRaw === 'SHA256' || algRaw === 'SHA512' ? algRaw : 'SHA1';
    const digitsNum = Number(parsed.searchParams.get('digits') ?? '6');
    const digits = digitsNum === 8 ? 8 : 6;
    const periodNum = Number(parsed.searchParams.get('period') ?? '30');
    const period = Number.isFinite(periodNum) && periodNum >= 5 && periodNum <= 300 ? Math.round(periodNum) : 30;
    const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, '')) || undefined;
    const issuer = parsed.searchParams.get('issuer') || undefined;

    return {
      secret: secretParam.toUpperCase().replace(/[\s=-]+/g, ''),
      digits,
      period,
      algorithm,
      issuer,
      label,
    };
  }

  // Also allow JSON serialized TotpSpec stored in vault
  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed) as Partial<TotpSpec>;
    if (!obj.secret) throw new Error('Stored TOTP JSON missing secret field.');
    decodeBase32(obj.secret);
    return {
      secret: obj.secret.toUpperCase().replace(/[\s=-]+/g, ''),
      digits: obj.digits === 8 ? 8 : 6,
      period: typeof obj.period === 'number' && obj.period >= 5 ? obj.period : 30,
      algorithm: obj.algorithm === 'SHA256' || obj.algorithm === 'SHA512' ? obj.algorithm : 'SHA1',
      issuer: obj.issuer,
      label: obj.label,
    };
  }

  // Raw Base32 string
  decodeBase32(trimmed);
  return {
    secret: trimmed.toUpperCase().replace(/[\s=-]+/g, ''),
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
  };
}

export function generateTotpCode(
  input: string | TotpSpec,
  nowMs: number = Date.now(),
): { code: string; remainingSeconds: number; period: number; digits: number } {
  const spec = typeof input === 'string' ? parseTotpInput(input) : input;
  const key = decodeBase32(spec.secret);
  const epochSec = Math.floor(nowMs / 1000);
  const counter = BigInt(Math.floor(epochSec / spec.period));

  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);

  const nodeAlg =
    spec.algorithm === 'SHA256' ? 'sha256' : spec.algorithm === 'SHA512' ? 'sha512' : 'sha1';
  const digest = createHmac(nodeAlg, key).update(counterBuf).digest();

  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);

  const mod = 10 ** spec.digits;
  const code = String(binary % mod).padStart(spec.digits, '0');
  const remainingSeconds = spec.period - (epochSec % spec.period);

  return { code, remainingSeconds, period: spec.period, digits: spec.digits };
}
