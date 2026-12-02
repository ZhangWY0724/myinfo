const COOKIE_NAME = '__totp_session';
const SESSION_TTL_SEC = 12 * 60 * 60; // 12 小时
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_MS = 5 * 60 * 1000; // 连续错误 5 次锁定 5 分钟
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HASH_MAP = new Map([
  ['SHA1', 'SHA-1'],
  ['SHA-1', 'SHA-1'],
  ['SHA256', 'SHA-256'],
  ['SHA-256', 'SHA-256'],
  ['SHA512', 'SHA-512'],
  ['SHA-512', 'SHA-512'],
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const loginAttempts = new Map();

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Pragma': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const binary = atob(normalized + '='.repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function verifyPassword(inputPassword, expectedPassword) {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', textEncoder.encode(String(inputPassword))),
    crypto.subtle.digest('SHA-256', textEncoder.encode(String(expectedPassword))),
  ]);
  return timingSafeEqual(new Uint8Array(hashA), new Uint8Array(hashB));
}

async function importSessionKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function createSessionToken(sessionSecret) {
  const nonceBytes = new Uint8Array(12);
  crypto.getRandomValues(nonceBytes);
  const payload = {
    exp: Date.now() + SESSION_TTL_SEC * 1000,
    n: toBase64Url(nonceBytes),
  };
  const payloadPart = toBase64Url(textEncoder.encode(JSON.stringify(payload)));
  const key = await importSessionKey(sessionSecret);
  const sigBuf = await crypto.subtle.sign('HMAC', key, textEncoder.encode(payloadPart));
  const sigPart = toBase64Url(new Uint8Array(sigBuf));
  return `${payloadPart}.${sigPart}`;
}

async function verifySessionToken(token, sessionSecret) {
  if (!token || typeof token !== 'string') return false;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== token.lastIndexOf('.')) return false;

  const payloadPart = token.slice(0, dotIdx);
  const sigPart = token.slice(dotIdx + 1);
  if (!payloadPart || !sigPart) return false;

  try {
    const key = await importSessionKey(sessionSecret);
    const sigBytes = fromBase64Url(sigPart);
    const valid = await crypto.subtle.verify('HMAC', key, sigBytes, textEncoder.encode(payloadPart));
    if (!valid) return false;

    const payload = JSON.parse(textDecoder.decode(fromBase64Url(payloadPart)));
    return typeof payload?.exp === 'number' && payload.exp > Date.now();
  } catch {
    return false;
  }
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim();
    if (k === name) {
      return part.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

function buildSessionCookie(value, requestUrl, maxAge) {
  const isHttps = requestUrl.protocol === 'https:';
  const parts = [
    `${COOKIE_NAME}=${value}`,
    'Path=/2fa/api',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function getClientIp(request) {
  return (
    request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown'
  );
}

function checkRateLimit(ip) {
  const now = Date.now();
  if (loginAttempts.size > 500) {
    for (const [k, v] of loginAttempts) {
      if (v.resetAt <= now) loginAttempts.delete(k);
    }
  }
  const record = loginAttempts.get(ip);
  if (!record) return { blocked: false, retryAfterSec: 0 };
  if (record.resetAt <= now) {
    loginAttempts.delete(ip);
    return { blocked: false, retryAfterSec: 0 };
  }
  if (record.count >= MAX_LOGIN_ATTEMPTS) {
    return { blocked: true, retryAfterSec: Math.ceil((record.resetAt - now) / 1000) };
  }
  return { blocked: false, retryAfterSec: 0 };
}

function recordLoginFailure(ip) {
  const now = Date.now();
  const record = loginAttempts.get(ip);
  if (!record || record.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + LOCKOUT_MS });
  } else {
    record.count += 1;
    record.resetAt = now + LOCKOUT_MS;
  }
}

function decodeBase32(raw) {
  const normalized = String(raw || '').replace(/[\s-]/g, '').toUpperCase();
  const match = /^([A-Z2-7]+)(=*)$/.exec(normalized);
  if (!match) {
    throw new Error('无效的 Base32 密钥');
  }

  const body = match[1];
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of body) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }
  return new Uint8Array(bytes);
}

async function generateTotp(secretBytes, counter, digits = 6, hash = 'SHA-1') {
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash },
    false,
    ['sign']
  );
  const message = new DataView(new ArrayBuffer(8));
  message.setBigUint64(0, BigInt(counter));
  const signature = new DataView(await crypto.subtle.sign('HMAC', key, message));
  const offset = signature.getUint8(signature.byteLength - 1) & 15;
  const number = signature.getUint32(offset) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, '0');
}

function parseTotpSecrets(rawJson) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('TOTP_SECRETS 不是有效的 JSON 数组');
  }
  if (!Array.isArray(parsed)) {
    throw new Error('TOTP_SECRETS 必须是 JSON 数组');
  }
  return parsed;
}

async function handleLogin(request, env, url) {
  if (!env.TOTP_PASSWORD || !env.SESSION_SECRET) {
    return jsonResponse({ error: '服务端尚未配置 TOTP_PASSWORD 或 SESSION_SECRET 机密变量。' }, 503);
  }

  const ip = getClientIp(request);
  const limit = checkRateLimit(ip);
  if (limit.blocked) {
    return jsonResponse(
      { error: `尝试次数过多，请 ${limit.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(limit.retryAfterSec) }
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: '请求格式错误。' }, 400);
  }

  const password = typeof body?.password === 'string' ? body.password : '';
  if (!password) {
    return jsonResponse({ error: '请输入访问密码。' }, 400);
  }

  const ok = await verifyPassword(password, env.TOTP_PASSWORD);
  if (!ok) {
    recordLoginFailure(ip);
    return jsonResponse({ error: '密码不正确。' }, 401);
  }

  loginAttempts.delete(ip);
  const token = await createSessionToken(env.SESSION_SECRET);
  return jsonResponse(
    { ok: true, expiresIn: SESSION_TTL_SEC },
    200,
    { 'Set-Cookie': buildSessionCookie(token, url, SESSION_TTL_SEC) }
  );
}

async function handleCodes(request, env) {
  if (!env.SESSION_SECRET || !env.TOTP_SECRETS) {
    return jsonResponse({ error: '服务端尚未配置 SESSION_SECRET 或 TOTP_SECRETS 机密变量。' }, 503);
  }

  const token = getCookie(request, COOKIE_NAME);
  const valid = await verifySessionToken(token, env.SESSION_SECRET);
  if (!valid) {
    return jsonResponse({ error: '未登录或会话已过期。' }, 401);
  }

  let entries;
  try {
    entries = parseTotpSecrets(env.TOTP_SECRETS);
  } catch (err) {
    return jsonResponse({ error: err.message }, 500);
  }

  const nowMs = Date.now();
  const nowSec = nowMs / 1000;

  const items = await Promise.all(
    entries.map(async (entry, idx) => {
      const name = String(entry?.name || `令牌 ${idx + 1}`).trim();
      const account = String(entry?.account || '').trim();
      const digits = [6, 8].includes(Number(entry?.digits)) ? Number(entry.digits) : 6;
      const period = Number.isSafeInteger(Number(entry?.period)) && Number(entry.period) > 0
        ? Number(entry.period)
        : 30;
      const hash = HASH_MAP.get(String(entry?.algorithm || 'SHA-1').toUpperCase()) || 'SHA-1';
      const step = Math.floor(nowSec / period);
      const remainingMs = Math.max(0, Math.round((period - (nowSec % period)) * 1000));

      try {
        const secretBytes = decodeBase32(entry?.secret);
        const [code, nextCode] = await Promise.all([
          generateTotp(secretBytes, step, digits, hash),
          generateTotp(secretBytes, step + 1, digits, hash),
        ]);
        return { name, account, code, nextCode, digits, period, remainingMs };
      } catch {
        return { name, account, code: null, nextCode: null, digits, period, remainingMs, error: '密钥格式无效' };
      }
    })
  );

  return jsonResponse({
    serverTime: nowMs,
    items,
  });
}

function handleLogout(url) {
  return jsonResponse(
    { ok: true },
    200,
    { 'Set-Cookie': buildSessionCookie('', url, 0) }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/2fa/api/login' && request.method === 'POST') {
      return handleLogin(request, env, url);
    }
    if (url.pathname === '/2fa/api/codes' && request.method === 'GET') {
      return handleCodes(request, env);
    }
    if (url.pathname === '/2fa/api/logout' && request.method === 'POST') {
      return handleLogout(url);
    }
    if (url.pathname.startsWith('/2fa/api/')) {
      return jsonResponse({ error: 'Not Found' }, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
