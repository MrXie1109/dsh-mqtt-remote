// DSH MQTT Remote — browser protocol v1 (WebCrypto). Mirrors docs/PROTOCOL.md.
// No plaintext password is stored; only the PBKDF2 hash/salt are persisted.
export const PROTOCOL_VERSION = 1;
export const ITERATIONS = 600000;
export const MAX_TS_SKEW_MS = 15 * 60 * 1000;
export const IMAGE_MIME_TYPES = Object.freeze(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
export const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
export const IMAGE_CHUNK_BYTES = 12 * 1024;
export const MAX_IMAGE_CHUNKS = Math.ceil(MAX_IMAGE_BYTES / IMAGE_CHUNK_BYTES);
export const MAX_IMAGE_CHUNK_BASE64 = Math.ceil(IMAGE_CHUNK_BYTES / 3) * 4;
export const MAX_IMAGE_NAME = 120;
export const MAX_IMAGE_CAPTION = 1000;
export const IMAGE_TRANSFER_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
export const SUMMARY_REASONS = new Set(['completed', 'aborted', 'error', 'blocked', 'max-tokens', 'interrupted', 'forked', 'unknown']);
export const ACCOUNT_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$/;
const enc = new TextEncoder();
const dec = new TextDecoder();

/** Detect an allowed raster image type from its bytes (never from a filename). */
export function detectImageMime(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47
    && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length >= 6 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38
    && (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61) return 'image/gif';
  if (b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46
    && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return null;
}

export function validateAccount(account) {
  return typeof account === 'string' && ACCOUNT_RE.test(account)
    ? { ok: true }
    : { ok: false, error: '账号需为 3–64 位，以字母或数字开头，只能包含字母、数字、点、下划线和连字符。' };
}
export function validatePassword(password) {
  if (typeof password !== 'string') return { ok: false, error: '密码必须是文本。' };
  if (password.length < 16 || password.length > 128) return { ok: false, error: '密码长度必须为 16–128 个字符。' };
  let upper = false, lower = false, digit = false, special = false;
  for (let i = 0; i < password.length; i++) {
    const c = password.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return { ok: false, error: '密码只能包含可打印的非空格 ASCII 字符（不能含空格、中文或控制字符）。' };
    if (c >= 65 && c <= 90) upper = true;
    else if (c >= 97 && c <= 122) lower = true;
    else if (c >= 48 && c <= 57) digit = true;
    else special = true;
  }
  const missing = [];
  if (!upper) missing.push('大写字母');
  if (!lower) missing.push('小写字母');
  if (!digit) missing.push('数字');
  if (!special) missing.push('特殊符号');
  return missing.length ? { ok: false, error: '密码还必须包含：' + missing.join('、') + '。' } : { ok: true };
}
export function validateBrokerUrl(raw) {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 500) return { ok: false, error: 'WebSocket Broker 地址不能为空。' };
  let u;
  try { u = new URL(raw.trim()); } catch { return { ok: false, error: '地址格式无效，示例：wss://broker.emqx.io:8084/mqtt' }; }
  if (u.protocol !== 'wss:' && u.protocol !== 'ws:') return { ok: false, error: '网页版需要 WebSocket 地址，仅支持 wss://（推荐）或 ws://。' };
  if (!u.hostname || u.username || u.password || u.hash || u.search) return { ok: false, error: '地址只能包含协议、主机、端口和路径，不能带内嵌账号密码、查询串或锚点。' };
  return { ok: true, value: u.href, insecure: u.protocol === 'ws:' };
}

export function bytesToB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
export function b64ToBytes(text) {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
export function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}
export async function deriveSalt(account) {
  return (await sha256(enc.encode('dshmqtt/v1/salt:' + account))).slice(0, 16);
}
export async function deriveHash(account, password) {
  const salt = await deriveSalt(account);
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' }, key, 256);
  return { salt, hash: new Uint8Array(bits), iterations: ITERATIONS };
}
async function hkdf(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, key, length * 8));
}
export async function deriveChannelFromHash(hash, salt) {
  if (hash.length !== 32 || salt.length !== 16) throw new Error('invalid stored hash/salt');
  const encKeyBytes = await hkdf(hash, salt, 'dshmqtt/v1/enc', 32);
  const channelBytes = await hkdf(hash, salt, 'dshmqtt/v1/channel', 16);
  const channelId = bytesToHex(channelBytes);
  const encKey = await crypto.subtle.importKey('raw', encKeyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  return {
    encKey, encKeyBytes, channelId,
    topicUp: `dshmqtt/v1/${channelId}/up`, topicDown: `dshmqtt/v1/${channelId}/down`,
  };
}
function aadFor(direction, channelId) { return enc.encode(`dshmqtt/v1|${direction}|${channelId}`); }
export async function encryptFrame(material, direction, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadFor(direction, material.channelId), tagLength: 128 }, material.encKey, enc.encode(JSON.stringify(payload))));
  return JSON.stringify({ v: 1, alg: 'A256GCM', iv: bytesToB64(iv), ct: bytesToB64(ct) });
}
export async function decryptFrame(material, direction, raw) {
  try {
    if (typeof raw !== 'string' || raw.length === 0 || raw.length > 32768) return { ok: false, reason: 'frame-size' };
    let env;
    try { env = JSON.parse(raw); } catch { return { ok: false, reason: 'json' }; }
    if (!env || typeof env !== 'object' || Array.isArray(env) || env.v !== 1 || env.alg !== 'A256GCM' || typeof env.iv !== 'string' || typeof env.ct !== 'string') return { ok: false, reason: 'envelope' };
    const iv = b64ToBytes(env.iv), ct = b64ToBytes(env.ct);
    if (iv.length !== 12 || ct.length < 16) return { ok: false, reason: 'sizes' };
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadFor(direction, material.channelId), tagLength: 128 }, material.encKey, ct));
    if (pt.length === 0 || pt.length > 24576) return { ok: false, reason: 'plaintext-size' };
    let msg;
    try { msg = JSON.parse(dec.decode(pt)); } catch { return { ok: false, reason: 'plaintext-json' }; }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return { ok: false, reason: 'plaintext-shape' };
    return { ok: true, msg };
  } catch { return { ok: false, reason: 'aead' }; }
}
const nonEmpty = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max;
const optStr = (v, max) => v === undefined || (typeof v === 'string' && v.length <= max);
const isInt = v => typeof v === 'number' && Number.isSafeInteger(v);
function validateImageMetaShape(msg) {
  if (typeof msg.transferId !== 'string' || !IMAGE_TRANSFER_ID_RE.test(msg.transferId)) return 'image-shape';
  if (!IMAGE_MIME_TYPES.includes(msg.mime)) return 'image-shape';
  if (!isInt(msg.bytes) || msg.bytes < 1 || msg.bytes > MAX_IMAGE_BYTES) return 'image-shape';
  if (!isInt(msg.chunkBytes) || msg.chunkBytes < 1 || msg.chunkBytes > IMAGE_CHUNK_BYTES) return 'image-shape';
  if (!isInt(msg.chunks) || msg.chunks < 1 || msg.chunks > MAX_IMAGE_CHUNKS) return 'image-shape';
  if (msg.chunks !== Math.ceil(msg.bytes / msg.chunkBytes)) return 'image-shape';
  if (typeof msg.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(msg.sha256)) return 'image-shape';
  if (!optStr(msg.name, MAX_IMAGE_NAME)) return 'image-shape';
  if (!optStr(msg.caption, MAX_IMAGE_CAPTION)) return 'image-shape';
  if (!optStr(msg.replyTo, 128)) return 'image-shape';
  return null;
}
function validateImageChunkShape(msg) {
  if (typeof msg.transferId !== 'string' || !IMAGE_TRANSFER_ID_RE.test(msg.transferId)) return 'image_chunk-shape';
  if (!isInt(msg.index) || msg.index < 0 || msg.index >= MAX_IMAGE_CHUNKS) return 'image_chunk-shape';
  if (!nonEmpty(msg.data, MAX_IMAGE_CHUNK_BASE64)) return 'image_chunk-shape';
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(msg.data)) return 'image_chunk-shape';
  return null;
}
export function validateTypeShape(msg, direction) {
  if (direction === 'up') {
    if (msg.type === 'hello') return typeof msg.nonce === 'string' && /^[0-9a-f]{32}$/.test(msg.nonce) ? null : 'hello-shape';
    if (msg.type === 'message') return nonEmpty(msg.text, 4000) && msg.text.trim().length > 0 ? null : 'message-shape';
    if (msg.type === 'command') return nonEmpty(msg.text, 500) && msg.text.trim().startsWith('/') ? null : 'command-shape';
    if (msg.type === 'image') return validateImageMetaShape(msg);
    if (msg.type === 'image_chunk') return validateImageChunkShape(msg);
    return 'type';
  }
  switch (msg.type) {
    case 'hello_ack': return typeof msg.echo === 'string' && /^[0-9a-f]{32}$/.test(msg.echo) && msg.online === true && optStr(msg.sessionId, 160) ? null : 'hello_ack-shape';
    case 'ack': return nonEmpty(msg.replyTo, 128) && (msg.kind === 'queued' || msg.kind === 'command') && optStr(msg.text, 500) ? null : 'ack-shape';
    case 'reply': return nonEmpty(msg.replyTo, 128) && isInt(msg.turn) && msg.turn >= 1 && nonEmpty(msg.text, 12000) ? null : 'reply-shape';
    case 'summary': return nonEmpty(msg.replyTo, 128) && isInt(msg.turn) && msg.turn >= 1 && SUMMARY_REASONS.has(msg.reason) && nonEmpty(msg.text, 2000) ? null : 'summary-shape';
    case 'proactive': return nonEmpty(msg.text, 4000) && (msg.kind === undefined || ['info', 'progress', 'question'].includes(msg.kind)) && optStr(msg.replyTo, 128) ? null : 'proactive-shape';
    case 'command_result': return nonEmpty(msg.replyTo, 128) && nonEmpty(msg.command, 500) && typeof msg.ok === 'boolean' && typeof msg.text === 'string' && msg.text.length <= 4000 ? null : 'command_result-shape';
    case 'error': return optStr(msg.replyTo, 128) && nonEmpty(msg.code, 64) && nonEmpty(msg.text, 2000) ? null : 'error-shape';
    case 'image': return validateImageMetaShape(msg);
    case 'image_chunk': return validateImageChunkShape(msg);
    default: return 'type';
  }
}
export function admitMessage(msg, { expectedFrom, account, seen, now = Date.now() }) {
  if (msg.v !== 1) return { ok: false, reason: 'version' };
  if (typeof msg.id !== 'string' || msg.id.length < 1 || msg.id.length > 128) return { ok: false, reason: 'id' };
  if (msg.account !== account) return { ok: false, reason: 'account' };
  if (msg.from !== expectedFrom) return { ok: false, reason: 'from' };
  if (!isInt(msg.ts) || Math.abs(now - msg.ts) > MAX_TS_SKEW_MS) return { ok: false, reason: 'timestamp' };
  if (seen.has(msg.id)) return { ok: false, reason: 'replay' };
  const shape = validateTypeShape(msg, expectedFrom === 'phone' ? 'up' : 'down');
  if (shape) return { ok: false, reason: shape };
  seen.set(msg.id, now);
  if (seen.size > 2048) { const cutoff = now - 30 * 60 * 1000; for (const [id, at] of seen) { if (seen.size <= 1024) break; if (at < cutoff) seen.delete(id); } }
  return { ok: true };
}
export function randomHex(bytes = 16) { return bytesToHex(crypto.getRandomValues(new Uint8Array(bytes))); }
export function uuid() { return crypto.randomUUID ? crypto.randomUUID() : randomHex(16); }
