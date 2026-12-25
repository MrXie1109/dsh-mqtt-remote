// DSH MQTT Remote — mobile web client.
// Uses the public MQTT broker over WSS only as an encrypted transport. See ./protocol.js.
import {
  validateAccount, validatePassword, validateBrokerUrl, deriveHash, deriveChannelFromHash,
  encryptFrame, decryptFrame, admitMessage, randomHex, uuid, bytesToHex, bytesToB64, b64ToBytes, ITERATIONS,
} from './protocol.js';

const $ = (id) => document.getElementById(id);
const STORAGE_KEY = 'dshmqtt.web.v1';
const mqttLib = window.mqtt;
const state = {
  config: null, material: null, client: null,
  connected: false, subscribed: false, authenticated: false,
  helloNonce: null, helloTimer: null, seen: new Map(), connecting: false,
  firstAuthNoticeShown: false, retryTimer: null,
};
let setupVisible = true;

function showNotice(el, text, kind = '') {
  el.textContent = text;
  el.className = 'notice ' + (kind || '');
  el.hidden = false;
}
function hideNotice(el) { el.hidden = true; el.textContent = ''; }

function validateStored(c) {
  return c && typeof c === 'object' && validateAccount(c.account).ok
    && validateBrokerUrl(c.brokerUrl).ok
    && typeof c.saltB64 === 'string' && typeof c.hashB64 === 'string'
    && (() => { try { return b64ToBytes(c.hashB64).length === 32 && b64ToBytes(c.saltB64).length === 16; } catch { return false; } })();
}
function loadStored() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const c = JSON.parse(raw);
    if (!validateStored(c)) { localStorage.removeItem(STORAGE_KEY); return null; }
    return c;
  } catch { return null; }
}
function saveStored(c) { localStorage.setItem(STORAGE_KEY, JSON.stringify(c)); }

function policyChecks(password) {
  const checks = [
    ['16–128 位', password.length >= 16 && password.length <= 128],
    ['大写字母', /[A-Z]/.test(password)],
    ['小写字母', /[a-z]/.test(password)],
    ['数字', /[0-9]/.test(password)],
    ['特殊符号', /[^A-Za-z0-9]/.test(password)],
    ['仅 ASCII 可打印字符', password.length === 0 || /^[\x21-\x7e]+$/.test(password)],
  ];
  const host = $('policyChecks');
  host.replaceChildren();
  if (!password.length) return;
  for (const [label, ok] of checks) {
    const b = document.createElement('b');
    b.className = ok ? 'ok' : 'bad';
    b.textContent = (ok ? '✓ ' : '✗ ') + label;
    host.appendChild(b);
  }
}
function passwordOk(password) {
  const p = password;
  return p.length >= 16 && p.length <= 128 && /^[\x21-\x7e]+$/.test(p)
    && /[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p);
}

function setStatus(text, cls = '') {
  const p = $('statusPill');
  p.textContent = text;
  p.className = 'pill ' + cls;
}

function setView(name) {
  setupVisible = name === 'setup';
  $('setupView').hidden = !setupVisible;
  $('chatView').hidden = setupVisible;
  $('settingsBtn').hidden = !state.config;
  $('settingsBtn').textContent = setupVisible ? '返回' : '设置';
  $('reconnectBtn').hidden = setupVisible || !state.config;
  if (setupVisible) {
    if (state.config) {
      if (!$('account').value) $('account').value = state.config.account;
      if (!$('brokerUrl').value) $('brokerUrl').value = state.config.brokerUrl;
      $('existingHint').hidden = false;
      if (state.material) {
        $('existingHint').textContent = '已保存配置：账号 ' + state.config.account + ' · 频道指纹 ' + state.material.channelId.slice(0, 8)
          + '。电脑端设置页显示的频道指纹必须与此完全相同；不一致说明两端的账号或密码不一致，请重新输入同一套账号和密码。账号不变时可留空密码沿用现有哈希。';
      }
      $('connectBtn').textContent = '保存并重新连接';
    } else {
      $('existingHint').hidden = true;
      $('connectBtn').textContent = '保存并连接';
    }
  }
}

function closeClient() {
  if (state.helloTimer) { clearTimeout(state.helloTimer); state.helloTimer = null; }
  const old = state.client;
  state.client = null;
  state.connected = false; state.subscribed = false; state.authenticated = false;
  if (old) { try { old.removeAllListeners(); old.end(true); } catch { /* ignore */ } }
}

async function connect() {
  if (!state.config || state.connecting) return;
  if (!mqttLib) { setStatus('MQTT 库加载失败', 'err'); return; }
  state.connecting = true;
  closeClient();
  hideNotice($('setupMsg'));
  try {
    state.material = await deriveChannelFromHash(b64ToBytes(state.config.hashB64), b64ToBytes(state.config.saltB64));
  } catch (e) {
    state.connecting = false;
    setStatus('密钥派生失败', 'err');
    return;
  }
  $('accountFooter').textContent = '账号：' + state.config.account + ' · 频道 ' + state.material.channelId.slice(0, 8) + ' · 密码仅以哈希保存';
  $('targetInfo').textContent = '频道指纹 ' + state.material.channelId.slice(0, 8) + '（需与电脑端设置页一致）';
  const cfg = state.config;
  setStatus('正在连接…', 'warn');
  let client;
  try {
    client = mqttLib.connect(cfg.brokerUrl, {
      clientId: `dshmqtt-web-${state.material.channelId.slice(0, 16)}`,
      clean: false, reconnectPeriod: 2000, connectTimeout: 15000,
      keepalive: 30, protocolVersion: 4, resubscribe: false, queueQoSZero: false,
    });
  } catch (e) {
    state.connecting = false;
    setStatus('无法连接 Broker', 'err');
    return;
  }
  state.client = client;
  state.connecting = false;
  state.authenticated = false;
  state.seen.clear();
  state.firstAuthNoticeShown = false;

  client.on('connect', () => {
    if (state.client !== client) return;
    state.connected = true;
    state.subscribed = false;
    state.authenticated = false;
    setStatus('已连接，正在认证…', 'warn');
    client.subscribe(state.material.topicDown, { qos: 1 }, (err) => {
      if (state.client !== client) return;
      if (err) { setStatus('订阅失败', 'err'); return; }
      state.subscribed = true;
      publishHello();
    });
  });
  client.on('reconnect', () => {
    if (state.client !== client) return;
    state.connected = false; state.subscribed = false; state.authenticated = false;
    setStatus('连接断开，重连中…', 'warn');
  });
  client.on('close', () => {
    if (state.client !== client) return;
    state.connected = false; state.subscribed = false; state.authenticated = false;
    setStatus('连接断开，重连中…', 'warn');
  });
  client.on('offline', () => {
    if (state.client !== client) return;
    state.connected = false; state.authenticated = false;
    setStatus('当前离线', 'warn');
  });
  client.on('error', (err) => {
    if (state.client !== client) return;
    setStatus('连接错误', 'err');
    addSystem('MQTT 连接错误：' + String(err?.message || err).slice(0, 160));
  });
  client.on('message', (topic, payload) => {
    if (state.client !== client) return;
    if (!state.material || topic !== state.material.topicDown) return;
    void handleIncoming(payload.toString());
  });
}

async function publishHello() {
  if (!state.material || !state.client) return;
  state.helloNonce = randomHex(16);
  const obj = { v: 1, id: uuid(), account: state.config.account, from: 'phone', type: 'hello', ts: Date.now(), nonce: state.helloNonce };
  if (state.helloTimer) clearTimeout(state.helloTimer);
  state.helloTimer = setTimeout(() => {
    if (state.client && state.connected && !state.authenticated) setStatus('已连接，等待电脑端认证…', 'warn');
  }, 8000);
  try {
    const frame = await encryptFrame(state.material, 'up', obj);
    state.client.publish(state.material.topicUp, frame, { qos: 1, retain: false }, (err) => {
      if (err && state.client) setStatus('认证握手发送失败', 'err');
    });
  } catch { /* ignore */ }
}

async function handleIncoming(raw) {
  if (!state.material) return;
  const dec = await decryptFrame(state.material, 'down', raw);
  if (!dec.ok) { console.debug('[dsh-mqtt] dropped invalid frame:', dec.reason); return; }
  const admitted = admitMessage(dec.msg, { expectedFrom: 'desktop', account: state.config.account, seen: state.seen });
  if (!admitted.ok) { console.debug('[dsh-mqtt] dropped unauthenticated frame:', admitted.reason); return; }
  const msg = dec.msg;
  if (msg.type === 'hello_ack') {
    if (!state.helloNonce || msg.echo !== state.helloNonce) return;
    if (state.helloTimer) { clearTimeout(state.helloTimer); state.helloTimer = null; }
    state.authenticated = true;
    setStatus('已认证 · 在线', 'ok');
    $('targetInfo').textContent = (msg.sessionId ? '会话 ' + String(msg.sessionId).slice(0, 22) + '… · ' : '') + '频道 ' + state.material.channelId.slice(0, 8);
    if (!state.firstAuthNoticeShown) {
      state.firstAuthNoticeShown = true;
      addSystem('已与电脑端完成认证（账号与密码校验通过）');
      $('emptyState')?.remove();
    }
    return;
  }
  // Any valid AEAD + account + timestamp + replay-checked desktop frame proves the peer holds the key.
  state.authenticated = true;
  if (msg.type === 'ack') return;
  if (msg.type === 'reply') {
    addBubble('reply', msg.text, 'DSH 回复');
  } else if (msg.type === 'summary') {
    const labels = { completed: '完成', aborted: '中止', error: '出错', blocked: '受阻', 'max-tokens': '达到输出上限', interrupted: '中断', forked: '分叉', unknown: '未知' };
    addBubble('summary', msg.text, '本轮总结 · ' + (labels[msg.reason] || msg.reason));
  } else if (msg.type === 'proactive') {
    const label = msg.kind === 'question' ? '提问' : msg.kind === 'progress' ? '进度' : '主动通知';
    addBubble('proactive', msg.text, label);
  } else if (msg.type === 'command_result') {
    addBubble('command', msg.text || '（无输出）', (msg.ok ? '命令结果' : '命令失败') + ' · ' + msg.command);
    const el = $('messages').lastElementChild;
    if (el && !msg.ok) el.classList.add('bad');
  } else if (msg.type === 'error') {
    addBubble('error', msg.text, '电脑端错误 · ' + msg.code);
  } else {
    console.debug('[dsh-mqtt] ignored unknown type', msg.type);
  }
}

function addSystem(text) {
  $('emptyState')?.remove();
  const d = document.createElement('div');
  d.className = 'msg system';
  d.textContent = text;
  $('messages').appendChild(d);
  scrollBottom();
}
function addBubble(kind, text, label) {
  $('emptyState')?.remove();
  const d = document.createElement('div');
  d.className = 'msg ' + kind;
  if (label) {
    const w = document.createElement('span');
    w.className = 'who';
    w.textContent = label;
    d.appendChild(w);
  }
  d.appendChild(document.createTextNode(String(text ?? '')));
  $('messages').appendChild(d);
  scrollBottom();
}
function scrollBottom() {
  const m = $('messages');
  m.scrollTop = m.scrollHeight;
}

async function sendUserText(rawText) {
  const text = String(rawText ?? '');
  const trimmed = text.trim();
  if (!trimmed) return;
  if (!state.config || !state.material) { showNotice($('setupMsg'), '请先完成配置。', 'err'); return; }
  if (!state.client || !state.connected || !state.authenticated) {
    setStatus('尚未连接并认证，消息未发送', 'warn');
    return;
  }
  const isCommand = trimmed.startsWith('/');
  if (isCommand && trimmed.length > 500) { addSystem('命令过长（最多 500 字符）。'); return; }
  if (!isCommand && text.length > 4000) { addSystem('消息过长（最多 4000 字符）。'); return; }
  if (state.messages?.length > 500) { /* memory cap only; keep UI */ }
  const obj = {
    v: 1, id: uuid(), account: state.config.account, from: 'phone', ts: Date.now(),
    type: isCommand ? 'command' : 'message', text: isCommand ? trimmed : text,
  };
  addBubble('user', text, '我');
  try {
    const frame = await encryptFrame(state.material, 'up', obj);
    await new Promise((resolve, reject) => {
      state.client.publish(state.material.topicUp, frame, { qos: 1, retain: false }, (err) => err ? reject(err) : resolve());
    });
  } catch (e) {
    addSystem('发送失败：' + String(e?.message || e).slice(0, 140));
  }
}

// ---- setup / settings -----------------------------------------------------
async function onSetupSubmit(ev) {
  ev.preventDefault();
  const existing = state.config;
  const account = $('account').value.trim();
  const password = $('password').value;
  const password2 = $('password2').value;
  const brokerInput = $('brokerUrl').value.trim();
  hideNotice($('setupMsg'));
  const ac = validateAccount(account);
  if (!ac.ok) { showNotice($('setupMsg'), ac.error, 'err'); return; }
  const bv = validateBrokerUrl(brokerInput);
  if (!bv.ok) { showNotice($('setupMsg'), bv.error, 'err'); return; }
  if (password !== password2) { showNotice($('setupMsg'), '两次输入的密码不一致。', 'err'); return; }
  if (bv.insecure) { showNotice($('setupMsg'), '注意：ws:// 不加密传输。请仅在本地测试使用；公网请用 wss://。', 'warn'); }
  let saltB64, hashB64;
  if (password.length > 0) {
    const pv = validatePassword(password);
    if (!pv.ok) { showNotice($('setupMsg'), pv.error, 'err'); return; }
    const btn = $('connectBtn');
    btn.disabled = true; btn.textContent = '派生密码哈希中…';
    try {
      const derived = await deriveHash(account, password);
      saltB64 = bytesToB64(derived.salt);
      hashB64 = bytesToB64(derived.hash);
    } catch (e) {
      showNotice($('setupMsg'), '密钥派生失败：' + String(e?.message || e), 'err');
      btn.disabled = false; btn.textContent = existing ? '保存并重新连接' : '保存并连接';
      return;
    }
    btn.disabled = false;
  } else {
    if (!existing) { showNotice($('setupMsg'), '首次配置必须设置密码。', 'err'); return; }
    if (existing.account !== account) { showNotice($('setupMsg'), '修改账号时必须重新输入密码。', 'err'); return; }
    saltB64 = existing.saltB64;
    hashB64 = existing.hashB64;
  }
  state.config = { account, brokerUrl: bv.value, saltB64, hashB64, iterations: ITERATIONS };
  saveStored(state.config);
  $('password').value = ''; $('password2').value = ''; policyChecks('');
  $('accountFooter').textContent = '账号：' + account + ' · 密码仅以哈希保存';
  setView('chat');
  $('existingHint').hidden = false;
  $('connectBtn').textContent = '保存并重新连接';
  await connect();
}

function bind() {
  $('setupForm').addEventListener('submit', onSetupSubmit);
  $('password').addEventListener('input', () => policyChecks($('password').value));
  $('composer').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const input = $('messageInput');
    const text = input.value;
    if (!text.trim()) return;
    if (!state.authenticated) {
      setStatus('尚未连接并认证，消息未发送', 'warn');
      return;
    }
    input.value = '';
    await sendUserText(text);
  });
  document.querySelectorAll('.quickbar button').forEach(b => b.addEventListener('click', async () => {
    if (!state.authenticated) { setStatus('尚未连接并认证，命令未发送', 'warn'); return; }
    await sendUserText(b.dataset.cmd);
  }));
  $('settingsBtn').addEventListener('click', () => {
    if (!setupVisible) {
      hideNotice($('setupMsg'));
      if (state.config) $('accountFooter').textContent = '账号：' + state.config.account + ' · 密码仅以哈希保存';
      setView('setup');
    } else {
      setView('chat');
    }
  });
  $('reconnectBtn').addEventListener('click', async () => {
    closeClient();
    state.material = null;
    await connect();
  });
  $('clearConfigBtn').addEventListener('click', () => {
    if (!confirm('清除本机保存的账号、Broker 与密码哈希？下次需要重新输入密码。')) return;
    closeClient();
    localStorage.removeItem(STORAGE_KEY);
    state.config = null; state.material = null;
    $('account').value = ''; $('brokerUrl').value = 'wss://broker.emqx.io:8084/mqtt';
    $('existingHint').hidden = true; $('clearConfigBtn').hidden = true;
    $('accountFooter').textContent = '';
    hideNotice($('setupMsg'));
    setView('setup');
    setStatus('未连接');
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.config && !state.connected && !state.connecting) connect();
  });
}

async function init() {
  bind();
  if (!mqttLib) {
    showNotice($('setupMsg'), 'MQTT 浏览器库未能加载；请刷新页面。', 'err');
  }
  state.config = loadStored();
  if (state.config) {
    $('account').value = state.config.account;
    $('brokerUrl').value = state.config.brokerUrl;
    $('existingHint').hidden = false;
    $('clearConfigBtn').hidden = false;
    $('accountFooter').textContent = '账号：' + state.config.account + ' · 密码仅以哈希保存';
    setView('chat');
    await connect();
  } else {
    setView('setup');
    setStatus('未连接');
  }
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}
init().catch((e) => { console.error(e); showNotice($('setupMsg'), '初始化失败：' + String(e?.message || e), 'err'); });
