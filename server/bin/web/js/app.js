const $ = (id) => document.getElementById(id);

function setText(id, value) {
  $(id).textContent = (value === undefined || value === null) ? '—' : value;
}

function log(level, message) {
  const entry = document.createElement('div');
  entry.className = `log-entry log-${level}`;

  const time = document.createElement('span');
  time.className = 'log-time';
  time.textContent = new Date().toLocaleTimeString();

  const badge = document.createElement('span');
  badge.className = 'log-level';
  badge.textContent = level.toUpperCase();

  const text = document.createElement('span');
  text.textContent = message;

  entry.append(time, badge, text);
  const list = $('logs');
  list.prepend(entry);
  while (list.children.length > 100) {
    list.removeChild(list.lastChild);
  }
}

function base64urlToBuffer(value) {
  const padding = '='.repeat((4 - (value.length % 4)) % 4);
  const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function safeExtensions(credential) {
  try {
    const value = typeof credential.getClientExtensionResults === 'function'
      ? credential.getClientExtensionResults()
      : {};
    return JSON.parse(JSON.stringify(value));
  } catch {
    return {};
  }
}

function prepareCreationOptions(options) {
  options.challenge = base64urlToBuffer(options.challenge);
  options.user.id = base64urlToBuffer(options.user.id);
  if (options.excludeCredentials) {
    for (const item of options.excludeCredentials) {
      item.id = base64urlToBuffer(item.id);
    }
  }
  return options;
}

function prepareRequestOptions(options) {
  options.challenge = base64urlToBuffer(options.challenge);
  if (options.allowCredentials) {
    for (const item of options.allowCredentials) {
      item.id = base64urlToBuffer(item.id);
    }
  }
  return options;
}

function serializeRegistration(credential) {
  const response = credential.response;
  return {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: safeExtensions(credential),
    response: {
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      attestationObject: bufferToBase64url(response.attestationObject),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
    },
  };
}

function serializeAssertion(credential) {
  const response = credential.response;
  return {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: safeExtensions(credential),
    response: {
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      authenticatorData: bufferToBase64url(response.authenticatorData),
      signature: bufferToBase64url(response.signature),
      userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : undefined,
    },
  };
}

async function api(path, options) {
  const method = options && options.method ? options.method : 'GET';
  const body = options ? options.body : undefined;
  const headers = body ? { 'Content-Type': 'application/json' } : {};

  // ngrok free plan inserts an interstitial page for browser-like requests.
  // Ask ngrok to forward API calls directly when testing on a free domain.
  if (/ngrok-free\.(app|dev)$/.test(location.hostname)) {
    headers['ngrok-skip-browser-warning'] = '1';
  }

  const response = await fetch(path, {
    method: method,
    headers: headers,
    body: body,
  });

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const error = new Error((payload && payload.message) || ('HTTP ' + response.status));
    error.code = (payload && payload.code) || 'request_failed';
    throw error;
  }
  return payload;
}

function formatTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

async function run(button, action) {
  button.disabled = true;
  try {
    await action();
  } catch (error) {
    log('error', `${error.code || 'error'}: ${error.message}`);
  } finally {
    button.disabled = false;
  }
}

async function refreshCredentials() {
  const data = await api('/api/webauthn/credentials');
  const active = (data.credentials || []).find((item) => item.status === 'ACTIVE');
  setText('credentialId', active ? active.maskedId : '—');
  setText('registrationStatus', active ? 'ACTIVE' : ((data.credentials || []).length ? 'REVOKED' : 'NONE'));
  return data.credentials || [];
}

async function register() {
  log('info', '注册开始');
  const data = await api('/api/webauthn/register/options', { method: 'POST' });
  log('info', 'Challenge 创建');

  const publicKey = prepareCreationOptions(data.publicKey);
  const credential = await navigator.credentials.create({ publicKey });
  if (!credential) throw new Error('认证器未返回凭证');
  log('info', '手机认证器调用成功');

  const result = await api('/api/webauthn/register/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeToken: data.challengeToken,
      credential: serializeRegistration(credential),
    }),
  });

  log('info', '签名验证成功');
  if (result.userVerified) log('success', '用户验证成功');
  log('success', '注册成功');
  setText('registrationStatus', 'ACTIVE');
  setText('credentialId', result.credentialId);
  await refreshCredentials();
}

async function authenticate() {
  log('info', '认证开始');
  const data = await api('/api/webauthn/authenticate/options', { method: 'POST' });
  log('info', 'Challenge 创建');

  const publicKey = prepareRequestOptions(data.publicKey);
  const assertion = await navigator.credentials.get({ publicKey });
  if (!assertion) throw new Error('认证器未返回断言');
  log('info', '手机认证器调用成功');

  const result = await api('/api/webauthn/authenticate/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeToken: data.challengeToken,
      credential: serializeAssertion(assertion),
    }),
  });

  log('info', '签名验证成功');
  if (result.userVerified) log('success', '用户验证成功');
  log('success', '认证成功');
  setText('authenticationStatus', 'SUCCESS');
  setText('lastAuthAt', formatTime(result.authenticatedAt));
  if (result.cloneWarning) log('warn', '计数器回退风险提示');
}

async function revoke() {
  const credentials = await refreshCredentials();
  const active = credentials.find((item) => item.status === 'ACTIVE');
  if (!active) {
    log('warn', '没有 ACTIVE 凭证可撤销');
    return;
  }

  const result = await api('/api/webauthn/revoke', {
    method: 'POST',
    body: JSON.stringify({ credentialId: active.credentialId }),
  });

  log('success', 'Credential 撤销');
  setText('registrationStatus', 'REVOKED');
  setText('credentialId', result.credentialId);
  await refreshCredentials();
}

async function checkPlatformAuthenticator() {
  if (!window.PublicKeyCredential || !PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
    log('warn', '浏览器未公开平台认证器检测接口');
    return;
  }
  try {
    const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    log(available ? 'success' : 'warn', available
      ? '系统平台认证器可用'
      : '系统平台认证器不可用：请检查 Google Play 服务、密码管理器和锁屏设置');
  } catch (error) {
    log('warn', '平台认证器检测失败');
  }
}

async function init() {
  const supported = Boolean(
    window.PublicKeyCredential &&
    navigator.credentials &&
    navigator.credentials.create &&
    navigator.credentials.get
  );

  setText('webauthnSupport', supported ? '支持' : '不支持');
  const userAgent = navigator.userAgent || '未知';
  const inWeChat = /MicroMessenger/i.test(userAgent);
  setText('deviceInfo', userAgent.length > 72 ? userAgent.slice(0, 72) + '…' : userAgent);
  log(supported ? 'success' : 'error', supported ? '当前浏览器支持 WebAuthn' : '当前浏览器不支持 WebAuthn');

  const notice = $('compatNotice');
  if (notice && (!supported || inWeChat)) {
    notice.style.display = 'block';
    notice.textContent = inWeChat
      ? '微信内置浏览器不支持 WebAuthn。请点右上角“…”选择在浏览器中打开：Android 用 Chrome，iPhone 用 Safari。'
      : '当前浏览器不支持 WebAuthn，请使用 Android Chrome 或 iPhone Safari 打开。';
    log('warn', inWeChat ? '检测到微信内置浏览器' : '检测到不支持 WebAuthn 的浏览器');
  }

  await checkPlatformAuthenticator();

  try {
    await refreshCredentials();
  } catch (error) {
    log('warn', `凭证状态读取失败: ${error.code || 'error'}`);
  }

  if (!supported) {
    for (const id of ['registerBtn', 'authenticateBtn', 'revokeBtn']) {
      $(id).disabled = true;
    }
  }
}

$('registerBtn').addEventListener('click', (event) => run(event.currentTarget, register));
$('authenticateBtn').addEventListener('click', (event) => run(event.currentTarget, authenticate));
$('revokeBtn').addEventListener('click', (event) => run(event.currentTarget, revoke));
$('clearLogsBtn').addEventListener('click', () => { $('logs').innerHTML = ''; });

init();
