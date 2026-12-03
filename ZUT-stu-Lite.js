// Variables used by Scriptable.
// These must be at the very top of the file. Do not edit.
// icon-color: purple; icon-glyph: sf:wand.and.stars;
// Variables used by Scriptable.
// icon-color: blue; icon-glyph: wifi;

const SSID = 'zut-stu';
const ENTRY = 'http://1.1.1.1:80/';
const KEY = 'zut-campus-scriptable-lite-v1';
const PORTAL_KEY = KEY + '.portal';
const PROFILES_KEY = KEY + '.profiles';
const AUTO_KEY = KEY + '.auto';
const SUCCESS_NOTIFICATION_KEY = KEY + '.successNotification';
const LOCK_KEY = KEY + '.lock';
const COOLDOWN_KEY = KEY + '.cooldown';
const LOG_KEY = KEY + '.runLog';
const STATS_KEY = KEY + '.stats';

const CONSENT_KEY = KEY + '.consent';
const TERMS_VERSION = '1.0';
const TERMS_DIGEST = "abb01d4806f502a20c63901e367266b639b438016e25ff710af6a84a2882defc";
const TERMS_TEXT = "一、软件性质\n本脚本为个人独立开发的开源第三方校园网辅助认证工具，与中原工学院、网络运营商及 Scriptable 官方不存在隶属、合作或授权关系。\n\n二、网络通信安全\nHTTP 明文认证由学校或网络服务提供者的认证系统决定，并非本脚本主动设计。因该协议自身缺陷、流量监听、中间人攻击等非作者原因造成的隐私泄露及损失，在法律允许范围内，原作者不承担相应责任。\n\n三、隐私与数据存储\n账号密码通过 Scriptable Keychain 保存，仅用于校园网认证。运行日志不主动记录账号密码。本脚本另在本地保存随机匿名标识的 SHA-256 哈希、声明版本及确认时间，不上传该记录。联网检测会访问百度和腾讯。\n\n四、网络环境安全\n用户应自行确认连接官方校园网。本脚本无法完全识别伪造热点或恶意认证服务器。相关损失由责任方依法承担。\n\n五、账号使用规范\n仅使用合法持有或授权使用的账号，遵守学校及运营商规定，不得用于绕过认证、破解密码或规避收费。\n\n六、功能与稳定性\n本脚本按现状提供，不保证所有设备和网络环境均可正常运行。网络故障、系统限制、VPN 或蜂窝网络可能导致认证失败、误判或其他设备下线。\n\n七、自动化运行\n启用快捷指令后可能自动提交已保存的账号信息。用户应自行管理触发条件及默认账号。\n\n八、开源与第三方修改\n用户可在适用开源许可证及法律允许范围内查阅、修改及分发代码。作者不保证第三方修改、封装或分发版本的安全性、合法性及完整性。因第三方修改产生的法律纠纷、隐私泄露、账号盗用、数据丢失、财产损失及其他风险，由相关责任方依法承担；在法律允许范围内原作者不承担因第三方修改行为产生的责任。不得冒用作者名义或暗示获得作者认可。\n\n九、维护与更新\n作者不承诺持续更新、技术支持或故障修复。\n\n十、责任限制\n在法律允许范围内，作者不承担因第三方服务、网络异常、用户违规或其他非作者原因造成的损失。本声明不排除依法不得免除或限制的责任。\n\n十一、使用确认\n请阅读并自主决定是否使用。不同意请退出；已保存的账号可通过系统或脚本配置管理清除。";
async function viewTerms() {
  const a = new Alert(); a.title = '使用须知与免责声明';
  a.message = TERMS_TEXT; a.addAction('返回'); await a.presentAlert();
}
function consentRecord() {
  try { const r = JSON.parse(Keychain.get(CONSENT_KEY));
    return r.version === TERMS_VERSION && r.digest === TERMS_DIGEST && /^[a-f0-9]{64}$/.test(r.userHash) && r.acceptedAt ? r : null;
  } catch (_) { return null; }
}
// SHA-256 for ASCII anonymous identifiers; no WebView or network required.
function sha256Ascii(input) {
  const k = [], h = [];
  for (let n = 2; k.length < 64; n++) {
    let prime = true;
    for (let d = 2; d*d <= n; d++) if (n%d === 0) { prime = false; break; }
    if (!prime) continue;
    if (h.length < 8) h.push((Math.sqrt(n)*4294967296)|0);
    k.push((Math.pow(n,1/3)*4294967296)|0);
  }
  const bytes = Array.from(input, c => c.charCodeAt(0));
  const bits = bytes.length * 8;
  bytes.push(128);
  while (bytes.length % 64 !== 56) bytes.push(0);
  bytes.push(0,0,0,0,(bits>>>24)&255,(bits>>>16)&255,(bits>>>8)&255,bits&255);
  const r = (x,n) => (x>>>n)|(x<<(32-n));
  for (let offset=0; offset<bytes.length; offset+=64) {
    const w=[];
    for(let j=0;j<16;j++){const t=offset+j*4;w[j]=(bytes[t]<<24)|(bytes[t+1]<<16)|(bytes[t+2]<<8)|bytes[t+3];}
    for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(r(x,7)^r(x,18)^(x>>>3))+w[j-7]+(r(y,17)^r(y,19)^(y>>>10)))|0;}
    let [a,b,c,d,e,f,g,z]=h;
    for(let j=0;j<64;j++){
      const t1=(z+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+k[j]+w[j])|0;
      const t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))|0;
      z=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
    }
    [a,b,c,d,e,f,g,z].forEach((v,i)=>h[i]=(h[i]+v)|0);
  }
  return h.map(v=>(v>>>0).toString(16).padStart(8,'0')).join('');
}
async function ensureConsent() {
  if (consentRecord()) return true;
  if (!config.runsInApp) {
    await report(false, '请先打开 Scriptable 阅读并确认使用须知与免责声明');
    return false;
  }
  const a = new Alert();
  a.title = '使用确认';
  a.message = '使用该工具即表明同意《使用须知与免责声明》。';
  a.addAction('查看详情'); a.addAction('确定'); a.addCancelAction('退出');
  let i = await a.presentAlert();
  if (i === 0) {
    await viewTerms();
    const b = new Alert(); b.title = '使用确认';
    b.message = '使用该工具即表明同意《使用须知与免责声明》。';
    b.addAction('确定'); b.addCancelAction('退出');
    if (await b.presentAlert() !== 0) return false;
  } else if (i !== 1) return false;
  const seed = typeof UUID !== 'undefined' ? UUID.string() : String(Date.now()) + ':' + Array.from({length:8},()=>Math.random().toString(36)).join(':');
  const userHash = sha256Ascii(seed);
  Keychain.set(CONSENT_KEY, JSON.stringify({version:TERMS_VERSION,digest:TERMS_DIGEST,userHash,acceptedAt:new Date().toISOString()}));
  if (!consentRecord()) throw new Error('确认记录保存失败，请检查 Keychain 后重新运行');
  return true;
}



function readLog() {
  try { const a = JSON.parse(Keychain.get(LOG_KEY)); return Array.isArray(a) ? a : []; } catch (_) { return []; }
}
function safeReason(message) {
  return String(message || '未知异常').replace(/https?:\/\/[^\s]+/gi, '[地址已隐藏]').replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[IP已隐藏]').replace(/\b\d{6,}\b/g, '[数字已隐藏]').slice(0,300);
}
function logEvent(event) {
  try {
    const a = readLog();
    a.unshift({time: new Date().toISOString(), source: config.runsInApp ? '手动' : '快捷指令', operation, event});
    Keychain.set(LOG_KEY, JSON.stringify(a.slice(0,100)));
  } catch (_) {}
}
// Statistics are local and independent of logs.
function readStats() {
  try { const {total, recent, success, failure} = JSON.parse(Keychain.get(STATS_KEY)); return {total, recent, success, failure}; } catch (_) {}
  return {total:0, recent:[], success:0, failure:0};
}
function updateStats(fn) {
  const s = readStats();
  const now = Date.now();
  s.recent = s.recent.filter(t => t > now - 3600000 && t <= now);
  fn(s, now);
  Keychain.set(STATS_KEY, JSON.stringify(s));
}
let submitted = false, outcomeRecorded = false;
function recordOutcome(ok) {
  if (!submitted || outcomeRecorded) return;
  updateStats(s => { if (ok) s.success++; else s.failure++; });
  outcomeRecorded = true;
}
async function viewStats() {
  const s = readStats(), now = Date.now();
  const a = new Alert(); a.title = '使用统计';
  a.message = '最近1小时登录请求：' + s.recent.filter(t => t > now-3600000 && t <= now).length + '次\n累计登录请求：' + s.total + '次\n连接成功：' + s.success + '次\n连接失败：' + s.failure + '次';
  a.addDestructiveAction('重置统计数据'); a.addCancelAction('返回');
  if (await a.presentAlert() === 0) {
    const b = new Alert(); b.title = '重置统计数据？'; b.addDestructiveAction('重置'); b.addCancelAction('取消');
    if (await b.presentAlert() === 0 && Keychain.contains(STATS_KEY)) Keychain.remove(STATS_KEY);
  }
}
async function viewLog() {
  const a = new Alert(); a.title = '运行日志';
  const entries = readLog();
  a.message = entries.length ? entries.slice(0,15).map(x => new Date(x.time).toLocaleString() + ' · ' + x.source + '\n' + x.event).join('\n\n') : '暂无运行记录';
  a.addAction('复制全部日志'); a.addDestructiveAction('清空日志'); a.addCancelAction('返回');
  const i = await a.presentAlert();
  if (i === 0) { Pasteboard.copyString(entries.map(x => new Date(x.time).toLocaleString() + ' · ' + x.source + ' · ' + x.event).join('\n')); await show('已复制','日志已复制到剪贴板'); }
  if (i === 1) { const b = new Alert(); b.title = '清空运行日志？'; b.addDestructiveAction('清空'); b.addCancelAction('取消'); if (await b.presentAlert() === 0 && Keychain.contains(LOG_KEY)) Keychain.remove(LOG_KEY); }
}
async function tutorial() {
  await show('使用教学', '连接 zut-stu 后点击连接。快捷指令：创建 Wi-Fi 自动化，选择 zut-stu、立即运行，获取实时 Wi-Fi 名称并传入本脚本。设置中开启自动连接。');
}

let lockToken = '';
function autoProfile() { try { return Keychain.get(AUTO_KEY) === '1'; } catch (_) { return false; } }
function successNotificationEnabled() { try { return Keychain.get(SUCCESS_NOTIFICATION_KEY) !== '0'; } catch (_) { return true; } }

function acquireLock() {
  try { const old = JSON.parse(Keychain.get(LOCK_KEY)); if (Date.now() - old.time < 60000) return false; } catch (_) {}
  lockToken = Date.now() + '-' + Math.random();
  Keychain.set(LOCK_KEY, JSON.stringify({time: Date.now(), token: lockToken}));
  return JSON.parse(Keychain.get(LOCK_KEY)).token === lockToken;
}
function releaseLock() { try { if (lockToken && JSON.parse(Keychain.get(LOCK_KEY)).token === lockToken) Keychain.remove(LOCK_KEY); } catch (_) {} }
async function checkNetwork(p) {
  const supplied = typeof p === 'string' ? p : p && p.ssid;
  if (!config.runsInApp && String(supplied || '').trim().toLowerCase() !== SSID) throw new Error('请传入实时 Wi-Fi 名称 zut-stu');
  if (p && typeof p === 'object' && p.ip) {
    const ip = String(p.ip).trim();
    if (!campusIP(String(ip || ''))) throw new Error('本机 IP 不属于校园网，已停止');
    return ip;
  }
  return '';
}
async function configureAuto() {
  while (true) {
    const autoEnabled = autoProfile();
    const notifyEnabled = successNotificationEnabled();
    const a = new Alert(); a.title = '自动连接设置';
    a.message = '自动连接' + (autoEnabled ? '已开启' : '未开启') + '\n连接成功通知' + (notifyEnabled ? '已开启' : '已关闭');
    a.addAction(autoEnabled ? '关闭自动连接' : '开启自动连接');
    a.addAction(notifyEnabled ? '关闭连接成功通知' : '开启连接成功通知');
    a.addCancelAction('返回');
    const i = await a.presentAlert();
    if (i === 0) {
      if (!autoEnabled && !readProfiles().accounts[0]) { await show('提示','请先添加账号'); continue; }
      Keychain.set(AUTO_KEY, autoEnabled ? '0' : '1');
    } else if (i === 1) {
      Keychain.set(SUCCESS_NOTIFICATION_KEY, notifyEnabled ? '0' : '1');
    } else return;
  }
}

async function resetRuntime() {
  const b = new Alert();
  b.title = '重置运行状态';
  b.message = '请确认没有其他认证任务正在运行。仅清除运行锁及旧冷却记录，不会删除账号或设置。';
  b.addDestructiveAction('确认重置');
  b.addCancelAction('取消');
  if (await b.presentAlert() !== 0) return false;
  for (const k of [LOCK_KEY, COOLDOWN_KEY]) {
    if (Keychain.contains(k)) Keychain.remove(k);
  }
  logEvent('已重置运行状态');
  await show('已重置', '请重新运行连接');
  return true;
}
async function runtimeFailure(message) {
  logEvent('运行异常：' + safeReason(message));
  recordOutcome(false);
  Script.setShortcutOutput({ok:false, message, operation, profile:selectedProfile+1, resetAvailable:true});
  const a = new Alert();
  a.title = '校园网运行失败';
  a.message = message;
  a.addAction('重置运行状态');
  a.addCancelAction('取消');
  try {
    if (!config.runsInApp) throw new Error('后台运行');
    if (await a.presentAlert() === 0) await resetRuntime();
  } catch (_) {
    const n = new Notification();
    n.title = '校园网运行失败';
    n.body = message + '。请打开 Scriptable → 设置 → 重置运行状态。';
    n.openURL = 'scriptable:///run?scriptName=' + encodeURIComponent(Script.name());
    try { await n.schedule(); } catch (_) {}
  }
}
async function resetAllConfiguration() {
  const a = new Alert();
  a.title = '清除所有配置并初始化';
  a.message = '此操作将删除账号密码、自动连接设置、认证缓存、运行日志、使用统计及免责声明确认记录，无法撤销。不会注销当前校园网或删除系统快捷指令。';
  a.addDestructiveAction('确认清除');
  a.addCancelAction('取消');
  if (await a.presentAlert() !== 0) return false;
  if (!acquireLock()) { await show('无法初始化', '有认证任务正在运行，请稍后重试。'); return false; }
  try {
    for (const k of [AUTO_KEY, SUCCESS_NOTIFICATION_KEY, PROFILES_KEY, PORTAL_KEY, COOLDOWN_KEY, LOG_KEY, STATS_KEY, CONSENT_KEY]) {
      if (Keychain.contains(k)) Keychain.remove(k);
    }
  } finally { releaseLock(); }
  await show('初始化完成', '请重新运行脚本并完成首次使用配置。');
  return true;
}
async function settings() {
  while (true) {
  const a = new Alert();
  a.title = '设置';
  a.addAction('账号管理');
  a.addAction('自动连接设置');
  a.addAction('重置运行状态');
  a.addAction('运行日志');
  a.addAction('使用教学');
  a.addAction('使用须知与免责声明');
  a.addAction('使用统计');
  a.addDestructiveAction('清除所有配置并初始化');
  a.addCancelAction('返回');
  const i = await a.presentAlert();
  if (i < 0 || i > 7) return false;
  if (i === 0) await editProfiles();
  if (i === 1) await configureAuto();
  if (i === 2) await resetRuntime();
  if (i === 3) await viewLog();
  if (i === 4) await tutorial();
  if (i === 5) await viewTerms();
  if (i === 6) await viewStats();
  if (i === 7 && await resetAllConfiguration()) return true;
  }
}
async function deleteProfile() {
  const a = new Alert(); a.title = '删除账号？'; a.addDestructiveAction('删除'); a.addCancelAction('返回');
  if (await a.presentAlert() !== 0) return;
  saveProfiles({accounts:[null],setupComplete:true});
  Keychain.set(AUTO_KEY,'0');
}

const CARRIERS = [
  { name: '中国移动', suffix: '@cmcc' },
  { name: '中国电信', suffix: '@telecom' },
  { name: '中国联通', suffix: '@unicom' }
];

let operation = 'login';
let selectedProfile = 0;

function delay(ms) {
  return new Promise(resolve =>
    Timer.schedule(ms, false, resolve)
  );
}

async function show(title, message) {
  const a = new Alert();
  a.title = title;
  a.message = message;
  a.addAction('好');
  await a.presentAlert();
}

async function report(ok, message) {
  if (operation === 'login') recordOutcome(ok);
  logEvent((ok ? '完成：' : '未完成：') + message);
  Script.setShortcutOutput({
    ok, message, operation,
    profile: selectedProfile + 1
  });

  if (config.runsInApp) {
    await show('校园网', message);
  } else if (!ok || (operation === 'login' && submitted && successNotificationEnabled())) {
    const n = new Notification();
    n.title = '校园网';
    n.body = ok ? '连接成功' : message;
    try {
      await n.schedule();
    } catch (_) {}
  }
}

function validCredentials(c) {
  return !!c &&
    /^\d{1,16}$/.test(c.account) &&
    typeof c.password === 'string' &&
    c.password.length > 0 &&
    c.password.length <= 16 &&
    CARRIERS.some(x => x.suffix === c.suffix);
}

async function askCredentials(index, previous) {
  let account = previous ? previous.account : '';
  let password = previous ? previous.password : '';

  while (true) {
    const a = new Alert();
    a.title = '账号';
    a.message = '输入学号和密码，学号不加运营商后缀';
    a.addTextField('学号', account);
    a.addSecureTextField('密码', password);
    a.addAction('下一步');
    a.addCancelAction('取消');

    if (await a.presentAlert() < 0) return null;

    account = a.textFieldValue(0).trim();
    password = a.textFieldValue(1);

    if (
      /^\d{1,16}$/.test(account) &&
      password.length > 0 &&
      password.length <= 16
    ) break;

    await show(
      '账号',
      '学号须为 1 至 16 位数字，密码须为 1 至 16 位'
    );
  }

  const c = new Alert();
  c.title = '账号' + ' · 运营商';
  CARRIERS.forEach(x => c.addAction(x.name));
  c.addCancelAction('取消');

  const i = await c.presentAlert();

  return i < 0 ? null : {
    account,
    password,
    suffix: CARRIERS[i].suffix
  };
}

function readProfiles() {
  try { const p = JSON.parse(Keychain.get(PROFILES_KEY)); return {accounts:[validCredentials(p.accounts[0]) ? p.accounts[0] : null]}; } catch (_) { return {accounts:[null]}; }
}
function saveProfiles(p) { Keychain.set(PROFILES_KEY, JSON.stringify({accounts:[p.accounts[0] || null]})); }

async function credentialsError(profiles, message) {
  recordOutcome(false);
  if (config.runsInApp) logEvent(message);
  if (!config.runsInApp) {
    await report(false, message);
    return;
  }

  const a = new Alert();
  a.title = '账号';
  a.message = message;
  a.addAction('修改账号');
  a.addCancelAction('好');

  if (await a.presentAlert() !== 0) return;

  const c = await askCredentials(
    selectedProfile,
    profiles.accounts[selectedProfile]
  );

  if (c) {
    profiles.accounts[selectedProfile] = c;
    saveProfiles(profiles);
    await report(false, '已保存，请重新连接');
  }
}

async function editProfiles() {
  const p = readProfiles(); const existing = p.accounts[0];
  const a = new Alert(); a.title = '账号管理';
  a.addAction(existing ? '修改账号' : '添加账号');
  if (existing) a.addDestructiveAction('删除账号');
  a.addCancelAction('返回');
  const i = await a.presentAlert();
  if (i === 1 && existing) { await deleteProfile(); return; }
  if (i !== 0) return;
  const c = await askCredentials(0, existing);
  if (c) saveProfiles({accounts:[c]});
}

async function internetReachable() {
  const targets = [
    {
      url: 'https://www.baidu.com/robots.txt',
      host: /^https:\/\/www\.baidu\.com(?::443)?\//i,
      content: /User-agent:\s*Baiduspider/i
    },
    {
      url: 'https://www.qq.com/robots.txt',
      host: /^https:\/\/www\.qq\.com(?::443)?\//i,
      content: /Sitemap:\s*https:\/\/news\.qq\.com\/sitemap\//i
    }
  ];

  const checks = await Promise.all(
    targets.map(async t => {
      const r = new Request(
        t.url + '?zut=' + Date.now() + '-' +
        Math.random().toString(16).slice(2)
      );

      r.timeoutInterval = 4;
      r.allowInsecureRequest = false;
      r.headers = {
        'Cache-Control': 'no-cache, no-store',
        'Pragma': 'no-cache'
      };

      let redirected = false;
      r.onRedirect = () => {
        redirected = true;
        return null;
      };

      try {
        const body = await r.loadString();
        const response = r.response || {};

        return !redirected &&
          response.statusCode === 200 &&
          t.host.test(String(response.url || '')) &&
          t.content.test(body);
      } catch (_) {
        return false;
      }
    })
  );

  return checks.some(Boolean);
}

function queryValues(url) {
  const result = {};
  const query = String(url || '').split('?')[1] || '';

  for (const pair of query.split('#')[0].split('&')) {
    const index = pair.indexOf('=');
    if (index < 0) continue;

    try {
      result[decodeURIComponent(pair.slice(0, index))] =
        decodeURIComponent(
          pair.slice(index + 1).replace(/\+/g, ' ')
        );
    } catch (_) {}
  }

  return result;
}

function formEncode(values) {
  return Object.keys(values).map(key =>
    encodeURIComponent(key) + '=' +
    encodeURIComponent(String(values[key]))
  ).join('&');
}

const cookies = {};

function campusIP(ip) {
  return /^10\.133\.\d{1,3}\.\d{1,3}$/.test(ip) &&
    ip.split('.').every(x => Number(x) <= 255);
}

function resolveLink(link, base) {
  if (/^https?:\/\//i.test(link)) return link;
  if (link.startsWith('//')) return 'http:' + link;

  const origin = /^http:\/\/[^/]+/.exec(base)[0];
  if (link.startsWith('/')) return origin + link;
  if (link.startsWith('?')) return base.split('?')[0] + link;

  return base.split('?')[0].replace(/[^/]*$/, '') + link;
}

async function portal(url, method = 'GET', data = '') {
  for (let i = 0; i < 5; i++) {
    if (!/^http:\/\/1\.1\.1\.1(?::(?:80|801))?\/(?:a70\.htm|3\.htm|eportal\/)?(?:\?[^#]*)?$/i.test(url)) {
      throw new Error('认证地址不匹配，已停止');
    }

    const r = new Request(url);
    r.method = method;
    r.timeoutInterval = 8;
    r.allowInsecureRequest = false;
    r.headers = {
      'Cache-Control': 'no-cache, no-store',
      'Pragma': 'no-cache',
      'Referer': ENTRY,
      'User-Agent':
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1'
    };

    if (Object.keys(cookies).length) {
      r.headers.Cookie = Object.keys(cookies)
        .map(k => k + '=' + cookies[k]).join('; ');
    }

    if (method === 'POST') {
      r.headers['Content-Type'] =
        'application/x-www-form-urlencoded';
      r.body = data;
    }

    let location = '';
    r.onRedirect = next => {
      location = String(next.url || '');
      return null;
    };

    let body;
    try {
      if (method === 'POST' && /[?&]a=Login(?:&|$)/.test(url)) {
        updateStats((s, now) => { s.total++; s.recent.push(now); });
        submitted = true;
      }
      body = await r.loadString();
    } catch (_) {
      throw new Error('HTTP 请求未完成：网络、证书错误或超时');
    }

    const response = r.response || {};

    if (
      response.url &&
      !/^http:\/\/1\.1\.1\.1(?::(?:80|801))?\/(?:a70\.htm|3\.htm|eportal\/)?(?:\?[^#]*)?$/i.test(response.url)
    ) {
      throw new Error('请求离开 HTTP 认证地址，已停止');
    }

    for (const c of response.cookies || []) {
      if (
        String(c.domain || '').replace(/^\./, '') === '1.1.1.1' &&
        /^[A-Za-z0-9_]+$/.test(c.name)
      ) {
        cookies[c.name] = c.value;
      }
    }

    for (const k of Object.keys(response.headers || {})) {
      if (k.toLowerCase() === 'location' && !location) {
        location = String(response.headers[k]);
      }
    }

    const result = {
      body, url, location,
      status: response.statusCode
    };

    if (
      !location ||
      ![301, 302, 303, 307, 308].includes(response.statusCode)
    ) return result;

    const next = resolveLink(location, url);

    if (!/^http:\/\/1\.1\.1\.1(?::(?:80|801))?\/(?:a70\.htm|3\.htm|eportal\/)?(?:\?[^#]*)?$/i.test(next)) {
      return { ...result, location: next, stopped: true };
    }

    if ([301, 302, 303].includes(response.statusCode)) {
      method = 'GET';
      data = '';
    }

    url = next;
  }

  throw new Error('认证页跳转次数过多');
}

function pageIP(page) {
  const q = queryValues(page.url);
  const m = /\b(?:v46ip|ss5)\s*=\s*['"]\s*(10\.133\.\d{1,3}\.\d{1,3})/
    .exec(page.body);

  const ip = q.wlanuserip || q.ip || (m && m[1]) || '';
  return campusIP(ip) ? ip : '';
}

function context(page, ip) {
  const q = queryValues(page.url);
  return {
    ip,
    acip: q.wlanacip || 'null',
    acname: q.wlanacname || 'null',
    session: q.session === undefined ? 'null' : q.session
  };
}

async function loadContext() {
  let page = await portal(ENTRY + 'a70.htm');

  if (page.stopped) {
    throw new Error('认证入口要求 HTTPS 或跳到其他地址，未提交登录');
  }

  const ip = pageIP(page);

  if (!ip) {
    throw new Error('无法读取校园网 IP，请确认已连接 zut-stu');
  }

  const c = context(page, ip);

  page = await portal(
    ENTRY + 'a70.htm?' + formEncode({
      wlanuserip: ip,
      wlanacip: c.acip,
      wlanacname: c.acname,
      vlanid: '0',
      ip,
      ssid: 'null',
      areaID: 'null',
      mac: '00-00-00-00-00-00',
      session: c.session
    })
  );

  if (page.stopped) {
    throw new Error('认证入口要求 HTTPS 或跳到其他地址，未提交登录');
  }

  if (pageIP(page) && pageIP(page) !== ip) {
    throw new Error('校园网 IP 已变化，请重新运行');
  }

  return context(page, ip);
}

function responseText(page) {
  const q = queryValues(page.location || page.url);
  let decoded = '';

  try {
    decoded = Data.fromBase64String(q.ErrorMsg || '')
      .toRawString();
  } catch (_) {}

  return {
    text: page.body + '\n' + decoded,
    code: decoded,
    logout: q.ACLogOut
  };
}

async function login(c, credentials) {
  const url = 'http://1.1.1.1:801/eportal/?' + formEncode({
    c: 'ACSetting',
    a: 'Login',
    protocol: 'http:',
    hostname: '1.1.1.1',
    port: '80',
    iTermType: '2',
    wlanuserip: c.ip,
    wlanacip: c.acip,
    wlanacname: c.acname,
    mac: '00-00-00-00-00-00',
    ip: c.ip,
    redirect: 'null',
    session: c.session,
    enAdvert: '0',
    queryACIP: '0',
    loginMethod: '1'
  });

  return portal(url, 'POST', formEncode({
    DDDDD: ',1,' + credentials.account + credentials.suffix,
    upass: credentials.password,
    R1: '0',
    R2: '',
    R3: '0',
    R6: '1',
    para: '00',
    '0MKKey': '123456',
    buttonClicked: '',
    redirect_url: '',
    err_flag: '',
    username: '',
    password: '',
    user: '',
    cmd: '',
    Login: ''
  }));
}

async function logoutCampus() {
  operation = 'logout';
  logEvent('开始注销');

  const page = await portal(ENTRY + 'a70.htm');
  const ip = pageIP(page);

  if (page.stopped || !ip) {
    throw new Error('无法读取当前校园网 IP，未提交注销');
  }

  let c = context(page, ip);

  try {
    const saved = JSON.parse(Keychain.get(PORTAL_KEY));
    if (saved.ip === ip) c = saved;
  } catch (_) {}

  const fields = {
    wlanuserip: ip,
    wlanacip: c.acip,
    wlanacname: c.acname,
    session: c.session
  };

  const online = await portal(
    ENTRY + '3.htm?' + formEncode(fields)
  );

  const m = /\bolmac\s*=\s*['"]([0-9a-fA-F:-]{12,17})['"]/
    .exec(online.body);

  const result = await portal(
    'http://1.1.1.1:801/eportal/?' + formEncode({
      c: 'ACSetting',
      a: 'Logout',
      ...fields,
      port: '80',
      hostname: '1.1.1.1',
      iTermType: '2',
      queryACIP: '0',
      mac: m ? m[1] : c.mac || ''
    }),
    'POST'
  );

  const accepted =
    responseText(result).logout === '1' ||
    /\bMsg\s*=\s*14\s*;/.test(result.body);

  await delay(1000);

  const reachable = await internetReachable();

  await report(
    accepted && !reachable,
    accepted && !reachable
      ? '已注销'
      : accepted
        ? '已提交注销，仍能联网，请检查蜂窝数据和代理'
        : '未确认注销结果'
  );
}

async function main() {
  if (!await ensureConsent()) return;
  const p = args.shortcutParameter;
  const ssid = typeof p === 'string'
    ? p.trim() : p && p.ssid;

  if (!config.runsInApp && String(ssid || '').trim().toLowerCase() !== SSID) {
    await report(false, '请传入当前 Wi-Fi 名称 zut-stu');
    return;
  }

  if (!config.runsInApp && !autoProfile()) { logEvent('跳过：自动连接未开启'); Script.setShortcutOutput({ok:false,message:'自动连接未开启'}); return; }
  if (config.runsInApp) {
    while (true) {
      const a = new Alert(); a.title = 'ZUT 校园网';
      a.message = '自动连接' + (autoProfile() ? '已开启' : '未开启');
      a.addAction('连接'); a.addDestructiveAction('注销'); a.addAction('设置'); a.addCancelAction('取消');
      const i = await a.presentAlert();
      if (i === 2) { if (await settings()) return; operation = 'login'; continue; }
      if (i === 1) { await checkNetwork(p); if (!acquireLock()) { await runtimeFailure('已有任务运行'); return; } await logoutCampus(); return; }
      if (i !== 0) return;
      break;
    }
  }
  const profiles = readProfiles();
  let credentials = profiles.accounts[0];
  if (!credentials) {
    if (!config.runsInApp) { await report(false,'请先添加账号'); return; }
    credentials = await askCredentials(0);
    if (!credentials) return;
    profiles.accounts[0] = credentials; saveProfiles(profiles);
  }

  logEvent('开始连接');
  const localIP = await checkNetwork(p);
  if (await internetReachable()) {
    await report(true, '互联网可达，但未验证校园网账号；切换账号请先注销');
    return;
  }

  let c = await loadContext();
  if (localIP && c.ip !== localIP) throw new Error('认证页 IP 与本机 IP 不一致');
  // No persistent cooldown: failed runs can be retried.
  if (!acquireLock()) { await runtimeFailure('已有认证任务运行，或上次异常退出留下运行锁。请等待最多60秒，或确认任务已停止后重置。'); return; }

  for (let attempt = 0; attempt < 2; attempt++) {
    logEvent('第' + (attempt + 1) + '次认证');
    let result, submissionError;

    try {
      const currentIP = await checkNetwork(p);
      if (currentIP && currentIP !== c.ip) throw new Error('网络 IP 已变化');
      result = await login(c, credentials);
    } catch (e) {
      submissionError = e;
      logEvent('第' + (attempt + 1) + '次认证异常：' + safeReason(e.message));
    }

    await delay(1000);

    if (result && !result.stopped && await internetReachable()) {
      saveProfiles(profiles);
      Keychain.set(PORTAL_KEY, JSON.stringify(c));
      await report(true, '已提交认证，互联网可达');
      return;
    }

    if (submissionError && attempt === 0) {
      if (await internetReachable()) { await report(true, '提交后互联网可达，账号状态未独立验证'); return; }
      await delay(3000);
      c = await loadContext();
      if (localIP && c.ip !== localIP) throw new Error('认证页 IP 与本机 IP 不一致');
      continue;
    }
    if (submissionError) {
      throw new Error(
        '认证失败：' + safeReason(submissionError.message)
      );
    }

    const r = responseText(result);

    if (
      /password (?:is )?(?:wrong|incorrect)|incorrect password|密码(?:错误|不正确)/i
        .test(r.text)
    ) {
      await credentialsError(profiles, '密码错误');
      return;
    }

    if (
      /user(?:name)? (?:does not exist|not found)|account (?:does not exist|not found)|账号不存在|帐号不存在|用户不存在/i
        .test(r.text)
    ) {
      await credentialsError(
        profiles,
        '账号不存在，请检查学号和运营商'
      );
      return;
    }

    const retry =
      /inuse\s*,?\s*login again|重新登[录陆]|AC认证失败|AC authentication fail/i
        .test(r.text) ||
      (
        r.logout === '5' &&
        ['512', '1', ''].includes(r.code)
      );

    if (attempt === 0 && retry) {
      logEvent('首次认证未完成：服务器要求重新认证');
      await delay(3000);
      c = await loadContext();
      continue;
    }

    throw new Error(
      result.stopped
        ? '提交后跳转被停止，未确认联网'
        : '未确认联网，请检查账号或稍后重试'
    );
  }
}

try {
  await main();
} catch (e) {
  releaseLock();
  await runtimeFailure(String(e.message || '运行失败'));
} finally { releaseLock(); }

Script.complete();
