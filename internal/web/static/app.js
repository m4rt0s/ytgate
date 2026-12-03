'use strict';

const $ = (id) => document.getElementById(id);

// Writes text only when it changed, so the one-second SSE tick does not
// churn the DOM or re-announce live regions.
function setText(el, text) {
  const t = String(text ?? '');
  if (el.textContent !== t) el.textContent = t;
}

// ---------- Countries and flags ----------

const nf1 = new Intl.NumberFormat('es-ES', { maximumFractionDigits: 1 });
const collator = new Intl.Collator('es', { numeric: true, sensitivity: 'base' });
const regionEs = new Intl.DisplayNames(['es'], { type: 'region' });
const regionEn = new Intl.DisplayNames(['en'], { type: 'region' });
const rtf = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });

// The fallback server list names countries in English, with some names CLDR
// spells differently.
const ALIASES = {
  'brunei darussalam': 'BN', "cote d'ivoire": 'CI', 'czech republic': 'CZ',
  'democratic republic of the congo': 'CD', 'hong kong': 'HK', korea: 'KR',
  'south korea': 'KR', "lao people's democratic republic": 'LA', macao: 'MO',
  macedonia: 'MK', 'palestine, state of': 'PS', 'russian federation': 'RU',
  'syrian arab republic': 'SY', turkey: 'TR', 'bosnia and herzegovina': 'BA',
  myanmar: 'MM', 'united kingdom': 'GB', 'united states': 'US',
};

// Retired or reserved codes that CLDR still names ("DD" is "Germany").
const NOT_COUNTRIES = new Set(['AN', 'BU', 'CS', 'DD', 'EU', 'EZ', 'FX', 'NT', 'QO', 'SU', 'TP', 'UK', 'UN', 'YD', 'YU', 'ZR', 'ZZ']);

let enToISO = null;
function buildNameMap() {
  enToISO = { ...ALIASES };
  const A = 65;
  for (let i = 0; i < 26; i++) {
    for (let j = 0; j < 26; j++) {
      const code = String.fromCharCode(A + i, A + j);
      if (NOT_COUNTRIES.has(code) || code.startsWith('X')) continue;
      let name;
      try { name = regionEn.of(code); } catch { continue; }
      if (!name || name === code) continue;
      const k = name.toLowerCase();
      if (!(k in enToISO)) enToISO[k] = code;
      const k2 = k.replace(/ & /g, ' and ');
      if (!(k2 in enToISO)) enToISO[k2] = code;
    }
  }
}

// ISO code for a Proton code ("UK") or an English name; '' when unknown.
function iso(c) {
  if (!c) return '';
  if (/^[A-Z]{2}$/.test(c)) return c === 'UK' ? 'GB' : c;
  if (!enToISO) buildNameMap();
  return enToISO[c.toLowerCase()] || '';
}

function countryName(c) {
  const code = iso(c);
  if (!code) return c || '';
  try { return regionEs.of(code) || c; } catch { return c; }
}

// Some platforms (Windows) have no flag emoji and show two letters instead;
// there we draw a small code badge.
const emojiFlags = (() => {
  try {
    const cv = document.createElement('canvas');
    cv.width = cv.height = 16;
    const ctx = cv.getContext('2d', { willReadFrequently: true });
    ctx.font = '14px "Apple Color Emoji","Segoe UI Emoji","Noto Color Emoji",sans-serif';
    ctx.textBaseline = 'top';
    ctx.fillText('\u{1F1EA}\u{1F1F8}', 0, 0);
    const d = ctx.getImageData(0, 0, 16, 16).data;
    for (let i = 0; i < d.length; i += 4) {
      if (d[i + 3] && (Math.abs(d[i] - d[i + 1]) > 40 || Math.abs(d[i + 1] - d[i + 2]) > 40)) return true;
    }
  } catch { /* assume no */ }
  return false;
})();

function setFlag(el, c) {
  const code = iso(c);
  el.classList.toggle('flag-code', !!code && !emojiFlags);
  el.hidden = !code;
  if (!code) { setText(el, ''); return; }
  setText(el, emojiFlags
    ? String.fromCodePoint(...[...code].map((ch) => 0x1f1e6 + ch.charCodeAt(0) - 65))
    : code);
}

function flagSpan(c) {
  const s = document.createElement('span');
  s.className = 'flag';
  s.setAttribute('aria-hidden', 'true');
  setFlag(s, c);
  return s;
}

const sameCountry = (a, b) => !!a && !!b && (a === b || (!!iso(a) && iso(a) === iso(b)));
const isSpain = (c) => iso(c) === 'ES';

// ---------- Formatting ----------

function bits(bytesPerSec) {
  let v = bytesPerSec * 8;
  for (const unit of ['b/s', 'kb/s', 'Mb/s', 'Gb/s']) {
    if (v < 1000 || unit === 'Gb/s') return `${nf1.format(v)} ${unit}`;
    v /= 1000;
  }
}

function bytes(n) {
  let v = n;
  for (const unit of ['B', 'KB', 'MB', 'GB', 'TB']) {
    if (v < 1000 || unit === 'TB') return `${nf1.format(v)} ${unit}`;
    v /= 1000;
  }
}

// Zero Go times arrive as year 0001: treat anything before 2000 as unknown.
function when(isoTime) {
  const t = Date.parse(isoTime);
  return Number.isFinite(t) && t > 946684800000 ? t : null;
}

function ago(t) {
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return rtf.format(-s, 'second');
  if (s < 3600) return rtf.format(-Math.floor(s / 60), 'minute');
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return m ? `hace ${h} h ${m} min` : `hace ${h} h`;
}

// ---------- Storage (per-viewer convenience only) ----------

const COUNTRY_KEY = 'ytgate.country';
const RECENT_KEY = 'ytgate.recent';

function load(key, fallback) {
  try { const v = localStorage.getItem(key); return v == null ? fallback : JSON.parse(v); } catch { return fallback; }
}
function save(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private mode etc. */ }
}

function remember(country) {
  if (!country) return;
  save(COUNTRY_KEY, country);
  const key = iso(country) || country;
  const list = load(RECENT_KEY, []).filter((k) => typeof k === 'string' && !sameCountry(k, key));
  save(RECENT_KEY, [key, ...list].slice(0, 5));
}

// ---------- API ----------

async function post(path, body = {}) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || 'No se ha podido completar la acción.');
    err.need2fa = !!data.need2fa;
    throw err;
  }
  return data;
}

function toast(text, isError = false) {
  const el = $('toast');
  el.textContent = text;
  el.classList.toggle('is-error', isError);
  el.classList.add('is-on');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.remove('is-on'), isError ? 12000 : 5000);
}
$('toast').addEventListener('click', () => $('toast').classList.remove('is-on'));

// Runs an action with the button marked busy; errors go to `onError` or the toast.
async function run(button, fn, onError) {
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  try {
    await fn();
  } catch (err) {
    if (onError) onError(err); else toast(err.message, true);
  } finally {
    button.disabled = false;
    button.removeAttribute('aria-busy');
    markCurrentServer();
  }
}

function connectTo(body, button, message, country) {
  run(button, async () => {
    await post('api/connect', body);
    remember(country);
    toast(message);
    refreshState();
  });
}

// ---------- Hero ----------

let current = null; // last state received
let lastTone = '';

const serverLabel = (s) => [s.name, s.city].filter(Boolean).join(', ');

// The hero describes where YouTube traffic leaves from. Leaving from home is
// never hidden: fallback, connecting and a connected tunnel that YouTube still
// places in Spain all say "España" in the headline or right under it.
// YouTube answers region US for countries without a local version; with
// relays configured for Albania (US,AL accepted) that US means Albania.
function relayCountry(s, r) {
  const gl = r && r.country;
  if (gl === 'US' && (s.relays.countries || []).includes('AL')) return 'AL';
  return gl || '';
}

const activeRelay = (s) => (s.relays && s.relays.active ? s.relays.list.find((r) => r.addr === s.relays.active) : null);

const PROVIDER = { proton: 'Proton', nordvpn: 'NordVPN' };

// Exit priority: a provider ranked above the relay carries YouTube while its
// tunnel is connected, even if a relay works.
const rank = (s, step) => (s.priority || []).indexOf(step);
const vpnAboveRelay = (s) => rank(s, s.provider) >= 0 && rank(s, s.provider) < rank(s, 'relay');
const relayCarries = (s) => !!activeRelay(s) && !(vpnAboveRelay(s) && s.state === 'connected');
const VPN_STATE = { connected: 'conectada', connecting: 'conectando', fallback: 'caída', disconnected: 'desconectada', standby: 'en reserva' };

function describe(s) {
  const d = describeExit(s);
  if (s.preferred && s.provider !== s.preferred && !d.note && s.state !== 'disconnected' && !relayCarries(s)) {
    d.note = `Usando ${PROVIDER[s.provider]} de respaldo: ${PROVIDER[s.preferred]} va primero en el orden de salida.`;
  }
  return d;
}

function describeExit(s) {
  const r = relayCarries(s) && activeRelay(s);
  if (r) {
    const c = relayCountry(s, r);
    return c
      ? { tone: 'relay', label: 'Por relay', flag: c, text: `YouTube en ${countryName(c)}` }
      : { tone: 'relay', label: 'Por relay', flag: '', text: 'YouTube por relay', note: 'Comprobando qué país ve YouTube…' };
  }
  const d = describeVPN(s);
  if (s.relays && s.relays.enabled && s.relays.list.length && !d.note && s.state !== 'standby') {
    d.note = 'Ningún relay está disponible ahora mismo: YouTube usa la VPN de respaldo.';
  }
  return d;
}

function describeVPN(s) {
  const st = s.state;
  // YouTube falls back to region US for countries without a local version
  // (e.g. Albania); then the GeoIP country is where it really places us.
  const ytRaw = s.exit.youtubeCountry;
  const geo = s.exit.geoCountry;
  const yt = ytRaw === 'US' && geo && geo !== 'US' ? geo : ytRaw;
  const srv = s.server;
  const target = srv.country;
  if (st === 'connected') {
    if (!yt) {
      return { tone: 'vpn', label: 'Conectado por VPN', flag: target,
        text: 'YouTube por VPN', note: `Conectado a ${srv.name || 'la VPN'}. Comprobando qué país ve YouTube…` };
    }
    if (isSpain(yt)) {
      return { tone: 'warn', label: 'Conectado por VPN', flag: 'ES', text: 'YouTube sigue en España',
        note: `El túnel con ${srv.name} está activo, pero YouTube detecta España.` };
    }
    const d = { tone: 'vpn', label: 'Conectado por VPN', flag: yt, text: `YouTube en ${countryName(yt)}` };
    if (target && !sameCountry(yt, target)) d.note = `El servidor está en ${countryName(target)}, pero YouTube te geolocaliza en ${countryName(yt)}.`;
    return d;
  }
  if (st === 'standby') {
    return { tone: 'pending', label: 'VPN en reserva', flag: 'ES', text: 'YouTube en España',
      note: `Ningún relay disponible: conectando la VPN de respaldo${srv.name ? ` (${srv.name})` : ''}…`, noteHome: true };
  }
  if (st === 'connecting') {
    return { tone: 'pending', label: 'Conectando', flag: target,
      text: target ? `Conectando con ${countryName(target)}…` : 'Conectando…',
      note: 'Mientras tanto, YouTube sale por España.', noteHome: true };
  }
  if (st === 'fallback') {
    const hs = when(s.lastHandshake);
    return { tone: 'warn', label: 'VPN caída', flag: 'ES', text: 'YouTube en España',
      note: `El túnel con ${srv.name || 'el servidor'} no responde${hs ? ` (último handshake ${ago(hs)})` : ''}.` };
  }
  return { tone: 'home', label: 'VPN desconectada', flag: 'ES', text: 'YouTube en España',
    note: target ? `Al conectar se usará ${srv.name}, ${countryName(target)}.` : '' };
}

function renderState(s) {
  const prev = current;
  current = s;
  const st = s.state;
  const d = describe(s);
  const hero = $('hero');
  hero.dataset.tone = d.tone;
  hero.dataset.state = st;

  setText($('state-label'), d.label);
  const since = when(s.since);
  setText($('state-since'), since ? `desde ${ago(since)}` : '');
  setFlag($('hl-flag'), d.flag);
  setText($('hl-text'), d.text);
  const note = $('home-note');
  note.hidden = !d.note;
  note.classList.toggle('is-home', !!d.noteHome);
  setText(note, d.note || '');

  if (d.tone + d.text !== lastTone) {
    lastTone = d.tone + d.text;
    setText($('announce'), `${d.label}. ${d.text}`);
  }

  renderFacts(s);

  renderActions(s);
  renderProviders(s);
  renderVPNRow(s);
  renderAccount(s);
  renderAutoSwitch(s);
  renderRelays(s);
  renderBadges(s);
  renderPriority(s);
  renderDNS(s);
  markCurrentServer();

  // Follow the server's country in the picker until the viewer picks one.
  if (groups.length && !userPicked && (!prev || prev.server.country !== s.server.country)) {
    const g = findGroup(s.server.country);
    if (g && g.country !== selected) selectCountry(g.country, false);
  }
}

function fact(row, label, value) {
  $(`f-${row}-row`).hidden = value == null;
  setText($(`f-${row}-dt`), label);
  setText($(`f-${row}`), value ?? '');
}

function renderFacts(s) {
  const st = s.state;
  const r = relayCarries(s) && activeRelay(s);
  if (r) {
    fact('server', 'Relay', r.addr);
    fact('ip', 'Latencia', r.latencyMs ? `${Math.round(r.latencyMs)} ms` : 'midiendo…');
    fact('geo', 'Velocidad medida', r.speed ? bits(r.speed) : 'midiendo…');
    const prov = PROVIDER[s.provider] || '';
    const vpn = s.server.name ? `${prov} ${s.server.name}, ${VPN_STATE[st] || st}`.trim() : `${prov} ${VPN_STATE[st] || st}`.trim();
    fact('hs', 'VPN de respaldo', vpn);
    return;
  }
  const showServer = st !== 'disconnected' && s.server.name;
  fact('server', 'Servidor', showServer ? `${PROVIDER[s.provider] || ''} ${serverLabel(s.server)}`.trim() : null);
  fact('ip', 'IP de salida', s.exit.ip || 'comprobando…');
  fact('geo', 'País según Cloudflare', s.exit.geoCountry ? countryName(s.exit.geoCountry) : 'comprobando…');
  const hs = when(s.lastHandshake);
  fact('hs', 'Último handshake', st === 'disconnected' ? null : hs ? ago(hs) : 'todavía no');
}

function setButton(btn, cls, text, action) {
  btn.hidden = false;
  if (btn.disabled) return; // busy: keep its label until the action ends
  btn.className = `btn ${cls}`;
  setText(btn, text);
  btn.dataset.action = action;
}

// The hero only offers an action when one is needed; connecting and
// disconnecting the VPN live in the VPN tab.
function renderActions(s) {
  const p = $('primary');
  const name = s.server.name;
  $('secondary').hidden = true;
  p.hidden = true;
  if (relayCarries(s)) return;
  if (s.state === 'fallback') setButton(p, 'btn-on-warn', name ? `Reintentar con ${name}` : 'Reintentar', 'retry');
  else if (s.state === 'disconnected') setButton(p, 'btn-go', name ? `Conectar con ${name}` : 'Conectar la VPN', 'connect');
}

function renderVPNRow(s) {
  const st = s.state;
  const status = $('vpn-status');
  status.dataset.state = st;
  const since = when(s.since);
  for (const b of document.querySelectorAll('.provider-opt')) {
    b.setAttribute('aria-checked', String(b.dataset.provider === viewed()));
    const tag = b.querySelector('.prov-tag');
    const inUse = b.dataset.provider === s.provider;
    tag.hidden = !inUse;
    setText(tag, inUse ? 'en uso' : '');
  }
  const prov = PROVIDER[s.provider] || 'VPN';
  status.replaceChildren(
    s.server.name ? `${prov} ${s.server.name}, ${VPN_STATE[st] || st}` : `${prov} ${VPN_STATE[st] || st}`,
    el('span', 'since', since ? ` · desde ${ago(since)}` : ''));
  const t = $('vpn-toggle');
  if (st === 'disconnected') setButton(t, 'btn-go', 'Conectar', 'connect');
  else if (st === 'fallback') setButton(t, 'btn-line', 'Reintentar', 'retry');
  else setButton(t, 'btn-line', 'Desconectar', 'disconnect');
}

function heroAction(e) {
  const btn = e.currentTarget;
  const action = btn.dataset.action;
  const name = current?.server.name || '';
  if (action === 'relays-off') {
    run(btn, async () => {
      await post('api/relays', { enabled: false });
      toast('Relays desactivados. YouTube sale por la VPN.');
      refreshState();
    });
    return;
  }
  if (action === 'disconnect') {
    run(btn, async () => {
      await post('api/disconnect');
      toast('VPN desconectada. YouTube sale por España.');
      refreshState();
    });
  } else {
    const body = action === 'retry' && name ? { server: name } : {};
    connectTo(body, btn, name ? `Conectando con ${name}…` : 'Conectando con el último servidor…', current?.server.country);
  }
}
$('primary').addEventListener('click', heroAction);
$('vpn-toggle').addEventListener('click', heroAction);
$('secondary').addEventListener('click', heroAction);

// ---------- Relays ----------

function relayProblem(s, r) {
  if (!r.known) return 'comprobando…';
  if (!r.up) return `no responde${r.err ? `: ${r.err}` : ''}`;
  if (r.captcha) return 'Google le pide CAPTCHA';
  if (r.country && !r.usable) return `YouTube lo sitúa en ${countryName(r.country)}`;
  return '';
}

function renderRelays(s) {
  const rs = s.relays || { list: [], manual: [], countries: [] };
  const sw = $('relays-enabled');
  if (!sw.hasAttribute('aria-busy')) sw.checked = !!rs.enabled;
  const kv = $('keep-vpn');
  if (!kv.hasAttribute('aria-busy')) kv.checked = !!s.keepVpn;
  kv.disabled = !rs.enabled;
  setText($('relays-aside'), rs.doh ? 'descubiertos por DoH cada 10 min' : '');
  const usable = rs.list.filter((r) => r.usable).length;
  let note;
  if (!rs.enabled) note = 'Desactivados: YouTube sale por la VPN.';
  else if (rs.active) note = `YouTube sale por ${rs.active}. Si deja de responder, pasa a otro relay y, si no queda ninguno, a la VPN. Solo cambia al más rápido cuando nadie está viendo YouTube.`;
  else if (rs.list.length) note = 'Ningún relay disponible: YouTube usa la VPN de respaldo.';
  else note = '';
  setText($('relays-note'), note);
  $('relays-note').hidden = !note;
  $('relays-empty').hidden = rs.list.length > 0;

  const ul = $('relay-list');
  const items = rs.list.map((r) => {
    const problem = relayProblem(s, r);
    const li = el('li', `relay ${!r.known ? 'is-unknown' : problem ? 'is-bad' : 'is-ok'}${r.active ? ' is-active' : ''}`);
    const dot = el('span', 'relay-dot');
    dot.setAttribute('aria-hidden', 'true');
    const main = el('span', 'relay-main');
    const addr = el('span', 'relay-addr', r.addr);
    if (r.active) addr.append(el('span', 'relay-badge', 'en uso'));
    const src = { doh: 'DoH', manual: 'manual', 'doh+manual': 'DoH y manual' }[r.source] || r.source;
    const c = relayCountry(s, r);
    const meta = problem || [src, c && countryName(c), r.latencyMs && `${Math.round(r.latencyMs)} ms`].filter(Boolean).join(' · ');
    main.append(addr, el('span', 'relay-meta', meta));
    const speed = el('span', 'relay-speed');
    if (r.speed) {
      speed.append(el('strong', 'num', bits(r.speed)));
      const m = when(r.measuredAt);
      if (m) speed.append(ago(m));
    } else {
      speed.append(r.up ? 'sin medir' : '');
    }
    li.append(dot, main, speed);
    return li;
  });
  ul.replaceChildren(...items);

  const ta = $('relays-input');
  if (document.activeElement !== ta && !$('relays-form').dataset.dirty) ta.value = (rs.manual || []).join('\n');
}

$('relays-enabled').addEventListener('change', async (e) => {
  const sw = e.currentTarget;
  const on = sw.checked;
  sw.setAttribute('aria-busy', 'true');
  try {
    await post('api/relays', { enabled: on });
    toast(on ? 'Relays activados.' : 'Relays desactivados. YouTube sale por la VPN.');
    await refreshState();
  } catch (err) {
    sw.checked = !on;
    toast(err.message, true);
  } finally {
    sw.removeAttribute('aria-busy');
  }
});

$('keep-vpn').addEventListener('change', async (e) => {
  const sw = e.currentTarget;
  const on = sw.checked;
  sw.setAttribute('aria-busy', 'true');
  try {
    await post('api/keep-vpn', { enabled: on });
    toast(on ? 'La VPN se quedará conectada.' : 'La VPN quedará en reserva mientras los relays funcionen.');
    await refreshState();
  } catch (err) {
    sw.checked = !on;
    toast(err.message, true);
  } finally {
    sw.removeAttribute('aria-busy');
  }
});

$('relays-input').addEventListener('input', () => { $('relays-form').dataset.dirty = '1'; });

$('relays-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const manual = $('relays-input').value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  showFormError(form, null);
  run(form.querySelector('button'), async () => {
    await post('api/relays', { manual });
    delete form.dataset.dirty;
    toast('Relays guardados.');
    refreshState();
  }, (err) => showFormError(form, err));
});

// ---------- Automatic switch ----------

function renderAutoSwitch(s) {
  const sw = $('auto-switch');
  if (!sw.hasAttribute('aria-busy')) sw.checked = !!s.autoSwitch; // not while the POST is on its way
  const a = s.lastAutoSwitch;
  const at = a && when(a.at);
  const line = $('auto-last');
  line.hidden = !at;
  setText(line, at ? `Cambiado solo de ${a.from} (${a.fromLoad} %) a ${a.to} (${a.toLoad} %) ${ago(at)}` : '');
}

$('auto-switch').addEventListener('change', async (e) => {
  const sw = e.currentTarget;
  const on = sw.checked;
  sw.setAttribute('aria-busy', 'true');
  try {
    await post('api/auto-switch', { enabled: on });
    toast(on ? 'Cambio automático activado.' : 'Cambio automático desactivado.');
  } catch (err) {
    sw.checked = !on;
    toast(err.message, true);
  } finally {
    sw.removeAttribute('aria-busy');
  }
});

// ---------- Countries and servers ----------

let groups = [];
// VPN providers the tab can set up, and whether each has credentials.
const PROVIDERS = ['proton', 'nordvpn'];
const hasCreds = (s, p) => p === 'nordvpn'
  ? !!(s.nord && s.nord.loggedIn)
  : s.account.loggedIn || (s.provider === 'proton' && s.keySource === 'manual');
const configured = (s) => PROVIDERS.filter((p) => hasCreds(s, p));

// Provider whose account and servers the VPN tab shows. Without a choice it
// is the one in use, or else the first set up; '' (none set up) shows the
// provider picker.
let viewProv = '';
const viewed = () => {
  if (viewProv) return viewProv;
  const conf = current ? configured(current) : [];
  return conf.includes(current?.provider) ? current.provider : conf[0] || '';
};
let selected = '';
let userPicked = false;
let showAll = false;
const VISIBLE = 6;

const findGroup = (c) => groups.find((g) => g.country === c) || groups.find((g) => sameCountry(g.country, c));

async function loadServers() {
  let data;
  const prov = viewed();
  if (!prov) return; // nothing set up yet: the picker shows instead
  try { data = await (await fetch(`api/servers?provider=${encodeURIComponent(prov)}`)).json(); } catch { return; }
  if (prov !== viewed()) return; // the viewer switched provider meanwhile
  if (!Array.isArray(data)) return;
  for (const g of data) g.servers = uniqueServers(g.servers || []);
  groups = data.sort((a, b) => collator.compare(countryName(a.country), countryName(b.country)));
  $('servers-note').hidden = !groups.length || !groups.every((g) => g.servers.every((s) => s.load < 0));

  let want = findGroup(selected);
  if (!userPicked || !want) {
    const recents = load(RECENT_KEY, []);
    want = (current && findGroup(current.server.country))
      || findGroup(load(COUNTRY_KEY, ''))
      || (recents.length && findGroup(recents[0]))
      || groups[0];
  }
  selectCountry(want ? want.country : '', false);
  if ($('country-dialog').open) renderCountryList();
  if (document.body.dataset.tab === 'estadisticas') loadStats(); // flags need the list
}

function selectCountry(country, byUser) {
  if (byUser) { userPicked = true; remember(country); }
  if (country !== selected) showAll = false;
  selected = country;
  const g = findGroup(country);
  const btn = $('country-btn');
  btn.disabled = !g;
  setFlag($('cb-flag'), g ? g.country : '');
  setText($('cb-name'), g ? countryName(g.country) : 'No hay países disponibles');
  setText($('cb-count'), g ? `${g.servers.length} ${g.servers.length === 1 ? 'servidor' : 'servidores'}` : '');
  btn.setAttribute('aria-label', g ? `País: ${countryName(g.country)}. Cambiar de país` : 'Cambiar de país');
  const fast = $('fastest');
  if (!fast.hasAttribute('aria-busy')) fast.disabled = !g;
  fast.setAttribute('aria-label', g ? `Conectar al más rápido de ${countryName(g.country)}` : 'Conectar al más rápido');
  renderServers();
}

const FEATURES = [
  ['streaming', 'i-stream', 'Streaming'],
  ['secureCore', 'i-secure', 'Secure Core'],
  ['p2p', 'i-p2p', 'P2P'],
];

function svgIcon(id, label) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', 'ico');
  if (label) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
    const title = document.createElementNS(NS, 'title');
    title.textContent = label;
    svg.append(title);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', `#${id}`);
  svg.append(use);
  return svg;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// Secure Core servers ("CH-US#3": entry in Switzerland, Iceland or Sweden)
// hop through a second country: slower, so they go after the regular ones
// when the load does not decide.
const isSecureCore = (s) => s.secureCore || /^(CH|IS|SE)-[A-Z]{2}#/.test(s.name);
const byLoad = (a, b) => {
  const la = a.load < 0 ? 1e9 : a.load;
  const lb = b.load < 0 ? 1e9 : b.load;
  return la - lb || isSecureCore(a) - isSecureCore(b) || collator.compare(a.name, b.name);
};

// The lists can repeat a server name (one entry per entry IP); show it once.
function uniqueServers(list) {
  const seen = new Set();
  return list.filter((s) => !seen.has(s.name) && seen.add(s.name));
}

function renderServers() {
  const g = findGroup(selected);
  const all = g ? [...g.servers].sort(byLoad) : [];
  const known = all.some((s) => s.load >= 0);
  const curName = current && current.state !== 'disconnected' && viewed() === current.provider ? current.server.name : '';
  let shown = showAll ? all : all.slice(0, VISIBLE);
  const cur = all.find((s) => s.name === curName);
  if (cur && !shown.includes(cur)) shown = [cur, ...shown.slice(0, VISIBLE - 1)];

  const used = new Set();
  const items = shown.map((s) => {
    const li = el('li', 'srv-item');
    li.dataset.name = s.name;
    const btn = el('button', 'srv');
    btn.type = 'button';

    const main = el('span', 'srv-main');
    const name = el('span', 'srv-name');
    name.append(el('span', 'sr-only srv-verb', 'Conectar a '), s.name);
    const feats = FEATURES.filter(([k]) => s[k]);
    feats.forEach(([k]) => used.add(k));
    if (feats.length) {
      const f = el('span', 'srv-feats');
      f.append(...feats.map(([, id, label]) => svgIcon(id, label)));
      name.append(f);
    }
    const city = el('span', 'srv-city', s.city || '');
    main.append(name, city);
    btn.append(main);

    if (known) {
      const load = el('span', 'srv-load');
      if (s.load >= 0) {
        const bar = el('span', s.load >= 80 ? 'bar is-high' : 'bar');
        bar.setAttribute('aria-hidden', 'true');
        const fill = el('span');
        fill.style.inlineSize = `${Math.max(4, Math.min(100, s.load))}%`;
        bar.append(fill);
        load.append(el('span', 'sr-only', 'Carga '), bar, el('span', 'num', `${s.load} %`));
      } else {
        load.append(el('span', 'srv-unknown', 'sin dato'));
      }
      btn.append(load);
    }
    const tail = el('span', 'srv-tail');
    tail.append(el('span', 'srv-badge', 'En uso'), svgIcon('i-go'));
    btn.append(tail);

    btn.addEventListener('click', () => connectTo({ server: s.name, provider: viewed() }, btn, `Conectando con ${PROVIDER[viewed()]} ${s.name}…`, g.country));
    li.append(btn);
    return li;
  });
  $('server-list').replaceChildren(...items);
  $('h-servers').hidden = !items.length;

  const more = $('more-servers');
  more.hidden = all.length <= VISIBLE;
  setText(more, showAll ? 'Mostrar menos' : `Ver los ${all.length} servidores`);
  more.setAttribute('aria-expanded', String(showAll));

  const legend = $('legend');
  const feats = FEATURES.filter(([k]) => used.has(k));
  legend.hidden = !feats.length;
  legend.replaceChildren(...feats.map(([, id, label]) => {
    const s = el('span');
    s.append(svgIcon(id), label);
    return s;
  }));
  markCurrentServer();
}

function markCurrentServer() {
  const name = current && current.state !== 'disconnected' && viewed() === current.provider ? current.server.name : '';
  for (const li of $('server-list').children) {
    const on = li.dataset.name === name;
    li.classList.toggle('is-current', on);
    const b = li.querySelector('button');
    if (!b.hasAttribute('aria-busy')) b.disabled = on;
    li.querySelector('.srv-verb').hidden = on; // the visible "En uso" badge names it
    setText(li.querySelector('.srv-badge'), current && current.state === 'standby' ? 'En reserva' : 'En uso');
  }
}

$('more-servers').addEventListener('click', () => { showAll = !showAll; renderServers(); });

$('fastest').addEventListener('click', (e) => {
  const g = findGroup(selected);
  if (!g) return;
  connectTo({ country: g.country, provider: viewed() }, e.currentTarget,
    `Conectando con el servidor más rápido de ${PROVIDER[viewed()]} en ${countryName(g.country)}…`, g.country);
});

// ---------- Country dialog ----------

const dialog = $('country-dialog');
const search = $('country-search');
const fold = (t) => t.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();

function countryItem(g) {
  const li = el('li');
  const b = el('button', 'country');
  b.type = 'button';
  const on = g.country === selected;
  if (on) b.setAttribute('aria-current', 'true');
  b.append(flagSpan(g.country), el('span', 'country-name', countryName(g.country)),
    el('span', 'country-count num', String(g.servers.length)));
  if (on) b.append(svgIcon('i-check'));
  b.setAttribute('aria-label', `${countryName(g.country)}, ${g.servers.length} servidores`);
  b.addEventListener('click', () => {
    selectCountry(g.country, true);
    dialog.close();
  });
  li.append(b);
  return li;
}

function renderCountryList() {
  const q = fold(search.value.trim());
  const match = (g) => !q || fold(countryName(g.country)).includes(q) || fold(g.country).includes(q);

  const seen = new Set();
  const recent = [];
  for (const c of [current?.server.country, ...load(RECENT_KEY, [])]) {
    const g = c && findGroup(c);
    if (g && !seen.has(g.country)) { seen.add(g.country); recent.push(g); }
  }
  $('recent-group').hidden = !!q || !recent.length;
  $('recent-list').replaceChildren(...recent.slice(0, 5).map(countryItem));

  const all = groups.filter(match);
  $('all-list').replaceChildren(...all.map(countryItem));
  $('h-all').hidden = !all.length;
  const none = $('no-match');
  none.hidden = all.length > 0;
  setText(none, `Ningún país coincide con «${search.value.trim()}».`);
}

$('country-btn').addEventListener('click', () => {
  search.value = '';
  renderCountryList();
  dialog.showModal();
  // On phones the keyboard would hide the recent countries; focus the search
  // only with a mouse.
  if (matchMedia('(pointer: fine)').matches) search.focus();
  const on = dialog.querySelector('#all-list [aria-current]');
  if (on) on.scrollIntoView({ block: 'center' });
  dialog.querySelector('.sheet-body').scrollTop = 0;
});

search.addEventListener('input', () => {
  renderCountryList();
  dialog.querySelector('.sheet-body').scrollTop = 0;
});
search.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return;
  const first = $('all-list').querySelector('button');
  if (first) first.click();
});

// Light dismiss where <dialog closedby> is missing (Safari).
if (!('closedBy' in HTMLDialogElement.prototype)) {
  const outside = (e) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener('pointerdown', (e) => { pressedOutside = outside(e); });
  dialog.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e)) dialog.close(); });
}

// ---------- Traffic ----------

const SAMPLES = 300; // 5 minutes at one event per second
const rateHistory = { relay: [], tunnel: [], direct: [] };

function areaPath(top, base, max) {
  const n = top.length;
  if (!n) return '';
  // Until five minutes have passed, stretch the history over at least a minute.
  const span = Math.max(60, n);
  const x = (i) => ((span - n + i) * 300) / (span - 1);
  const y = (v) => 47 - (v / max) * 44;
  let d = `M${x(0)},${y(base[0])}`;
  for (let i = 0; i < n; i++) d += `L${x(i)},${y(top[i])}`;
  for (let i = n - 1; i >= 0; i--) d += `L${x(i)},${y(base[i])}`;
  return `${d}Z`;
}

function renderTraffic(ev) {
  for (const k of ['relay', 'tunnel', 'direct']) {
    rateHistory[k].push(ev.rateRx[k] || 0);
    if (rateHistory[k].length > SAMPLES) rateHistory[k].shift();
  }
  const { relay, tunnel, direct } = rateHistory;
  const stacked = tunnel.map((v, i) => v + direct[i]);
  const stackedAll = stacked.map((v, i) => v + relay[i]);
  const peak = Math.max(0, ...stackedAll);
  // Round the scale up to 1, 2 or 5 × 10^n bits so the label reads cleanly.
  let max = 125000; // 1 Mb/s floor
  if (peak > max) {
    const b = peak * 8;
    const p = 10 ** Math.floor(Math.log10(b));
    max = ([1, 2, 5, 10].find((m) => m * p >= b) * p) / 8;
  }
  const empty = peak === 0;
  $('spark').classList.toggle('is-empty', empty);
  $('spark-empty').hidden = !empty;
  $('area-direct').setAttribute('d', empty ? '' : areaPath(direct, tunnel.map(() => 0), max));
  $('area-tunnel').setAttribute('d', empty ? '' : areaPath(stacked, direct, max));
  $('area-relay').setAttribute('d', empty ? '' : areaPath(stackedAll, stacked, max));
  setText($('spark-max'), empty ? '' : `escala ${bits(max)}`);
  const span = Math.max(60, tunnel.length);
  setText($('spark-span'), span <= 60 ? 'Bajada, último minuto' : `Bajada, últimos ${Math.round(span / 60)} min`);

  setText($('r-relay'), bits(ev.rateRx.relay || 0));
  setText($('r-tunnel'), bits(ev.rateRx.tunnel));
  setText($('r-direct'), bits(ev.rateRx.direct));
  document.querySelector('.rate.is-home').classList.toggle('is-active', ev.rateRx.direct > 0);
  setText($('r-up'), bits(ev.rateTx.tunnel + ev.rateTx.direct + (ev.rateTx.relay || 0)));
  setText($('r-conns'), ev.activeConns);
}

function renderClients(clients) {
  const tbody = $('clients');
  const rows = [...clients].sort((a, b) => collator.compare(a.ip, b.ip));
  // Reuse rows: rebuilding them every second would reset text selection.
  while (tbody.rows.length > rows.length) tbody.deleteRow(-1);
  rows.forEach((c, i) => {
    const tr = tbody.rows[i] || tbody.insertRow();
    const cells = [c.ip, c.conns, bytes(c.rx), bytes(c.tx)];
    cells.forEach((text, j) => {
      const td = tr.cells[j] || tr.insertCell();
      if (j > 0) td.className = 'r num';
      setText(td, text);
    });
  });
  $('clients-table').hidden = !rows.length;
  $('clients-empty').hidden = rows.length > 0;
}

function localDate(d = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function serverCountry(name) {
  for (const g of groups) if (g.servers.some((s) => s.name === name)) return g.country;
  return '';
}

// Each byServer key is a Proton server, "direct" or "relay:<ip>".
const exitOf = (name) => (name === 'direct' ? 'home' : name.startsWith('relay:') ? 'relay' : 'vpn');

function byExit(day) {
  const out = { relay: 0, vpn: 0, home: 0 };
  for (const [name, t] of Object.entries(day.byServer || {})) out[exitOf(name)] += t.rx;
  return out;
}

const dayFmt = new Intl.DateTimeFormat('es-ES', { weekday: 'short', day: 'numeric' });
const dayShort = new Intl.DateTimeFormat('es-ES', { weekday: 'narrow' });

function renderToday(today) {
  setText($('t-rx'), bytes(today.rx));
  setText($('t-tx'), bytes(today.tx));
  const entries = Object.entries(today.byServer || {})
    .map(([name, t]) => [name, t.rx + t.tx])
    .filter(([, v]) => v > 0)
    .sort((a, b) => b[1] - a[1]);
  const top = entries.length ? entries[0][1] : 1;
  const items = entries.map(([name, v]) => {
    const kind = exitOf(name);
    const li = el('li', `is-${kind}`);
    const label = el('span', 'bs-label');
    if (kind === 'home') label.append(flagSpan('ES'), 'Directo por España');
    else if (kind === 'relay') label.append(`Relay ${name.slice(6)}`);
    else label.append(flagSpan(serverCountry(name)), name);
    const bar = el('span', 'bs-bar');
    bar.setAttribute('aria-hidden', 'true');
    const fill = el('span');
    fill.style.inlineSize = `${Math.max(2, (v / top) * 100)}%`;
    bar.append(fill);
    li.append(label, el('span', 'bs-val num', bytes(v)), bar);
    return li;
  });
  $('t-servers').replaceChildren(...items);
  $('t-empty').hidden = items.length > 0;
}

function renderDays(days) {
  const byDate = new Map(days.map((d) => [d.date, d]));
  const list = [];
  for (let i = 13; i >= 0; i--) {
    const d = new Date();
    d.setHours(12, 0, 0, 0);
    d.setDate(d.getDate() - i);
    const day = byDate.get(localDate(d)) || { rx: 0, byServer: {} };
    list.push({ date: d, today: i === 0, ...byExit(day) });
  }
  const max = Math.max(1, ...list.map((d) => d.relay + d.vpn + d.home));
  const cols = list.map((d) => {
    const total = d.relay + d.vpn + d.home;
    const col = el('div', `day${total ? '' : ' is-empty'}${d.today ? ' is-today' : ''}`);
    col.title = `${dayFmt.format(d.date)}: ${bytes(total)}`;
    const bar = el('div', 'day-bar');
    bar.style.height = `${(total / max) * 100}%`;
    for (const k of ['relay', 'vpn', 'home']) {
      if (!d[k]) continue;
      const seg = el('span', `is-${k}`);
      seg.style.height = `${(d[k] / total) * 100}%`;
      bar.append(seg);
    }
    col.append(bar, el('span', 'day-label', d.today ? 'hoy' : dayShort.format(d.date)));
    return col;
  });
  $('days-chart').replaceChildren(...cols);

  const withData = list.filter((d) => d.relay + d.vpn + d.home > 0);
  const note = $('days-note');
  note.hidden = withData.length > 2;
  setText(note, withData.length <= 2 ? 'El histórico se va llenando: se guarda un resumen por día durante 90 días.' : '');

  const rows = [...withData].reverse().map((d) => {
    const tr = document.createElement('tr');
    if (d.today) tr.className = 'is-today';
    const cells = [d.today ? 'Hoy' : dayFmt.format(d.date), bytes(d.relay), bytes(d.vpn), bytes(d.home), bytes(d.relay + d.vpn + d.home)];
    cells.forEach((text, j) => {
      const td = tr.insertCell();
      if (j > 0) td.className = 'r num';
      setText(td, text);
    });
    return tr;
  });
  $('days-rows').replaceChildren(...rows);
  $('days-table').hidden = !rows.length;
}

async function loadStats() {
  let days;
  try { days = await (await fetch('api/stats')).json(); } catch { return; }
  if (!Array.isArray(days)) return;
  renderToday(days.find((d) => d.date === localDate()) || { rx: 0, tx: 0, byServer: {} });
  renderDays(days);
}

// ---------- Account ----------

let need2fa = false;

function showFormError(form, err) {
  const p = form.querySelector('.form-error');
  p.textContent = err ? err.message : '';
  p.hidden = !err;
}

// Providers: none set up shows a picker; one set up shows only that one and a
// link to add the other; both show the switch. Viewing a provider without
// credentials shows only its sign-in, with a way back.
function renderProviders(s) {
  const conf = configured(s);
  const v = viewed();
  const setup = !!v && conf.includes(v);
  $('prov-pick').hidden = !!v;
  $('place').hidden = !setup;
  document.querySelector('.provider').hidden = conf.length < 2;
  $('prov-add').hidden = conf.length !== 1;
  const back = $('prov-back');
  back.hidden = !v || setup;
  setText(back, conf.length ? `Cancelar y volver a ${PROVIDER[conf[0]]}` : 'Elegir otro proveedor');
}

function showProvider(p) {
  viewProv = p;
  userPicked = false;
  if (current) { renderProviders(current); renderVPNRow(current); renderAccount(current); }
  loadServers();
}

for (const b of document.querySelectorAll('.pick-opt')) {
  b.addEventListener('click', () => {
    showProvider(b.dataset.provider);
    const first = b.dataset.provider === 'nordvpn' ? $('nord-token') : $('login-user');
    first.focus();
  });
}
$('prov-back').addEventListener('click', () => showProvider(''));
$('prov-add').addEventListener('click', () => {
  const rest = PROVIDERS.filter((p) => !hasCreds(current, p));
  showProvider(rest[0] || '');
  (rest[0] === 'nordvpn' ? $('nord-token') : $('login-user')).focus();
});

function renderAccount(s) {
  const box = $('account');
  if (!viewed()) {
    box.dataset.mode = 'signin';
    for (const id of ['signin', 'session', 'nord-signin', 'nord-session', 'nord-error', 'manual']) $(id).hidden = true;
    setText($('key-source'), '');
    $('key-source').dataset.source = 'none';
    return;
  }
  const nord = viewed() === 'nordvpn';
  const n = s.nord || {};
  $('nord-signin').hidden = !nord || n.loggedIn;
  $('nord-session').hidden = !nord || !n.loggedIn;
  $('nord-error').hidden = !nord || !n.error;
  setText($('nord-error'), n.error || '');
  $('manual').hidden = nord;
  if (nord) {
    $('account').dataset.mode = n.loggedIn ? 'line' : 'signin';
    $('signin').hidden = true;
    $('session').hidden = true;
    setText($('key-source'), n.loggedIn ? 'Clave WireGuard: NordLynx de tu cuenta' : '');
    $('key-source').dataset.source = n.loggedIn ? 'nordvpn' : 'none';
    return;
  }
  const a = s.account;
  if (a.loggedIn) need2fa = false;
  box.dataset.mode = a.loggedIn ? 'line' : 'signin';
  $('signin').hidden = a.loggedIn;
  $('session').hidden = !a.loggedIn;
  setText($('username'), a.username);
  $('login').hidden = a.loggedIn || need2fa;
  $('twofa').hidden = a.loggedIn || !need2fa;
  for (const id of ['account-error', 'session-error']) {
    const show = !!a.error && (id === 'session-error') === a.loggedIn;
    $(id).hidden = !show;
    setText($(id), show ? a.error : '');
  }
  const src = { proton: 'de Proton', manual: 'manual' };
  const ks = $('key-source');
  const key = s.provider === 'proton' ? s.keySource : a.loggedIn ? 'proton' : '';
  setText(ks, `Clave WireGuard: ${src[key] || (s.provider === 'proton' ? 'ninguna' : 'la de Proton al usarla')}`);
  ks.dataset.source = key || 'none';
}

$('login').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const user = $('login-user').value.trim();
  const pass = $('login-pass');
  const password = pass.value;
  pass.value = ''; // never keep the password around
  showFormError(form, null);
  run(form.querySelector('button[type=submit]'), async () => {
    await post('api/login', { username: user, password });
    toast('Sesión iniciada.');
    await refreshState();
    loadServers();
  }, (err) => {
    if (err.need2fa) {
      need2fa = true;
      $('login').hidden = true;
      $('twofa').hidden = false;
      $('twofa-code').focus();
      return;
    }
    showFormError(form, err);
    pass.focus();
  });
});

$('twofa').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const code = $('twofa-code');
  showFormError(form, null);
  run(form.querySelector('button[type=submit]'), async () => {
    await post('api/2fa', { code: code.value });
    code.value = '';
    need2fa = false;
    toast('Sesión iniciada.');
    await refreshState();
    loadServers();
  }, (err) => showFormError(form, err));
});

$('twofa-back').addEventListener('click', () => {
  need2fa = false;
  $('twofa-code').value = '';
  showFormError($('twofa'), null);
  $('twofa').hidden = true;
  $('login').hidden = false;
  $('login-pass').focus();
});

$('logout').addEventListener('click', (e) => {
  run(e.currentTarget, async () => {
    await post('api/logout');
    toast('Sesión cerrada.');
    viewProv = '';
    await refreshState();
    loadServers();
  });
});

// The provider switch only chooses what the VPN tab shows; which provider
// carries traffic follows the exit priority in Settings.
for (const b of document.querySelectorAll('.provider-opt')) {
  b.addEventListener('click', () => {
    if (b.dataset.provider !== viewed()) showProvider(b.dataset.provider);
  });
}

$('nord-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const input = $('nord-token');
  const token = input.value;
  input.value = '';
  showFormError(form, null);
  run(form.querySelector('button[type=submit]'), async () => {
    await post('api/nord/login', { token });
    toast('Cuenta de NordVPN conectada.');
    await refreshState();
    loadServers();
  }, (err) => showFormError(form, err));
});

$('nord-logout').addEventListener('click', (e) => {
  run(e.currentTarget, async () => {
    await post('api/nord/logout');
    toast('Token de NordVPN quitado.');
    viewProv = '';
    await refreshState();
    loadServers();
  });
});

$('manual-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const key = $('manual-key');
  const privateKey = key.value;
  key.value = '';
  showFormError(form, null);
  run(form.querySelector('button'), async () => {
    await post('api/manual-key', { privateKey });
    toast('Clave manual guardada.');
    $('manual').open = false;
    await refreshState();
    loadServers();
  }, (err) => showFormError(form, err));
});

// ---------- DNS server for devices away from home ----------

let dnsKind = null; // kind picked but not saved yet (null = the saved one)
let dnsListed = false; // the server list has been loaded once

// dnsLine describes the sync for the status boxes: text and tone.
function dnsLine(d) {
  if (!d.kind) return null;
  const where = d.serverName ? `«${d.serverName}»` : 'el servidor';
  if (d.err) return { tone: 'warn', text: `AdGuard DNS: ${d.err} Se reintenta solo.` };
  const t = when(d.lastSync);
  if (!t) return { tone: 'idle', text: `AdGuard DNS ${where}: sincronizando…` };
  const since = ago(t);
  if (!d.relay) return { tone: 'idle', text: `AdGuard DNS ${where}: sin relay que funcione, salen directos (comprobado ${since}).` };
  return { tone: 'ok', text: `AdGuard DNS ${where} apunta al relay ${d.relay} (comprobado ${since}).` };
}

function renderDNS(s) {
  const d = s.dnsServer || {};
  const kind = dnsKind ?? d.kind;
  for (const b of document.querySelectorAll('.dns-opt')) b.setAttribute('aria-checked', String(b.dataset.kind === kind));
  $('dns-form').hidden = kind !== 'adguard-dns';
  $('dns-key').placeholder = d.hasKey ? 'Guardada (vacía = mantenerla)' : 'Pega la API key';
  $('dns-off').hidden = !d.kind;

  const sel = $('dns-server');
  if (d.serverId && ![...sel.options].some((o) => o.value === d.serverId)) {
    sel.replaceChildren(new Option(d.serverName || d.serverId, d.serverId, true, true));
  }
  if (!dnsListed && d.hasKey && kind === 'adguard-dns') {
    dnsListed = true;
    loadDNSServers('', true);
  }

  const line = dnsLine(d);
  for (const p of [$('dns-status'), $('relays-dns')]) {
    p.hidden = !line;
    if (!line) continue;
    p.dataset.tone = line.tone;
    setText(p, line.text);
  }
  if (!d.kind) badge($('tb-dns'), '', '');
  else if (d.err) badge($('tb-dns'), 'error', 'warn');
  else badge($('tb-dns'), d.relay ? 'activo' : '', d.relay ? 'ok' : '');
}

async function loadDNSServers(apiKey, quiet) {
  const sel = $('dns-server');
  const keep = sel.value;
  let list;
  try {
    list = await post('api/dns-server/servers', { apiKey });
  } catch (err) {
    if (!quiet) showFormError($('dns-form'), err);
    return;
  }
  showFormError($('dns-form'), null);
  if (!Array.isArray(list) || !list.length) {
    sel.replaceChildren(new Option('No hay servidores en la cuenta', ''));
    return;
  }
  sel.replaceChildren(...list.map((v) => {
    const n = v.devices === 1 ? '1 dispositivo' : `${v.devices} dispositivos`;
    return new Option(`${v.name} · ${n}`, v.id);
  }));
  sel.value = list.some((v) => v.id === keep) ? keep : (list.find((v) => v.default) || list[0]).id;
}

for (const b of document.querySelectorAll('.dns-opt')) {
  b.addEventListener('click', () => {
    if (b.disabled) return;
    dnsKind = b.dataset.kind;
    if (current) renderDNS(current);
    $('dns-key').focus();
  });
}

$('dns-load').addEventListener('click', (e) => {
  run(e.currentTarget, () => loadDNSServers($('dns-key').value.trim(), false));
});

$('dns-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const key = $('dns-key');
  showFormError(form, null);
  run(form.querySelector('button[type=submit]'), async () => {
    await post('api/dns-server', { kind: 'adguard-dns', apiKey: key.value.trim(), serverId: $('dns-server').value });
    key.value = '';
    dnsKind = null;
    toast('Guardado. YTGate escribe la regla en unos segundos.');
    await refreshState();
  }, (err) => showFormError(form, err));
});

$('dns-off').addEventListener('click', (e) => {
  run(e.currentTarget, async () => {
    await post('api/dns-server', { kind: '' });
    dnsKind = null;
    toast('Sincronización desactivada. YTGate quita su bloque de reglas.');
    await refreshState();
  });
});

// ---------- Settings: exit priority ----------

const STEP = { relay: 'Relay SNI', nordvpn: 'NordVPN', proton: 'Proton VPN' };
let prioOrder = []; // order as shown
let prioDrag = null;
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

// Which step carries YouTube now ('' = directly from home).
function carrying(s) {
  if (relayCarries(s)) return 'relay';
  return s.state === 'connected' ? s.provider : '';
}

function stepInfo(step, s) {
  const using = carrying(s) === step;
  if (step === 'relay') {
    const rs = s.relays || { list: [] };
    if (!rs.enabled) return { meta: 'Apagados en la pestaña Relays: se salta', off: true };
    if (!rs.list.length) return { meta: 'No hay relays: se salta', off: true };
    const ok = rs.list.filter((r) => r.usable).length;
    return { meta: `${ok} de ${rs.list.length} funcionando`, off: !ok, using };
  }
  if (!hasCreds(s, step)) return { meta: step === 'nordvpn' ? 'Sin token: se salta' : 'Sin sesión: se salta', off: true };
  if (s.provider !== step) return { meta: 'Lista, de respaldo' };
  const srv = s.server.name ? `${s.server.name}, ` : '';
  return { meta: `${srv}${VPN_STATE[s.state] || s.state}`, off: s.state === 'fallback', using };
}

function prioItem(step) {
  const li = el('li', 'prio-item');
  li.dataset.step = step;
  const grip = el('span', 'prio-grip');
  grip.setAttribute('aria-hidden', 'true');
  grip.append(svgIcon('i-grip'));
  grip.addEventListener('pointerdown', (e) => dragStart(e, li));
  const main = el('span', 'prio-main');
  const name = el('span', 'prio-name', STEP[step]);
  name.append(el('span', 'prio-badge', 'En uso'));
  main.append(name, el('span', 'prio-meta'));
  const moves = el('span', 'prio-moves');
  for (const [dir, label] of [[-1, 'Subir'], [1, 'Bajar']]) {
    const b = el('button', `prio-move ${dir < 0 ? 'is-up' : 'is-down'}`);
    b.type = 'button';
    b.dataset.dir = String(dir);
    b.setAttribute('aria-label', `${label} ${STEP[step]}`);
    b.append(svgIcon('i-up'));
    b.addEventListener('click', () => moveStep(step, dir));
    moves.append(b);
  }
  li.append(grip, el('span', 'prio-rank num'), main, moves);
  return li;
}

function renderPriority(s) {
  if (prioDrag) return;
  const order = s.priority || [];
  const list = $('prio-list');
  if (order.join() !== prioOrder.join() || list.children.length !== order.length) {
    prioOrder = [...order];
    list.replaceChildren(...order.map(prioItem));
  }
  updatePrioRows(s);
  const sw = s.providerSwitch;
  const p = $('prio-switch');
  p.hidden = !sw;
  if (sw) {
    const at = when(sw.at);
    setText(p, `Último cambio automático: ${PROVIDER[sw.from] || sw.from} → ${PROVIDER[sw.to] || sw.to} (${sw.reason})${at ? `, ${ago(at)}` : ''}.`);
  }
}

function updatePrioRows(s) {
  const items = [...$('prio-list').children];
  items.forEach((li, i) => {
    setText(li.querySelector('.prio-rank'), String(i + 1));
    const [up, down] = li.querySelectorAll('.prio-move');
    up.disabled = i === 0;
    down.disabled = i === items.length - 1;
    if (!s) return;
    const info = stepInfo(li.dataset.step, s);
    setText(li.querySelector('.prio-meta'), info.meta);
    li.classList.toggle('is-off', !!info.off);
    li.querySelector('.prio-badge').hidden = !info.using;
  });
}

async function savePriority(order, prev) {
  prioOrder = order;
  try {
    await post('api/priority', { order });
    toast(`Orden guardado: ${order.map((x) => STEP[x]).join(' → ')} → directo.`);
    refreshState();
  } catch (err) {
    toast(err.message, true);
    prioOrder = [];
    if (current) renderPriority({ ...current, priority: prev });
  }
}

function moveStep(step, dir) {
  const prev = [...prioOrder];
  const i = prev.indexOf(step);
  const j = i + dir;
  if (i < 0 || j < 0 || j >= prev.length) return;
  const order = [...prev];
  [order[i], order[j]] = [order[j], order[i]];
  const list = $('prio-list');
  const li = list.querySelector(`[data-step="${step}"]`);
  const other = list.children[j];
  flip(other, () => (dir < 0 ? list.insertBefore(li, other) : list.insertBefore(other, li)));
  updatePrioRows(current);
  // Keep the focus on the moved row; at an end, on the arrow still usable.
  const btns = li.querySelectorAll('.prio-move');
  const keep = dir < 0 ? btns[0] : btns[1];
  (keep.disabled ? btns[dir < 0 ? 1 : 0] : keep).focus();
  savePriority(order, prev);
}

// flip slides el from where it was to where change() puts it.
function flip(el, change) {
  const before = el.getBoundingClientRect().top;
  change();
  if (reducedMotion.matches) return;
  const dy = before - el.getBoundingClientRect().top;
  if (!dy) return;
  el.animate([{ transform: `translateY(${dy}px)` }, { transform: 'none' }], { duration: 180, easing: 'cubic-bezier(0.23, 1, 0.32, 1)' });
}

function dragStart(e, li) {
  if (e.button !== 0 || prioDrag) return;
  e.preventDefault();
  const grip = e.currentTarget;
  try { grip.setPointerCapture(e.pointerId); } catch { /* synthetic pointer */ }
  prioDrag = { li, grip, id: e.pointerId, y: e.clientY, prev: [...prioOrder] };
  li.classList.add('is-dragging');
  $('prio-list').classList.add('is-sorting');
  window.addEventListener('pointermove', dragMove);
  window.addEventListener('pointerup', dragEnd);
  window.addEventListener('pointercancel', dragEnd);
  window.addEventListener('blur', dragEnd);
  grip.addEventListener('lostpointercapture', dragEnd);
}

function dragMove(e) {
  const d = prioDrag;
  if (!d || e.pointerId !== d.id) return;
  const list = $('prio-list');
  const mid = (n) => { const r = n.getBoundingClientRect(); return r.top + r.height / 2; };
  // A fast move can pass several rows between two events.
  for (;;) {
    const prev = d.li.previousElementSibling;
    const next = d.li.nextElementSibling;
    if (prev && e.clientY < mid(prev)) {
      d.y -= prev.offsetHeight;
      flip(prev, () => list.insertBefore(d.li, prev));
    } else if (next && e.clientY > mid(next)) {
      d.y += next.offsetHeight;
      flip(next, () => list.insertBefore(next, d.li));
    } else break;
    d.li.style.transform = `translateY(${e.clientY - d.y}px)`;
  }
  updatePrioRows(null);
  d.li.style.transform = `translateY(${e.clientY - d.y}px)`;
}

function dragEnd(e) {
  const d = prioDrag;
  if (!d || (e.pointerId !== undefined && e.pointerId !== d.id)) return;
  prioDrag = null;
  window.removeEventListener('pointermove', dragMove);
  window.removeEventListener('pointerup', dragEnd);
  window.removeEventListener('pointercancel', dragEnd);
  window.removeEventListener('blur', dragEnd);
  d.grip.removeEventListener('lostpointercapture', dragEnd);
  d.li.style.transform = '';
  d.li.classList.remove('is-dragging');
  $('prio-list').classList.remove('is-sorting');
  const order = [...$('prio-list').children].map((li) => li.dataset.step);
  updatePrioRows(current);
  if (order.join() !== d.prev.join()) savePriority(order, d.prev);
}

// ---------- Tabs ----------

const TABS = [...document.querySelectorAll('[role="tab"]')];

function showTab(name, focus = false) {
  const tab = TABS.find((t) => t.dataset.tab === name) || TABS[0];
  for (const t of TABS) {
    const on = t === tab;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !on;
  }
  document.body.dataset.tab = tab.dataset.tab;
  if (focus) tab.focus();
  tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  const hash = tab === TABS[0] ? '' : `#${tab.dataset.tab}`;
  if (location.hash !== hash) window.history.replaceState(null, '', hash || location.pathname);
  if (tab.dataset.tab === 'estadisticas') loadStats();
}

for (const t of TABS) t.addEventListener('click', () => showTab(t.dataset.tab));

function tabsOverflow() {
  const l = $('tablist');
  l.classList.toggle('is-more-start', l.scrollLeft > 2);
  l.classList.toggle('is-more-end', l.scrollLeft + l.clientWidth < l.scrollWidth - 2);
}
$('tablist').addEventListener('scroll', tabsOverflow, { passive: true });
window.addEventListener('resize', tabsOverflow);
tabsOverflow();
$('tablist').addEventListener('keydown', (e) => {
  const i = TABS.indexOf(document.activeElement);
  if (i < 0) return;
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: TABS.length - 1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  showTab(TABS[(next + TABS.length) % TABS.length].dataset.tab, true);
});
window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));
showTab(location.hash.slice(1));

function badge(el, text, tone) {
  el.hidden = !text;
  el.className = `tab-badge${tone ? ` is-${tone}` : ''}`;
  setText(el, text || '');
  el.title = text || ''; // the VPN badge is only a dot on narrow phones
}

function renderBadges(s) {
  const rs = s.relays || { list: [] };
  const usable = rs.list.filter((r) => r.usable).length;
  if (!rs.enabled) badge($('tb-relays'), 'apagados', '');
  else if (rs.list.length) badge($('tb-relays'), `${usable}/${rs.list.length}`, usable ? 'ok' : 'warn');
  else badge($('tb-relays'), '', '');

  const a = s.account;
  if (!configured(s).length) badge($('tb-vpn'), 'elige proveedor', 'warn');
  else if (!hasCreds(s, s.provider)) badge($('tb-vpn'), 'inicia sesión', 'warn');
  else if (a.error) badge($('tb-vpn'), 'revisar', 'warn');
  else if (s.state === 'fallback') badge($('tb-vpn'), 'caída', 'warn');
  else if (s.state === 'connected') badge($('tb-vpn'), 'conectada', 'vpn');
  else badge($('tb-vpn'), VPN_STATE[s.state] || '', '');
}

// ---------- Live updates ----------

async function refreshState() {
  try { renderState(await (await fetch('api/state')).json()); } catch { /* SSE keeps trying */ }
}

function connect() {
  const es = new EventSource('api/events');
  es.onopen = () => { $('offline').hidden = true; };
  es.onmessage = (msg) => {
    const ev = JSON.parse(msg.data);
    renderState(ev);
    renderTraffic(ev);
    renderClients(ev.clients || []);
  };
  // EventSource reconnects on its own; just say so while it does.
  es.onerror = () => { $('offline').hidden = false; };
}

refreshState().then(loadServers);
setInterval(() => { if (document.body.dataset.tab === 'estadisticas') loadStats(); }, 30000);
setInterval(loadServers, 5 * 60000);
connect();
