// server.js
// Single-file fullstack demo: Syscall UI + backend simulation
// Run: node server.js
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

// --- Middleware ---
app.use(bodyParser.json());
app.use(session({
  secret: 'dev-secret-syscall-ui-' + Math.random().toString(36).slice(2),
  resave: false,
  saveUninitialized: true,
  cookie: { maxAge: 1000 * 60 * 60 } // 1 hour for demo
}));

// --- In-memory simulated state ---
const FILES = [
  { path: '/home/user/readme.txt', content: 'Welcome to the Syscall UI demo.\nBe careful!', mode: '0644' },
  { path: '/etc/passwd', content: 'root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:User:/home/user:/bin/bash', mode: '0644' },
  { path: '/var/log/syslog', content: '[INFO] System started\n[WARN] Suspicious activity\n', mode: '0600' },
  { path: '/bin/ls', content: 'ELF-BINARY', mode: '0755' }
];

let FDS = []; // { fd, path, flags, owner }
let PROCS = []; // { pid, cmd, owner }
const LOGS = []; // { id, time, user, role, syscall, args, allowed, reason, output }
let METRICS = { total: 0, denied: 0, bySyscall: {}, byRole: {} };

const POLICIES = [
  { id: 1, name: 'No execve by non-admin', desc: 'Deny execve unless Admin', rule: (role, syscall, args) => !(role !== 'Admin' && syscall === 'execve') },
  { id: 2, name: 'No writes to /etc', desc: 'Deny write to /etc/* for non-admins', rule: (role, syscall, args) => !(syscall === 'write' && args.path && args.path.startsWith('/etc/')) }
];

// Syscall metadata (risk / badge / args template)
const SYSCALLS = [
  { name: 'open', risk: 'low', badge: 'Safe', argsTemplate: { path: '/path', flags: 'r' } },
  { name: 'read', risk: 'low', badge: 'Safe', argsTemplate: { fd: 3, size: 128 } },
  { name: 'write', risk: 'medium', badge: 'Restricted', argsTemplate: { fd: 3, data: 'hello' } },
  { name: 'stat', risk: 'low', badge: 'Safe', argsTemplate: { path: '/path' } },
  { name: 'execve', risk: 'high', badge: 'Admin only', argsTemplate: { path: '/bin/sh', argv: [] } },
  { name: 'setuid', risk: 'high', badge: 'Admin only', argsTemplate: { uid: 0 } },
  { name: 'close', risk: 'low', badge: 'Safe', argsTemplate: { fd: 3 } },
  { name: 'kill', risk: 'high', badge: 'Admin only', argsTemplate: { pid: 123, sig: 'SIGKILL' } },
  { name: 'socket', risk: 'medium', badge: 'Restricted', argsTemplate: { domain: 'AF_INET', type: 'SOCK_STREAM' } },
  { name: 'connect', risk: 'high', badge: 'Restricted', argsTemplate: { fd: 4, addr: '1.2.3.4:80' } }
];

// Helper: safe clone for sending templates
function clone(obj){ return JSON.parse(JSON.stringify(obj)); }

// --- Helpers: RBAC & policies ---
function checkPolicies(role, syscall, args){
  for (const p of POLICIES) {
    if (!p.rule(role, syscall, args)) return { ok: false, reason: p.desc };
  }
  return { ok: true, reason: 'OK' };
}

function isAllowed(role, syscall, args){
  if (role === 'Auditor') return { allowed: false, reason: 'Auditor: cannot execute syscalls' };
  if (role === 'Admin') {
    const ck = checkPolicies(role, syscall, args);
    if (!ck.ok) return { allowed: false, reason: ck.reason };
    return { allowed: true, reason: 'Admin allowed' };
  }
  const meta = SYSCALLS.find(s => s.name === syscall);
  if (!meta) return { allowed: false, reason: 'Unknown syscall' };
  if (meta.badge === 'Admin only') return { allowed: false, reason: 'Admin-only syscall' };
  const ck = checkPolicies(role, syscall, args);
  if (!ck.ok) return { allowed: false, reason: ck.reason };
  return { allowed: true, reason: 'Allowed by role & policies' };
}

// Append log + update metrics
function appendLog(entry){
  entry.id = uuidv4();
  LOGS.unshift(entry);
  METRICS.total += 1;
  METRICS.bySyscall[entry.syscall] = (METRICS.bySyscall[entry.syscall]||0) + 1;
  METRICS.byRole[entry.role] = (METRICS.byRole[entry.role]||0) + 1;
  if (!entry.allowed) METRICS.denied += 1;
}

// -------------------- Backend API --------------------

// Serve the single page (embedded HTML)
app.get('/', (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline' 'unsafe-eval' data:;"); // relaxed for demo
  res.send(HTML_PAGE); // HTML_PAGE defined at bottom
});

// Public: get syscall metadata & templates
app.get('/api/syscalls', (req, res) => { res.json(SYSCALLS.map(s => ({...s, argsTemplate: clone(s.argsTemplate)}))); });

// Login (simulated)
app.post('/api/login', (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password || !role) return res.status(400).json({ error: 'username, password, role required' });
  // demo: allow any password; store session
  req.session.user = { username, role };
  req.session.save(()=>{ appendLog({ time: new Date().toISOString(), user: username, role, syscall: 'login', args: {}, allowed: true, reason: 'User logged in (simulated)', output: '' }); });
  res.json({ ok: true, user: req.session.user });
});

// Request OTP (simulated)
app.post('/api/request-otp', (req, res) => {
  if (!req.session.user) { // allow even before login, but tie to session
    // create ephemeral session holder
    req.session.user = { username: 'guest', role: 'User' };
  }
  const code = String(Math.floor(100000 + Math.random()*900000));
  req.session.otp = code;
  // in real system we would send via SMS/email. Here we return for demo.
  res.json({ ok: true, otp: code, note: 'OTP returned here only for demo' });
});

// Verify OTP
app.post('/api/verify-otp', (req, res) => {
  const { otp } = req.body || {};
  if (!req.session.otp) return res.status(400).json({ error: 'No OTP requested' });
  if (otp === req.session.otp) { delete req.session.otp; res.json({ ok: true }); }
  else res.status(400).json({ error: 'Invalid OTP' });
});

// Whoami
app.get('/api/me', (req, res) => {
  res.json({ user: req.session.user || null });
});

// Policies endpoints
app.get('/api/policies', (req, res) => res.json(POLICIES.map(p => ({ id: p.id, name: p.name, desc: p.desc }))));
app.post('/api/policies', (req, res) => {
  const { name, desc } = req.body || {};
  if (!name) return res.status(400).json({ error: 'name required' });
  const id = POLICIES.length + 1;
  // for demo we store a noop rule or simple allow/deny logic (string)
  POLICIES.push({ id, name, desc: desc || '', rule: (r,s,a) => true });
  res.json({ ok: true, id });
});

// Logs: fetch (supports simple filters via query)
app.get('/api/logs', (req, res) => {
  const { user, syscall, role } = req.query;
  let out = LOGS;
  if (user) out = out.filter(l => l.user === user);
  if (syscall) out = out.filter(l => l.syscall === syscall);
  if (role) out = out.filter(l => l.role === role);
  res.json(out.slice(0, 1000)); // cap
});

// Export logs
app.get('/api/export', (req, res) => {
  const format = req.query.format || 'json';
  if (format === 'csv') {
    const rows = [['time','user','role','syscall','allowed','reason','output','args']];
    for (const l of LOGS) rows.push([l.time,l.user,l.role,l.syscall,l.allowed,l.reason,(l.output||'').replace(/\n/g,' '), JSON.stringify(l.args||{})]);
    res.setHeader('Content-Type','text/csv');
    res.send(rows.map(r => r.map(c=>`"${String(c).replace(/"/g,'""')}"`).join(',')).join('\n'));
  } else {
    res.setHeader('Content-Type','application/json');
    res.send(JSON.stringify(LOGS, null, 2));
  }
});

// Execute syscall (core)
app.post('/api/execute', (req, res) => {
  const sessionUser = req.session.user;
  if (!sessionUser) return res.status(403).json({ error: 'not authenticated' });
  const { syscall, args = {}, dry } = req.body || {};
  if (!syscall) return res.status(400).json({ error: 'syscall required' });

  // RBAC & policy checks
  const check = isAllowed(sessionUser.role, syscall, args);
  const time = new Date().toISOString();
  let output = null;
  if (!check.allowed) {
    output = `DENIED: ${check.reason}`;
  } else if (dry) {
    output = `DRY-RUN: ${syscall} would execute (simulated)`;
  } else {
    // Simulate a few syscalls
    if (syscall === 'open') {
      const path = args.path || '/unknown';
      const file = FILES.find(f => f.path === path);
      if (!file) output = 'ENOENT';
      else {
        const fd = (FDS.length ? Math.max(...FDS.map(x => x.fd)) + 1 : 3);
        FDS.push({ fd, path, flags: args.flags || 'r', owner: sessionUser.username });
        output = { fd };
      }
    } else if (syscall === 'read') {
      const fd = args.fd;
      const entry = FDS.find(f => f.fd === fd);
      if (!entry) output = 'EBADF';
      else {
        const file = FILES.find(f => f.path === entry.path);
        output = file ? file.content.slice(0, args.size || 256) : '';
      }
    } else if (syscall === 'write') {
      const fd = args.fd;
      const entry = FDS.find(f => f.fd === fd);
      if (!entry) output = 'EBADF';
      else {
        const toWrite = args.data || '';
        for (let i = 0; i < FILES.length; i++) {
          if (FILES[i].path === entry.path) {
            FILES[i] = Object.assign({}, FILES[i], { content: FILES[i].content + toWrite });
            break;
          }
        }
        output = `WROTE ${toWrite.length} bytes`;
      }
    } else if (syscall === 'stat') {
      const path = args.path;
      const f = FILES.find(ff => ff.path === path);
      output = f ? { path: f.path, size: f.content.length, mode: f.mode } : 'ENOENT';
    } else if (syscall === 'execve') {
      const pid = (PROCS.length ? Math.max(...PROCS.map(p => p.pid)) + 1 : 1000);
      const cmd = args.path || 'unknown';
      PROCS.push({ pid, cmd, owner: sessionUser.username });
      output = { pid, cmd };
    } else if (syscall === 'close') {
      const fd = args.fd;
      FDS = FDS.filter(f => f.fd !== fd);
      output = { closed: fd };
    } else if (syscall === 'kill') {
      const pid = args.pid;
      PROCS = PROCS.filter(p => p.pid !== pid);
      output = { killed: pid };
    } else if (syscall === 'socket') {
      output = { socket: 'created (simulated)' };
    } else if (syscall === 'connect') {
      output = { connect: 'ok (simulated)' };
    } else {
      output = 'executed (simulated)';
    }
  }

  const entry = { time, user: sessionUser.username, role: sessionUser.role, syscall, args, allowed: check.allowed, reason: check.reason, output };
  appendLog(entry);
  res.json({ ok: true, entry });
});

// Simple logout
app.post('/api/logout', (req, res) => {
  if (req.session.user) {
    appendLog({ time: new Date().toISOString(), user: req.session.user.username, role: req.session.user.role, syscall: 'logout', args: {}, allowed: true, reason: 'user logged out', output: '' });
  }
  req.session.destroy(err => {
    res.json({ ok: true });
  });
});

// Simple health
app.get('/health', (req, res) => res.json({ ok: true }));

// -------------------- Start --------------------
app.listen(PORT, () => {
  console.log(`Syscall UI demo running: http://localhost:${PORT}`);
});

/* -------------------------
   Embedded frontend page
   (keeps all in one file; you can replace with a static file in production)
   ------------------------- */
const HTML_PAGE = `
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>User-Friendly System Call Interface (Demo) — Premium Theme</title>
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <style>
    /* Premium theme:
       - deep charcoal background
       - elegant gold accent (#FFD166)
       - soft silver/stone muted text
       - glass panels and subtle shadows
    */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;800&display=swap');

    :root{
      --bg-start: #05040a;
      --bg-end: #06070b;
      --panel-top: rgba(255,255,255,0.03);
      --panel-bottom: rgba(0,0,0,0.25);
      --accent: #FFD166;       /* gold */
      --accent-2: #F9A826;     /* deeper gold */
      --muted: #BFC7C9;        /* soft silver */
      --glass: rgba(255,255,255,0.02);
      --danger: #FF6B6B;
      --success: #8AE3A7;
      --radius: 12px;
      --font: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, Arial;
    }

    html,body{
      height:100%;
      margin:0;
      font-family: var(--font);
      background: radial-gradient(1200px 600px at 10% 10%, rgba(255,209,149,0.03), transparent), linear-gradient(180deg,var(--bg-start), var(--bg-end));
      color: var(--accent);
      -webkit-font-smoothing:antialiased;
      -moz-osx-font-smoothing:grayscale;
    }

    .wrap{
      max-width:1200px;
      margin:28px auto;
      padding:22px;
    }

    .card{
      background: linear-gradient(180deg, rgba(255,255,255,0.02), rgba(0,0,0,0.24));
      border: 1px solid rgba(255,209,102,0.06);
      box-shadow: 0 6px 20px rgba(2,6,23,0.6), inset 0 1px 0 rgba(255,255,255,0.02);
      border-radius: var(--radius);
      padding:14px;
      margin-bottom:14px;
      backdrop-filter: blur(6px) saturate(120%);
    }

    h1{
      margin:0 0 6px 0;
      font-weight:700;
      color: var(--accent);
      letter-spacing:0.2px;
      font-size:20px;
      text-shadow: 0 1px 0 rgba(0,0,0,0.6);
    }

    .muted{
      color: var(--muted);
      font-size:13px;
    }

    input,select,textarea,button{
      font-family: var(--font);
      color: #0b0b0b;
      background: linear-gradient(180deg, rgba(255,255,255,0.98), rgba(245,240,230,0.9));
      border: none;
      padding:10px;
      border-radius:10px;
      box-shadow: 0 4px 12px rgba(2,6,23,0.45);
      outline: none;
      transition: transform .08s ease, box-shadow .12s ease;
      font-size:14px;
    }

    input::placeholder, textarea::placeholder { color: rgba(11,11,11,0.45); }

    input:focus, textarea:focus, select:focus{
      transform: translateY(-1px);
      box-shadow: 0 8px 28px rgba(0,0,0,0.6), 0 0 0 4px rgba(255,209,102,0.07);
    }

    .flex{display:flex;gap:10px;align-items:center}
    .grid{display:flex;gap:16px}
    .left{width:28%}
    .right{flex:1}

    /* Palette & lists */
    #palette div, #files div, #policies div{
      padding:10px;
      border-radius:8px;
      margin-bottom:8px;
      background: linear-gradient(180deg, rgba(255,255,255,0.02), rgba(0,0,0,0.08));
      border: 1px solid rgba(255,255,255,0.02);
      color: var(--accent);
    }
    #palette div:hover, #files div:hover, #policies div:hover{
      transform: translateY(-3px);
      box-shadow: 0 10px 30px rgba(0,0,0,0.6);
      cursor:pointer;
    }

    /* Console */
    .console{
      background: linear-gradient(180deg, rgba(0,0,0,0.85), rgba(2,4,8,0.95));
      padding:14px;
      border-radius:10px;
      height:280px;
      overflow:auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, "Roboto Mono", monospace;
      color:#E6E2D3;
      border: 1px solid rgba(255,209,102,0.04);
    }

    .btn{cursor:pointer;background:transparent;border:none;padding:10px 12px;border-radius:10px;font-weight:600}
    .btn.primary{
      background: linear-gradient(90deg,var(--accent), var(--accent-2));
      color: #111;
      border: none;
      box-shadow: 0 8px 26px rgba(249,168,38,0.12), inset 0 -2px 0 rgba(0,0,0,0.12);
    }
    .btn.secondary{
      background: linear-gradient(90deg, rgba(255,255,255,0.06), rgba(255,255,255,0.02));
      color: var(--muted);
      border: 1px solid rgba(255,255,255,0.02);
    }

    input[type="password"]{letter-spacing:0.3px}

    /* small responsive */
    @media(max-width:980px){
      .grid{flex-direction:column}
      .left{width:100%}
    }

    /* subtle headings inside cards */
    .card .muted.head { font-size:12px; text-transform:uppercase; letter-spacing:1px; color:rgba(191,199,201,0.75); margin-bottom:8px; }
    .sessionBadge { font-weight:700; color:var(--muted); background: rgba(255,255,255,0.02); padding:8px 12px; border-radius:999px; border:1px solid rgba(255,255,255,0.02); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card" id="loginCard">
      <h1>User-Friendly Syscall Interface — Login</h1>
      <div class="muted" style="margin-bottom:8px">Premium theme enabled — gold accents, glass panels.</div>

      <div class="flex" style="margin-top:8px">
        <input id="username" placeholder="username" />
        <input id="password" placeholder="password" type="password" />
        <select id="role"><option>User</option><option>Admin</option><option>Auditor</option></select>
        <button class="btn primary" id="btnLogin">Login</button>
      </div>

      <div style="margin-top:12px" class="flex">
        <button id="btnOTP" class="btn secondary">Request OTP</button>
        <input id="otp" placeholder="OTP" style="flex:1" />
        <button id="btnVerifyOTP" class="btn secondary">Verify</button>
      </div>

      <div class="muted" style="margin-top:10px">Tip: demo only — OTP and passwords are simulated.</div>
    </div>

    <div class="card" id="appArea" style="display:none">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <div>
          <h1>Syscall UI — Demo</h1>
          <div class="muted">Simulated syscall playground</div>
        </div>
        <div id="sessionInfo" class="sessionBadge muted"></div>
      </div>

      <div style="margin-top:10px" id="topbars"></div>

      <div class="grid" style="margin-top:16px">
        <div class="left">
          <div class="card">
            <div class="muted head">System Call Palette</div>
            <div id="palette"></div>
          </div>

          <div class="card" style="margin-top:10px">
            <div class="muted head">Mini File Explorer</div>
            <div id="files"></div>
          </div>

          <div class="card" style="margin-top:10px">
            <div class="muted head">Policies</div>
            <div id="policies"></div>
          </div>
        </div>

        <div class="right">
          <div class="card">
            <div class="muted head">System Call Controls</div>
            <div style="margin-top:8px" class="flex">
              <select id="selSyscall" style="min-width:180px"></select>
              <textarea id="sysArgs" style="flex:1;height:96px;border-radius:10px;padding:12px;font-size:13px"></textarea>
            </div>
            <div style="margin-top:12px" class="flex">
              <button id="execBtn" class="btn primary">Execute</button>
              <button id="dryBtn" class="btn secondary">Dry Run</button>
              <button id="docsBtn" class="btn secondary">Docs</button>
              <button id="exportJson" class="btn secondary">Export Logs (JSON)</button>
            </div>
          </div>

          <div class="card" style="margin-top:10px">
            <div class="muted head">Live Sandbox Output</div>
            <div class="console" id="console"></div>
          </div>

          <div class="card" style="margin-top:12px;display:flex;gap:14px">
            <div style="flex:1">
              <div class="muted head">System State</div>
              <div id="state" style="color:var(--muted)"></div>
            </div>
            <div style="width:260px">
              <div class="muted head">Security Dashboard</div>
              <div id="metrics" style="color:var(--muted)"></div>
            </div>
          </div>
        </div>
      </div>

      <div style="margin-top:12px" class="muted">Note: simulation only. Not for production.</div>
    </div>
  </div>

<script>
(async function(){
  // tiny client to wire up the UI to the backend
  const el = id => document.getElementById(id);
  const fetchJson = (url, opts) => fetch(url, opts).then(r => r.json());

  function renderPalette(syscalls){
    const p = el('palette'); p.innerHTML = '';
    syscalls.forEach(s => {
      const d = document.createElement('div');
      d.style.padding = '8px';
      d.style.borderBottom = '1px solid rgba(255,255,255,0.02)';
      d.style.cursor = 'pointer';
      d.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center"><div><strong style="color:var(--accent)">' + s.name + '</strong><div style="font-size:12px;color:var(--muted)">' + s.badge + ' • ' + s.risk + '</div></div><div style="font-size:12px;color:var(--muted)">' + (s.argsTemplate && Object.keys(s.argsTemplate).length) + ' args</div></div>';
      d.onclick = () => {
        el('selSyscall').value = s.name;
        el('sysArgs').value = JSON.stringify(s.argsTemplate, null, 2);
      };
      p.appendChild(d);
    });
  }

  function renderFiles(files){
    const f = el('files'); f.innerHTML = '';
    files.forEach(fi => {
      const d = document.createElement('div'); d.style.padding='8px'; d.style.borderBottom='1px solid rgba(255,255,255,0.02)'; d.style.cursor='pointer';
      d.innerHTML = '<div style="font-weight:600;color:var(--muted)">' + fi.path + '</div><div style="font-size:12px;color:rgba(191,199,201,0.8)">' + fi.mode + ' • ' + fi.content.length + ' bytes</div>';
      d.onclick = () => { el('selSyscall').value = 'stat'; el('sysArgs').value = JSON.stringify({ path: fi.path }, null, 2); };
      f.appendChild(d);
    });
  }

  function renderPolicies(pols){
    const node = el('policies'); node.innerHTML=''; pols.forEach(p => {
      const d = document.createElement('div'); d.style.padding='8px'; d.style.borderBottom='1px solid rgba(255,255,255,0.02)';
      d.innerHTML = '<div style="font-weight:700;color:var(--accent)">' + p.name + '</div><div style="color:var(--muted);font-size:13px;margin-top:4px">' + p.desc + '</div>';
      node.appendChild(d);
    });
  }

  function appendConsoleLine(text, danger){
    const c = el('console');
    const div = document.createElement('div');
    div.style.marginBottom = '8px';
    if (danger) div.style.color = 'var(--danger)';
    div.textContent = text;
    c.insertBefore(div, c.firstChild);
  }

  function renderState(data){
    el('state').innerHTML = '<div style="color:var(--muted)">Open FDs: ' + data.fds + '</div><div style="color:var(--muted)">Processes: ' + data.procs + '</div>';
  }

  function renderMetrics(m){
    el('metrics').innerHTML = '<div style="color:var(--muted)">Total: ' + m.total + '</div><div style="color:var(--muted)">Denied: ' + m.denied + '</div><div style="color:var(--muted)">By role: ' + JSON.stringify(m.byRole) + '</div>';
  }

  // load syscalls templates from server
  const syscalls = await fetchJson('/api/syscalls');
  const files = ${JSON.stringify(FILES)}; // embed initial file list for instant local view
  renderPalette(syscalls);
  renderFiles(files);
  renderPolicies(await fetchJson('/api/policies'));

  // populate select
  const sel = el('selSyscall');
  syscalls.forEach(s => sel.appendChild(new Option(s.name, s.name)));
  el('sysArgs').value = JSON.stringify(syscalls[0].argsTemplate, null, 2);

  // login handlers
  el('btnLogin').onclick = async () => {
    const username = el('username').value.trim();
    const password = el('password').value.trim();
    const role = el('role').value;
    if (!username || !password) return alert('enter username & password');
    const r = await fetchJson('/api/login', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ username, password, role }) });
    if (r.ok) {
      el('loginCard').style.display = 'none';
      el('appArea').style.display = 'block';
      el('sessionInfo').textContent = username + ' (' + role + ')';
      appendConsoleLine('Login: ' + username + ' (' + role + ')');
    } else alert('login failed');
  };

  el('btnOTP').onclick = async () => {
    const r = await fetchJson('/api/request-otp', { method: 'POST' });
    if (r.ok && r.otp) alert('OTP (demo): ' + r.otp);
  };
  el('btnVerifyOTP').onclick = async () => {
    const code = el('otp').value.trim();
    if (!code) return alert('enter otp');
    const r = await fetchJson('/api/verify-otp', { method: 'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ otp: code }) });
    if (r.ok) alert('OTP verified'); else alert('invalid otp');
  };

  // exec/dry run
  el('dryBtn').onclick = async () => {
    const syscall = el('selSyscall').value;
    let args = {};
    try{ args = JSON.parse(el('sysArgs').value); } catch(e){ return alert('invalid json'); }
    const r = await fetchJson('/api/execute', { method: 'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ syscall, args, dry: true }) });
    if (r.ok) { appendConsoleLine('[DRY] ' + syscall + ' -> ' + JSON.stringify(r.entry.output)); if (!r.entry.allowed) appendConsoleLine('Reason: ' + r.entry.reason, true); }
  };

  el('execBtn').onclick = async () => {
    const syscall = el('selSyscall').value;
    let args = {};
    try{ args = JSON.parse(el('sysArgs').value); } catch(e){ return alert('invalid json'); }
    const r = await fetchJson('/api/execute', { method: 'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ syscall, args, dry: false }) });
    if (r.ok) {
      appendConsoleLine(syscall + ' -> ' + JSON.stringify(r.entry.output));
      if (!r.entry.allowed) appendConsoleLine('Reason: ' + r.entry.reason, true);
      // update small state & metrics by refetching logs or using an additional endpoint
      const logs = await fetchJson('/api/logs');
      renderMetrics(${JSON.stringify(METRICS)}); // note: server updates metrics; for demo this is static unless you fetch /api/logs and recompute
    }
  };

  el('docsBtn').onclick = () => {
    const s = sel.value;
    const meta = syscalls.find(x=>x.name===s);
    alert(JSON.stringify(meta, null, 2));
  };

  el('exportJson').onclick = () => {
    window.open('/api/export?format=json','_blank');
  };

})();
</script>
</body>
</html>
`;
