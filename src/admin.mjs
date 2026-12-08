import http from 'node:http';
import crypto from 'node:crypto';

export function startAdmin(state) {
  const { clients, rooms, bannedIPs, removeClient, leaveRoom, config, setMaxSessions } = state;
  const adminPort = Number(process.env.VICE_ADMIN_PORT || 30228);
  const adminPassword = process.env.VICE_ADMIN_PASSWORD || '';
  if (!adminPassword) { console.error('VICE_ADMIN_PASSWORD not set; dashboard disabled.'); return null; }

  let discordWebhookUrl = process.env.VICE_DISCORD_WEBHOOK || '';
  let discordAlertThreshold = Number(process.env.VICE_DISCORD_ALERT_THRESHOLD || 2);
  let discordAlerted = false;

  const sessions = new Map();
  const SESSION_TTL = 4 * 3600_000;

  function makeToken() { const t = crypto.randomBytes(32).toString('hex'); sessions.set(t, Date.now() + SESSION_TTL); return t; }
  function isValid(token) {
    if (!token) return false;
    const exp = sessions.get(token);
    if (!exp || Date.now() > exp) { sessions.delete(token); return false; }
    return true;
  }
  function getToken(req) {
    const cookie = req.headers.cookie || '';
    const match = cookie.match(/(?:^|;\s*)vice_admin=([a-f0-9]+)/);
    return match ? match[1] : null;
  }

  function json(res, code, data) {
    const body = JSON.stringify(data);
    res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
    res.end(body);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = []; let size = 0;
      req.on('data', c => { size += c.length; if (size > 4096) { reject(new Error('too large')); req.destroy(); } chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  function statsPayload() {
    const now = Date.now();
    const clientList = [...clients.values()].map(c => ({
      id: c.id, ip: c.info.address, port: c.info.port, version: c.version,
      room: c.room ? c.room.id : null, lastSeen: c.lastSeen,
      idle: Math.round((now - c.lastSeen) / 1000),
      nick: c.room ? (c.room.members.get(c.id)?.nick?.toString('ascii').replace(/\0.*/, '') || '') : '',
    }));
    const roomList = [...rooms.values()].map(r => ({
      id: r.id, host: r.host, epoch: r.epoch, version: r.version,
      protocolVersion: r.protocolVersion, maxPlayers: r.maxPlayers,
      playerCount: r.members.size, layout: r.layout,
      players: [...r.members.values()].map(m => ({
        id: m.id, nick: m.nick.toString('ascii').replace(/\0.*/, ''),
        ip: m.client.info.address,
      })),
    }));
    const banList = [...bannedIPs.entries()].map(([ip, b]) => ({
      ip, expiresAt: b.expiresAt, remaining: Math.max(0, Math.round((b.expiresAt - now) / 1000)),
    }));
    return {
      uptime: Math.round(process.uptime()),
      clients: clientList, sessions: roomList, bans: banList,
      maxClients: clients.size + 0, maxSessions: config.maxSessions,
      serverPort: config.port, publicKey: config.publicKey,
    };
  }

  const server = http.createServer(async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');

    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname;

    if (path === '/login' && req.method === 'POST') {
      try {
        const body = await readBody(req);
        const { password } = JSON.parse(body.toString());
        const pwBuf = Buffer.from(String(password || ''), 'utf8');
        const adminBuf = Buffer.from(adminPassword, 'utf8');
        if (pwBuf.length !== adminBuf.length || !crypto.timingSafeEqual(pwBuf, adminBuf)) {
          json(res, 401, { error: 'Invalid password' }); return;
        }
        const token = makeToken();
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Set-Cookie': `vice_admin=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_TTL / 1000}`,
        });
        res.end(JSON.stringify({ ok: true }));
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/logout' && req.method === 'POST') {
      const token = getToken(req);
      if (token) sessions.delete(token);
      res.writeHead(200, { 'Set-Cookie': 'vice_admin=; HttpOnly; Path=/; Max-Age=0' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (path === '/' && req.method === 'GET') {
      if (!isValid(getToken(req))) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(LOGIN_PAGE);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(DASHBOARD_PAGE);
      return;
    }

    if (!isValid(getToken(req))) { json(res, 401, { error: 'Unauthorized' }); return; }

    if (path === '/api/stats' && req.method === 'GET') {
      json(res, 200, statsPayload());
      return;
    }

    if (path === '/api/kick' && req.method === 'POST') {
      try {
        const { clientId } = JSON.parse((await readBody(req)).toString());
        const client = clients.get(Number(clientId));
        if (!client) { json(res, 404, { error: 'Client not found' }); return; }
        const nick = client.room?.members.get(client.id)?.nick?.toString('ascii').replace(/\0.*/, '') || 'unknown';
        removeClient(client);
        console.log(new Date().toISOString(), `Admin kicked client ${clientId} (${nick})`);
        json(res, 200, { ok: true });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/kick-session' && req.method === 'POST') {
      try {
        const { sessionId } = JSON.parse((await readBody(req)).toString());
        const room = rooms.get(Number(sessionId));
        if (!room) { json(res, 404, { error: 'Session not found' }); return; }
        for (const m of [...room.members.values()]) {
          const c = m.client;
          if (clients.has(c.id)) { leaveRoom(c); }
        }
        console.log(new Date().toISOString(), `Admin closed session ${sessionId}`);
        json(res, 200, { ok: true });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/ban' && req.method === 'POST') {
      try {
        const { ip, minutes } = JSON.parse((await readBody(req)).toString());
        if (typeof ip !== 'string' || !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) { json(res, 400, { error: 'Invalid IP' }); return; }
        const mins = Math.max(1, Math.min(Number(minutes) || 60, 525600));
        bannedIPs.set(ip, { expiresAt: Date.now() + mins * 60_000 });
        for (const c of [...clients.values()]) {
          if (c.info.address === ip) removeClient(c);
        }
        console.log(new Date().toISOString(), `Admin banned ${ip} for ${mins} minutes`);
        json(res, 200, { ok: true });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/unban' && req.method === 'POST') {
      try {
        const { ip } = JSON.parse((await readBody(req)).toString());
        bannedIPs.delete(ip);
        console.log(new Date().toISOString(), `Admin unbanned ${ip}`);
        json(res, 200, { ok: true });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/config' && req.method === 'POST') {
      try {
        const { maxSessions } = JSON.parse((await readBody(req)).toString());
        const val = Number(maxSessions);
        if (!Number.isInteger(val) || val < 0 || val > 10000) { json(res, 400, { error: 'Invalid max sessions (0-10000)' }); return; }
        setMaxSessions(val);
        console.log(new Date().toISOString(), `Admin set max sessions to ${val}`);
        json(res, 200, { ok: true });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/discord-config' && req.method === 'POST') {
      try {
        const { webhookUrl, alertThreshold } = JSON.parse((await readBody(req)).toString());
        if (typeof webhookUrl === 'string') {
          if (webhookUrl === '') {
            discordWebhookUrl = '';
          } else if (/^https:\/\/discord\.com\/api\/webhooks\/\d+\/[\w-]+$/.test(webhookUrl)) {
            discordWebhookUrl = webhookUrl;
          } else {
            json(res, 400, { error: 'Invalid Discord webhook URL' }); return;
          }
        }
        if (alertThreshold !== undefined) {
          const t = Number(alertThreshold);
          if (!Number.isInteger(t) || t < 0 || t > 10000) { json(res, 400, { error: 'Invalid threshold (0-10000)' }); return; }
          discordAlertThreshold = t;
          discordAlerted = false;
        }
        console.log(new Date().toISOString(), `Admin updated Discord config: webhook=${discordWebhookUrl ? 'set' : 'clear'}, threshold=${discordAlertThreshold}`);
        json(res, 200, { ok: true, webhookSet: !!discordWebhookUrl, threshold: discordAlertThreshold });
      } catch { json(res, 400, { error: 'Bad request' }); }
      return;
    }

    if (path === '/api/discord-config' && req.method === 'GET') {
      json(res, 200, { webhookSet: !!discordWebhookUrl, webhookUrl: discordWebhookUrl, threshold: discordAlertThreshold });
      return;
    }

    json(res, 404, { error: 'Not found' });
  });

  server.on('error', e => console.error('Admin server error:', e.message));
  const adminBind = process.env.VICE_ADMIN_BIND || '127.0.0.1';
  server.listen(adminPort, adminBind, () => {
    console.log(new Date().toISOString(), `Admin dashboard listening on ${adminBind}:${adminPort}`);
  });

  function sendDiscordAlert(sessionCount) {
    if (!discordWebhookUrl) return;
    const embed = {
      title: 'ViceOnline Alert',
      description: `**${sessionCount} sessions** are running simultaneously (threshold: ${discordAlertThreshold})`,
      color: 0xef4444,
      fields: [
        { name: 'Active Sessions', value: String(sessionCount), inline: true },
        { name: 'Threshold', value: String(discordAlertThreshold), inline: true },
        { name: 'Connected Clients', value: String(clients.size), inline: true },
      ],
      timestamp: new Date().toISOString(),
    };
    const sessionList = [...rooms.values()].map(r => {
      const players = [...r.members.values()].map(m => m.nick.toString('ascii').replace(/\0.*/, '')).join(', ');
      return `Session ${r.id}: ${r.members.size}/${r.maxPlayers} (${players || 'empty'})`;
    }).join('\n');
    if (sessionList) embed.fields.push({ name: 'Sessions', value: sessionList.slice(0, 1024), inline: false });
    fetch(discordWebhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ embeds: [embed] }),
    }).catch(e => console.error('Discord webhook error:', e.message));
  }

  const discordCheck = setInterval(() => {
    const count = rooms.size;
    if (count > discordAlertThreshold && !discordAlerted) {
      discordAlerted = true;
      sendDiscordAlert(count);
      console.log(new Date().toISOString(), `Discord alert sent: ${count} sessions exceed threshold ${discordAlertThreshold}`);
    } else if (count <= discordAlertThreshold) {
      discordAlerted = false;
    }
  }, 5000);
  discordCheck.unref();

  return server;
}

const LOGIN_PAGE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ViceOnline Admin</title>
<style>*{margin:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0a0e17;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#141b2d;border:1px solid #1e293b;border-radius:12px;padding:2.5rem;width:100%;max-width:380px;text-align:center}
h1{font-size:1.4rem;margin-bottom:.5rem;color:#f8fafc}p{color:#94a3b8;font-size:.875rem;margin-bottom:1.5rem}
input{width:100%;padding:.75rem 1rem;background:#1e293b;border:1px solid #334155;border-radius:8px;color:#e2e8f0;font-size:1rem;outline:none;margin-bottom:1rem}
input:focus{border-color:#3b82f6}button{width:100%;padding:.75rem;background:#3b82f6;color:#fff;border:none;border-radius:8px;font-size:1rem;cursor:pointer;font-weight:600}
button:hover{background:#2563eb}.err{color:#ef4444;font-size:.8rem;margin-top:.75rem;min-height:1.2rem}</style></head>
<body><div class="card"><h1>ViceOnline Admin</h1><p>Enter your dashboard password</p>
<form id="f"><input type="password" id="pw" placeholder="Password" autocomplete="current-password" autofocus>
<button type="submit">Sign in</button><div class="err" id="err"></div></form>
<script>document.getElementById('f').onsubmit=async e=>{e.preventDefault();const err=document.getElementById('err');err.textContent='';
try{const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});
if(r.ok)location.reload();else{const d=await r.json();err.textContent=d.error||'Login failed';}}catch{err.textContent='Connection error';}}</script></body></html>`;

const DASHBOARD_PAGE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ViceOnline Admin</title><style>
*{margin:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0a0e17;color:#e2e8f0;min-height:100vh}
.header{background:#141b2d;border-bottom:1px solid #1e293b;padding:1rem 1.5rem;display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:10}
.header h1{font-size:1.15rem;color:#f8fafc}.header .meta{font-size:.75rem;color:#64748b}
.header .actions{display:flex;gap:.5rem;align-items:center}
.btn{padding:.4rem .8rem;border:none;border-radius:6px;font-size:.8rem;cursor:pointer;font-weight:500;transition:background .15s}
.btn-blue{background:#3b82f6;color:#fff}.btn-blue:hover{background:#2563eb}
.btn-red{background:#dc2626;color:#fff}.btn-red:hover{background:#b91c1c}
.btn-ghost{background:transparent;color:#94a3b8;border:1px solid #334155}.btn-ghost:hover{background:#1e293b;color:#e2e8f0}
.btn-sm{padding:.25rem .5rem;font-size:.7rem}
.container{max-width:1200px;margin:0 auto;padding:1.5rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin-bottom:1.5rem}
.stat{background:#141b2d;border:1px solid #1e293b;border-radius:10px;padding:1rem;text-align:center}
.stat .val{font-size:1.8rem;font-weight:700;color:#f8fafc}.stat .lbl{font-size:.75rem;color:#64748b;margin-top:.25rem;text-transform:uppercase;letter-spacing:.05em}
.section{background:#141b2d;border:1px solid #1e293b;border-radius:10px;margin-bottom:1.5rem;overflow:hidden}
.section-head{padding:.75rem 1rem;border-bottom:1px solid #1e293b;display:flex;align-items:center;justify-content:space-between}
.section-head h2{font-size:.95rem;color:#f8fafc}
table{width:100%;border-collapse:collapse}th{text-align:left;padding:.5rem .75rem;font-size:.7rem;color:#64748b;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #1e293b}
td{padding:.5rem .75rem;font-size:.825rem;border-bottom:1px solid #1e293b22}tr:last-child td{border-bottom:none}
tr:hover td{background:#1e293b44}
.badge{display:inline-block;padding:.15rem .45rem;border-radius:4px;font-size:.7rem;font-weight:600}
.badge-green{background:#05966922;color:#34d399}.badge-blue{background:#3b82f622;color:#60a5fa}
.badge-red{background:#dc262622;color:#f87171}.badge-yellow{background:#eab30822;color:#fbbf24}
.empty{padding:2rem;text-align:center;color:#475569;font-size:.875rem}
.config-row{display:flex;align-items:center;gap:.75rem;padding:.75rem 1rem}
.config-row label{font-size:.825rem;color:#94a3b8;min-width:120px}
.config-row input{width:80px;padding:.35rem .5rem;background:#1e293b;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font-size:.825rem;text-align:center}
.toast{position:fixed;bottom:1.5rem;right:1.5rem;background:#141b2d;border:1px solid #1e293b;border-radius:8px;padding:.75rem 1rem;font-size:.825rem;color:#e2e8f0;z-index:100;opacity:0;transition:opacity .3s}
.toast.show{opacity:1}.toast.ok{border-color:#059669}.toast.err{border-color:#dc2626}
.modal-bg{position:fixed;inset:0;background:#00000088;display:flex;align-items:center;justify-content:center;z-index:50}
.modal{background:#141b2d;border:1px solid #1e293b;border-radius:12px;padding:1.5rem;width:100%;max-width:360px}
.modal h3{font-size:1rem;margin-bottom:1rem;color:#f8fafc}
.modal label{display:block;font-size:.8rem;color:#94a3b8;margin-bottom:.35rem}
.modal input,.modal select{width:100%;padding:.5rem .75rem;background:#1e293b;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font-size:.875rem;margin-bottom:.75rem}
.modal .btns{display:flex;gap:.5rem;justify-content:flex-end;margin-top:.5rem}
@media(max-width:640px){.container{padding:.75rem}.stats{grid-template-columns:repeat(2,1fr)}table{font-size:.75rem}th,td{padding:.35rem .4rem}}
</style></head><body>
<div class="header"><div><h1>ViceOnline Admin</h1><div class="meta" id="uptime"></div></div>
<div class="actions"><span class="meta" id="refresh-status">Live</span><button class="btn btn-ghost btn-sm" onclick="logout()">Logout</button></div></div>
<div class="container">
<div class="stats" id="stats"></div>
<div class="section"><div class="section-head"><h2>Settings</h2></div>
<div class="config-row"><label>Max sessions</label><input type="number" id="cfg-maxsessions" min="0" max="10000"><button class="btn btn-blue btn-sm" onclick="saveConfig()">Save</button><span class="meta" id="cfg-status"></span></div>
<div class="config-row"><label>Server port</label><span id="cfg-port" class="meta"></span></div>
<div class="config-row"><label>Public key</label><span id="cfg-key" class="meta" style="word-break:break-all"></span></div></div>
<div class="section"><div class="section-head"><h2>Discord Alerts</h2></div>
<div class="config-row"><label>Webhook URL</label><input type="text" id="cfg-webhook" placeholder="https://discord.com/api/webhooks/..." style="width:100%;max-width:500px;text-align:left;font-size:.75rem"><button class="btn btn-blue btn-sm" onclick="saveDiscord()">Save</button><span class="meta" id="discord-status"></span></div>
<div class="config-row"><label>Alert threshold</label><input type="number" id="cfg-threshold" min="0" max="10000" style="width:80px"><span class="meta">Alert when sessions exceed this number</span></div></div>
<div class="section"><div class="section-head"><h2>Active Sessions <span id="session-count" class="badge badge-blue"></span></h2>
<button class="btn btn-ghost btn-sm" onclick="load()">Refresh</button></div>
<div id="sessions"></div></div>
<div class="section"><div class="section-head"><h2>Connected Clients <span id="client-count" class="badge badge-green"></span></h2></div>
<div id="clients-table"></div></div>
<div class="section"><div class="section-head"><h2>Banned IPs <span id="ban-count" class="badge badge-red"></span></h2>
<button class="btn btn-red btn-sm" onclick="showBanModal()">Ban IP</button></div>
<div id="bans"></div></div>
</div>
<div class="toast" id="toast"></div>
<div id="modal-root"></div>
<script>
let timer;
function $(s){return document.querySelector(s)}
function toast(msg,ok=true){const t=$('#toast');t.textContent=msg;t.className='toast show '+(ok?'ok':'err');setTimeout(()=>t.className='toast',3000)}
function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML}
async function api(path,body){const r=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:undefined);return r.json()}
async function load(){
  try{const d=await api('/api/stats');render(d)}catch(e){$('#refresh-status').textContent='Error';setTimeout(()=>$('#refresh-status').textContent='Live',3000)}
}
function render(d){
  $('#uptime').textContent='Uptime: '+fmtUptime(d.uptime)+' | Port: '+d.serverPort;
  $('#refresh-status').textContent='Live';
  const totalPlayers=d.sessions.reduce((a,s)=>a+s.playerCount,0);
  $('#stats').innerHTML=
    stat(d.clients.length,'Clients')+stat(d.sessions.length,'Sessions')+stat(totalPlayers,'In Sessions')+
    stat(d.bans.length,'Bans')+stat(d.maxSessions,'Max Sessions')+stat(fmtUptime(d.uptime),'Uptime');
  $('#session-count').textContent=d.sessions.length;
  $('#client-count').textContent=d.clients.length;
  $('#ban-count').textContent=d.bans.length;
  $('#sessions').innerHTML=d.sessions.length?sessionTable(d.sessions):'<div class="empty">No active sessions</div>';
  $('#clients-table').innerHTML=d.clients.length?clientTable(d.clients):'<div class="empty">No connected clients</div>';
  $('#bans').innerHTML=d.bans.length?banTable(d.bans):'<div class="empty">No banned IPs</div>';
  $('#cfg-maxsessions').value=d.maxSessions;
  $('#cfg-port').textContent=d.serverPort;
  $('#cfg-key').textContent=d.publicKey;
}
function stat(v,l){return '<div class="stat"><div class="val">'+v+'</div><div class="lbl">'+l+'</div></div>'}
function fmtUptime(s){if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m '+s%60+'s';return Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m'}
function sessionTable(sessions){
  return '<table><tr><th>ID</th><th>Protocol</th><th>Players</th><th>Host</th><th>Epoch</th><th>Actions</th></tr>'+
    sessions.map(s=>'<tr><td>'+s.id+'</td><td><span class="badge badge-'+(s.protocolVersion===2?'blue':'green')+'">v'+s.protocolVersion+'</span></td>'+
    '<td>'+s.playerCount+'/'+s.maxPlayers+'</td><td>'+s.host+'</td><td>'+s.epoch+'</td>'+
    '<td><button class="btn btn-red btn-sm" onclick="kickSession('+s.id+')">Close</button></td></tr>'+
    s.players.map(p=>'<tr><td></td><td></td><td style="padding-left:1.5rem">'+esc(p.nick)+' <span class="meta">('+esc(p.ip)+')</span></td><td></td><td></td><td><button class="btn btn-red btn-sm" onclick="kick('+p.id+')">Kick</button></td></tr>').join('')).join('')+'</table>';
}
function clientTable(clients){
  return '<table><tr><th>ID</th><th>IP</th><th>Port</th><th>Proto</th><th>Session</th><th>Idle</th><th>Actions</th></tr>'+
    clients.map(c=>'<tr><td>'+c.id+'</td><td>'+esc(c.ip)+'</td><td>'+c.port+'</td>'+
    '<td><span class="badge badge-'+(c.version===2?'blue':'green')+'">v'+c.version+'</span></td>'+
    '<td>'+(c.room||'-')+'</td><td>'+c.idle+'s</td>'+
    '<td><button class="btn btn-red btn-sm" onclick="kick('+c.id+')">Kick</button> '+
    '<button class="btn btn-ghost btn-sm" onclick="showBanModal(\\''+esc(c.ip)+'\\')">Ban</button></td></tr>').join('')+'</table>';
}
function banTable(bans){
  return '<table><tr><th>IP</th><th>Remaining</th><th>Actions</th></tr>'+
    bans.map(b=>'<tr><td>'+esc(b.ip)+'</td><td>'+fmtUptime(b.remaining)+'</td>'+
    '<td><button class="btn btn-blue btn-sm" onclick="unban(\\''+esc(b.ip)+'\\')">Unban</button></td></tr>').join('')+'</table>';
}
async function kick(id){if(!confirm('Kick client '+id+'?'))return;await api('/api/kick',{clientId:id});toast('Kicked client '+id);load()}
async function kickSession(id){if(!confirm('Close session '+id+'?'))return;await api('/api/kick-session',{sessionId:id});toast('Closed session '+id);load()}
async function unban(ip){await api('/api/unban',{ip});toast('Unbanned '+ip);load()}
async function saveConfig(){
  const v=$('#cfg-maxsessions').value;
  await api('/api/config',{maxSessions:Number(v)});
  $('#cfg-status').textContent='Saved';setTimeout(()=>$('#cfg-status').textContent='',2000);load();
}
async function loadDiscord(){
  try{const d=await api('/api/discord-config');
  $('#cfg-webhook').value=d.webhookUrl||'';$('#cfg-threshold').value=d.threshold;
  }catch{}}
async function saveDiscord(){
  const url=$('#cfg-webhook').value.trim(),threshold=Number($('#cfg-threshold').value);
  const r=await api('/api/discord-config',{webhookUrl:url,alertThreshold:threshold});
  if(r.error){$('#discord-status').textContent=r.error;$('#discord-status').style.color='#ef4444';}
  else{$('#discord-status').textContent='Saved';$('#discord-status').style.color='';setTimeout(()=>{$('#discord-status').textContent='';},2000);}
}
function showBanModal(ip){
  $('#modal-root').innerHTML='<div class="modal-bg" onclick="if(event.target===this)closeModal()"><div class="modal">'+
    '<h3>Ban IP Address</h3><label>IP Address</label><input id="ban-ip" value="'+(ip||'')+'" placeholder="1.2.3.4">'+
    '<label>Duration (minutes)</label><input id="ban-min" type="number" value="60" min="1">'+
    '<div class="btns"><button class="btn btn-ghost" onclick="closeModal()">Cancel</button>'+
    '<button class="btn btn-red" onclick="doBan()">Ban</button></div></div></div>';
}
function closeModal(){$('#modal-root').innerHTML=''}
async function doBan(){
  const ip=$('#ban-ip').value.trim(),min=Number($('#ban-min').value);
  if(!ip){toast('Enter an IP address',false);return}
  await api('/api/ban',{ip,minutes:min});toast('Banned '+ip+' for '+min+'m');closeModal();load();
}
async function logout(){await api('/logout');location.reload()}
load();loadDiscord();timer=setInterval(load,3000);
</script></body></html>`;