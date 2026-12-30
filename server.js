/* Al Shams IEP server — accounts + sync. No external dependencies (Node >= 18).
   First registered account becomes the manager (admin). The manager creates
   one-time invite codes (role: specialist/supervisor/manager); everyone else
   registers inside the app with email (e.g. Gmail) + invite code.
   Data uploaded by each account is visible to: the account itself,
   supervisors (specialists + themselves), and the manager (everyone). */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const SECRET = process.env.SERVER_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.SERVER_SECRET) console.warn('WARNING: SERVER_SECRET not set — sessions reset on restart. Set it in production.');

let DB = { users: [], invites: [], packages: {} };
try { DB = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) {}
if (!Array.isArray(DB.users)) DB.users = [];
if (!Array.isArray(DB.invites)) DB.invites = [];
if (!DB.packages || typeof DB.packages !== 'object') DB.packages = {};

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(DB));
    fs.renameSync(tmp, DATA_FILE);
  }, 50);
}

function hashPw(pw, salt) {
  return crypto.scryptSync(String(pw), salt, 64).toString('hex');
}
function makeToken(user) {
  const payload = Buffer.from(JSON.stringify({ uid: user.id, exp: Date.now() + 90 * 24 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function authUser(req) {
  const h = req.headers.authorization || '';
  const token = h.replace(/^Bearer\s+/i, '');
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return null;
  const expect = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
  let data; try { data = JSON.parse(Buffer.from(payload, 'base64url').toString()); } catch (e) { return null; }
  if (!data.exp || data.exp < Date.now()) return null;
  return DB.users.find(u => u.id === data.uid && !u.disabled) || null;
}
function publicUser(u) { return { id: u.id, name: u.name, email: u.email, role: u.role, createdAt: u.createdAt }; }
function canSee(viewer, owner) {
  if (viewer.id === owner.id) return true;
  if (viewer.role === 'manager') return true;
  if (viewer.role === 'supervisor' && owner.role !== 'manager') return true;
  return false;
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS'
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 30 * 1024 * 1024) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname.replace(/\/+$/, '') || '/';
  if (req.method === 'OPTIONS') return send(res, 204, {});
  try {
    if (p === '/' || p === '/health') return send(res, 200, { ok: true, app: 'alshams-iep-server', users: DB.users.length, bootstrap: DB.users.length === 0 });

    if (p === '/auth/register' && req.method === 'POST') {
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const email = String(b.email || '').trim().toLowerCase();
      const password = String(b.password || '');
      if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'اكتب الاسم وإيميل صحيح (مثال: name@gmail.com).' });
      if (password.length < 6) return send(res, 400, { error: 'كلمة السر لازم تكون 6 حروف أو أرقام على الأقل.' });
      if (DB.users.some(u => u.email === email)) return send(res, 409, { error: 'الإيميل ده مسجل قبل كده، سجل دخول بدل إنشاء حساب.' });
      let role;
      if (DB.users.length === 0) {
        role = 'manager'; // أول حساب = المدير الأساسي
      } else {
        const code = String(b.inviteCode || '').trim().toUpperCase();
        const inv = DB.invites.find(i => i.code === code && !i.usedBy && i.expiresAt > Date.now());
        if (!inv) return send(res, 403, { error: 'كود الدعوة مش صحيح أو منتهي. اطلب كود دعوة من المدير.' });
        role = inv.role;
        if (b.role && b.role !== role) return send(res, 403, { error: 'كود الدعوة ده معمول لدور تاني (' + role + '). اختار نفس الدور.' });
        inv.usedBy = email; inv.usedAt = new Date().toISOString();
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const user = { id: crypto.randomUUID(), name, email, role, salt, pw: hashPw(password, salt), createdAt: new Date().toISOString() };
      DB.users.push(user); save();
      return send(res, 201, { token: makeToken(user), user: publicUser(user), bootstrap: role === 'manager' && DB.users.length === 1 });
    }

    if (p === '/auth/login' && req.method === 'POST') {
      const b = await readBody(req);
      const email = String(b.email || '').trim().toLowerCase();
      const user = DB.users.find(u => u.email === email && !u.disabled);
      if (!user || hashPw(String(b.password || ''), user.salt) !== user.pw)
        return send(res, 401, { error: 'الإيميل أو كلمة السر مش صح.' });
      return send(res, 200, { token: makeToken(user), user: publicUser(user) });
    }

    const me = authUser(req);
    if (!me) return send(res, 401, { error: 'سجل دخول الأول.' });

    if (p === '/auth/me') return send(res, 200, { user: publicUser(me) });

    if (p === '/invites' && req.method === 'POST') {
      if (me.role !== 'manager') return send(res, 403, { error: 'المدير بس هو اللي يعمل أكواد دعوة.' });
      const b = await readBody(req);
      const role = ['specialist', 'supervisor', 'manager'].includes(b.role) ? b.role : 'specialist';
      const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      const inv = { code, role, createdBy: me.email, createdAt: new Date().toISOString(), expiresAt: Date.now() + 14 * 24 * 3600 * 1000, usedBy: null };
      DB.invites.push(inv); save();
      return send(res, 201, { invite: { code, role, expiresAt: new Date(inv.expiresAt).toISOString() } });
    }
    if (p === '/invites' && req.method === 'GET') {
      if (me.role !== 'manager') return send(res, 403, { error: 'للمدير بس.' });
      return send(res, 200, { invites: DB.invites.slice(-50).reverse() });
    }
    if (p === '/users' && req.method === 'GET') {
      if (me.role === 'specialist') return send(res, 403, { error: 'للأخصائي لا.' });
      return send(res, 200, { users: DB.users.filter(u => canSee(me, u)).map(publicUser) });
    }
    if (p === '/users/disable' && req.method === 'POST') {
      if (me.role !== 'manager') return send(res, 403, { error: 'للمدير بس.' });
      const b = await readBody(req);
      const u = DB.users.find(x => x.email === String(b.email || '').toLowerCase());
      if (!u || u.id === me.id) return send(res, 400, { error: 'حساب مش موجود أو حسابك إنت.' });
      u.disabled = !!b.disabled; save();
      return send(res, 200, { ok: true });
    }

    if (p === '/sync' && req.method === 'PUT') {
      const b = await readBody(req);
      const pkg = b.package;
      if (!pkg || !Array.isArray(pkg.plans)) return send(res, 400, { error: 'حزمة بيانات مش صحيحة.' });
      pkg.specialistName = me.name; pkg.role = me.role; pkg.email = me.email;
      pkg.exportedAt = new Date().toISOString();
      DB.packages[me.id] = pkg; save();
      return send(res, 200, { ok: true, uploadedAt: pkg.exportedAt, plans: pkg.plans.length });
    }
    if (p === '/sync' && req.method === 'GET') {
      const out = [];
      for (const u of DB.users) {
        if (!canSee(me, u)) continue;
        const pkg = DB.packages[u.id];
        if (pkg) out.push(pkg);
      }
      return send(res, 200, { packages: out, serverTime: new Date().toISOString() });
    }
    return send(res, 404, { error: 'مش موجود.' });
  } catch (e) {
    return send(res, 500, { error: 'خطأ في السيرفر: ' + e.message });
  }
});
server.listen(PORT, () => console.log('Al Shams IEP server on port ' + PORT));
