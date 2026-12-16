const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || '';

if (JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET kamida 32 belgidan iborat bo‘lishi kerak. Vercel Environment Variables ni sozlang.');
}

const emptyDB = () => ({
  users: [],
  ads: [],
  payments: [],
  globalMessages: [],
  directMessages: [],
  reports: [],
  auditLogs: [],
  settings: { name: '', card: '' }
});

let db = emptyDB();
let dbDirty = false;

const REDIS_URL = String(process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/$/, '');
const REDIS_TOKEN = String(process.env.UPSTASH_REDIS_REST_TOKEN || '');
const DB_KEY = process.env.REKLIX_DB_KEY || 'reklix:database:v1';
const LOCK_KEY = DB_KEY + ':lock';

const lockToken = () => crypto.randomBytes(18).toString('hex');

async function redisCommand(...args) {
  if (!REDIS_URL || !REDIS_TOKEN) {
    throw new Error('Upstash Redis sozlanmagan. UPSTASH_REDIS_REST_URL va UPSTASH_REDIS_REST_TOKEN kerak.');
  }

  const response = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + REDIS_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(args)
  });

  const payload = await response.json();

  if (!response.ok || payload.error) {
    throw new Error(payload.error || 'Redis bilan aloqa xatosi.');
  }

  return payload.result;
}

function normalizeDB(value) {
  const data = value && typeof value === 'object' ? value : emptyDB();

  data.users ||= [];
  data.ads ||= [];
  data.payments ||= [];
  data.globalMessages ||= [];
  data.directMessages ||= [];
  data.reports ||= [];
  data.auditLogs ||= [];
  data.settings ||= { name: '', card: '' };

  data.ads.forEach(a => {
    a.likes ||= [];
    a.comments ||= [];
    a.images ||= [];
  });

  return data;
}

function saveDB() {
  dbDirty = true;
}

async function acquireDBLock() {
  const token = lockToken();

  for (let i = 0; i < 50; i++) {
    const result = await redisCommand('SET', LOCK_KEY, token, 'NX', 'EX', 45);

    if (result === 'OK') return token;

    await new Promise(resolve => setTimeout(resolve, 50));
  }

  throw new Error('Ma’lumotlar bazasi band. Birozdan keyin qayta urinib ko‘ring.');
}

async function releaseDBLock(token) {
  try {
    await redisCommand(
      'EVAL',
      "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
      1,
      LOCK_KEY,
      token
    );
  } catch (e) {
    console.error('Redis lock release:', e.message);
  }
}

app.use(helmet({ contentSecurityPolicy: false }));

app.use((req, res, next) => {
  const allowed = (process.env.FRONTEND_ORIGIN || '')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean);

  const origin = req.headers.origin;

  if (origin && (allowed.includes(origin) || process.env.NODE_ENV !== 'production')) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  }

  if (req.method === 'OPTIONS') return res.sendStatus(204);

  next();
});

app.use(express.json({ limit: '1mb' }));

app.use('/api/auth', rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false
}));

app.use('/api', asyncRoute(async (req, res, next) => {
  let lock;

  try {
    lock = await acquireDBLock();

    const stored = await redisCommand('GET', DB_KEY);

    db = normalizeDB(stored ? JSON.parse(stored) : emptyDB());
    dbDirty = false;

    ensureAdminFromEnv();

    const originalJson = res.json.bind(res);
    let finished = false;

    const finish = async () => {
      if (finished) return;
      finished = true;

      try {
        if (dbDirty) {
          await redisCommand('SET', DB_KEY, JSON.stringify(db));
          dbDirty = false;
        }
      } catch (e) {
        console.error('DB save failed:', e.message);
      } finally {
        await releaseDBLock(lock);
      }
    };

    res.json = function (body) {
      if (finished) return originalJson(body);

      return (async () => {
        try {
          if (dbDirty) {
            await redisCommand('SET', DB_KEY, JSON.stringify(db));
            dbDirty = false;
          }
        } catch (e) {
          console.error('DB save failed:', e.message);

          if (!res.headersSent) {
            return originalJson({
              error: 'Ma’lumotlarni saqlab bo‘lmadi. Upstash limitlari va sozlamalarini tekshiring.'
            });
          }
        }

        return originalJson(body);
      })();
    };

    res.on('finish', finish);
    next();

  } catch (e) {
    if (lock) await releaseDBLock(lock);

    res.status(503).json({
      error: e.message || 'Ma’lumotlar bazasiga ulanib bo‘lmadi.'
    });
  }
}));

app.use(express.static(path.join(__dirname, 'public')));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 600 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = ['image/png', 'image/jpeg', 'image/webp'].includes(file.mimetype);
    cb(ok ? null : new Error('Faqat PNG, JPG yoki WEBP rasm yuklash mumkin.'), ok);
  }
});

const fileDataUrl = file =>
  'data:' + file.mimetype + ';base64,' + file.buffer.toString('base64');

const prices = {
  FREE: 0,
  START: 29000,
  PRO: 79000,
  VIP: 299000
};

const limits = {
  FREE: 1,
  START: 3,
  PRO: 5,
  VIP: Infinity
};

const dayKey = () =>
  new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Tashkent' });

const publicUser = u => ({
  id: u.id,
  name: u.name,
  email: u.email,
  role: u.role,
  plan: u.plan,
  avatar_url: u.avatar_url || '',
  created_at: u.created_at
});

const tokenFor = u =>
  jwt.sign({ id: u.id }, JWT_SECRET, { expiresIn: '30d' });

function auth(req, res, next) {
  try {
    const raw = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');

    if (!raw) {
      return res.status(401).json({ error: 'Avval tizimga kiring.' });
    }

    const decoded = jwt.verify(raw, JWT_SECRET);
    const user = db.users.find(x => x.id === decoded.id);

    if (!user) {
      return res.status(401).json({ error: 'Akkaunt topilmadi.' });
    }

    req.user = user;
    next();

  } catch {
    return res.status(401).json({ error: 'Sessiya tugagan. Qayta kiring.' });
  }
}

function admin(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin huquqi talab qilinadi.' });
  }

  next();
}

function ensureAdminFromEnv() {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = String(process.env.ADMIN_PASSWORD || '');

  if (!email && !password) return;

  if (!email || password.length < 12) {
    throw new Error('ADMIN_EMAIL va kamida 12 belgili ADMIN_PASSWORD ikkalasi ham sozlanishi kerak.');
  }

  let u = db.users.find(x => x.email === email);

  if (!u) {
    u = {
      id: crypto.randomUUID(),
      name: process.env.ADMIN_NAME || 'REKLIX Admin',
      email,
      password_hash: bcrypt.hashSync(password, 12),
      role: 'admin',
      plan: 'VIP',
      created_at: new Date().toISOString()
    };

    db.users.push(u);
    saveDB();

  } else if (u.role !== 'admin') {
    u.role = 'admin';
    saveDB();
  }
}

function audit(actor, action, target, detail = '') {
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    actor_id: actor?.id || null,
    actor_email: actor?.email || 'system',
    action,
    target,
    detail: String(detail).slice(0, 500),
    created_at: new Date().toISOString()
  });

  db.auditLogs = db.auditLogs.slice(0, 2000);
}

// HEALTH
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    app: 'REKLIX',
    storage: 'upstash-redis'
  });
});

// FIRST ADMIN SETUP
app.post('/api/setup/first-admin', rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5
}), asyncRoute(async (req, res) => {
  const setupKey = String(req.body.setupKey || '');
  const configured = String(process.env.ADMIN_SETUP_KEY || '');

  if (
    configured.length < 24 ||
    setupKey.length !== configured.length ||
    !crypto.timingSafeEqual(Buffer.from(setupKey), Buffer.from(configured))
  ) {
    return res.status(403).json({
      error: 'Setup kaliti noto‘g‘ri yoki serverda sozlanmagan.'
    });
  }

  if (db.users.some(u => u.role === 'admin')) {
    return res.status(409).json({
      error: 'Admin allaqachon mavjud. Birinchi admin yaratish yopilgan.'
    });
  }

  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (
    name.length < 2 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    password.length < 12
  ) {
    return res.status(400).json({
      error: 'Ism, to‘g‘ri email va kamida 12 belgili parol kiriting.'
    });
  }

  if (db.users.some(u => u.email === email)) {
    return res.status(409).json({ error: 'Bu email band.' });
  }

  const u = {
    id: crypto.randomUUID(),
    name,
    email,
    password_hash: await bcrypt.hash(password, 12),
    role: 'admin',
    plan: 'VIP',
    created_at: new Date().toISOString()
  };

  db.users.push(u);
  audit(u, 'FIRST_ADMIN_CREATED', u.id, 'Birinchi admin xavfsiz setup orqali yaratildi.');
  saveDB();

  res.status(201).json({
    ok: true,
    user: publicUser(u),
    token: tokenFor(u)
  });
}));

// REGISTER
app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (name.length < 2 || name.length > 100) {
    return res.status(400).json({ error: 'Ism 2–100 belgi bo‘lsin.' });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Email noto‘g‘ri.' });
  }

  if (password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: 'Parol kamida 8 ta belgi bo‘lsin.' });
  }

  if (db.users.some(x => x.email === email)) {
    return res.status(409).json({ error: 'Bu email allaqachon ro‘yxatdan o‘tgan.' });
  }

  const u = {
    id: crypto.randomUUID(),
    name,
    email,
    password_hash: await bcrypt.hash(password, 12),
    role: 'user',
    plan: 'FREE',
    created_at: new Date().toISOString()
  };

  db.users.push(u);
  saveDB();

  res.status(201).json({
    token: tokenFor(u),
    user: publicUser(u)
  });
}));

// LOGIN
app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  const u = db.users.find(x => x.email === email);

  if (!u || !(await bcrypt.compare(password, u.password_hash))) {
    return res.status(401).json({ error: 'Email yoki parol noto‘g‘ri.' });
  }

  if (u.blocked) {
    return res.status(403).json({ error: 'Akkauntingiz vaqtincha bloklangan.' });
  }

  res.json({
    token: tokenFor(u),
    user: publicUser(u)
  });
}));

app.get('/api/auth/me', auth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

app.post('/api/profile/avatar', auth, upload.single('avatar'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Profil rasmini tanlang.' });
  }

  req.user.avatar_url = fileDataUrl(req.file);
  saveDB();

  res.json({ user: publicUser(req.user) });
});

app.get('/api/users/:id', (req, res) => {
  const u = db.users.find(x => x.id === req.params.id && !x.blocked);

  if (!u) {
    return res.status(404).json({ error: 'Profil topilmadi.' });
  }

  const userAds = db.ads
    .filter(a => a.user_id === u.id && a.status !== 'Rad etildi')
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map(a => publicAd(a, null));

  res.json({
    user: {
      id: u.id,
      name: u.name,
      plan: u.plan,
      avatar_url: u.avatar_url || '',
      created_at: u.created_at
    },
    ads: userAds
  });
});

app.post('/api/auth/logout', auth, (req, res) => {
  res.json({ ok: true });
});

function optionalAuth(req, res, next) {
  try {
    const raw = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');

    if (raw) {
      const decoded = jwt.verify(raw, JWT_SECRET);
      req.user = db.users.find(x => x.id === decoded.id) || null;
    }

  } catch {
    req.user = null;
  }

  next();
}

function publicAd(a, viewer) {
  const owner = db.users.find(u => u.id === a.user_id);
  const likes = Array.isArray(a.likes) ? a.likes : [];
  const comments = Array.isArray(a.comments) ? a.comments : [];

  return {
    id: a.id,
    user_id: a.user_id,
    owner_name: owner?.name || 'REKLIX foydalanuvchisi',
    owner_avatar_url: owner?.avatar_url || '',
    owner_plan: owner?.plan || 'FREE',
    title: a.title,
    category: a.category,
    description: a.description,
    contact: a.contact,
    images: a.images || [],
    status: a.status,
    created_at: a.created_at,
    day: a.day,
    likes_count: likes.length,
    liked_by_me: !!viewer && likes.includes(viewer.id),
    comments: comments.map(c => ({
      id: c.id,
      user_name: c.user_name,
      text: c.text,
      created_at: c.created_at
    }))
  };
}

// ADS
app.get('/api/ads', optionalAuth, (req, res) => {
  const ads = db.ads
    .filter(a => a.status !== 'Rad etildi')
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map(a => publicAd(a, req.user));

  res.json({ ads });
});

app.get('/api/my/ads', auth, (req, res) => {
  res.json({
    ads: db.ads
      .filter(a => a.user_id === req.user.id)
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map(a => publicAd(a, req.user))
  });
});

app.post('/api/ads/:id/like', auth, (req, res) => {
  const ad = db.ads.find(a => a.id === req.params.id);

  if (!ad || ad.status === 'Rad etildi') {
    return res.status(404).json({ error: 'Reklama topilmadi.' });
  }

  ad.likes ||= [];

  const index = ad.likes.indexOf(req.user.id);
  const liked = index < 0;

  if (liked) ad.likes.push(req.user.id);
  else ad.likes.splice(index, 1);

  saveDB();

  res.json({
    liked,
    likes_count: ad.likes.length
  });
});

app.post('/api/ads/:id/comments', auth, (req, res) => {
  const ad = db.ads.find(a => a.id === req.params.id);

  if (!ad || ad.status === 'Rad etildi') {
    return res.status(404).json({ error: 'Reklama topilmadi.' });
  }

  const value = String(req.body.text || '').trim();

  if (!value || value.length > 500) {
    return res.status(400).json({ error: 'Izoh 1–500 belgi bo‘lishi kerak.' });
  }

  ad.comments ||= [];

  const comment = {
    id: crypto.randomUUID(),
    user_id: req.user.id,
    user_name: req.user.name,
    text: value,
    created_at: new Date().toISOString()
  };

  ad.comments.push(comment);
  saveDB();

  res.status(201).json({
    comment: {
      id: comment.id,
      user_name: comment.user_name,
      text: comment.text,
      created_at: comment.created_at
    }
  });
});

app.post('/api/ads', auth, upload.array('images', 5), (req, res) => {
  const title = String(req.body.title || '').trim();
  const category = String(req.body.category || '');
  const description = String(req.body.description || '').trim();
  const contact = String(req.body.contact || '').trim();

  if (!title || title.length > 80 || !description || description.length > 600) {
    return res.status(400).json({
      error: 'Sarlavha (80 belgigacha) va tavsif (600 belgigacha) kiriting.'
    });
  }

  const today = dayKey();
  const used = db.ads.filter(a => a.user_id === req.user.id && a.day === today).length;
  const lim = limits[req.user.plan] ?? 1;

  if (used >= lim) {
    return res.status(429).json({
      error: 'Bugungi reklama limitingiz tugadi. Tarifingiz: ' + req.user.plan + '.'
    });
  }

  const images = (req.files || []).map(fileDataUrl);

  const ad = {
    id: crypto.randomUUID(),
    user_id: req.user.id,
    title,
    category,
    description,
    contact,
    images,
    status: 'Faol',
    likes: [],
    comments: [],
    created_at: new Date().toISOString(),
    day: today
  };

  db.ads.push(ad);
  saveDB();

  res.status(201).json({ ad });
});

// REPORTS
app.post('/api/reports', auth, (req, res) => {
  const targetType = String(req.body.targetType || '');
  const targetId = String(req.body.targetId || '');
  const reason = String(req.body.reason || '').trim();
  const details = String(req.body.details || '').trim();

  if (
    !['ad', 'user'].includes(targetType) ||
    !targetId ||
    !['Soxta e’lon', 'Firibgarlik gumoni', 'Spam', 'Noto‘g‘ri ma’lumot', 'Nomaqbul kontent', 'Boshqa'].includes(reason)
  ) {
    return res.status(400).json({ error: 'Shikoyat ma’lumotlari noto‘g‘ri.' });
  }

  const exists = targetType === 'ad'
    ? db.ads.some(a => a.id === targetId)
    : db.users.some(u => u.id === targetId);

  if (!exists) {
    return res.status(404).json({ error: 'Shikoyat qilinadigan obyekt topilmadi.' });
  }

  if (db.reports.some(r =>
    r.reporter_id === req.user.id &&
    r.target_type === targetType &&
    r.target_id === targetId &&
    ['Yangi', 'Ko‘rib chiqilmoqda'].includes(r.status)
  )) {
    return res.status(409).json({
      error: 'Bu obyekt bo‘yicha faol shikoyatingiz mavjud.'
    });
  }

  const report = {
    id: crypto.randomUUID(),
    reporter_id: req.user.id,
    target_type: targetType,
    target_id: targetId,
    reason,
    details,
    status: 'Yangi',
    admin_note: '',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  };

  db.reports.unshift(report);
  saveDB();

  res.status(201).json({
    ok: true,
    report: {
      id: report.id,
      status: report.status
    }
  });
});

app.get('/api/my/reports', auth, (req, res) => {
  res.json({
    reports: db.reports
      .filter(r => r.reporter_id === req.user.id)
      .map(r => ({ ...r, reporter_id: undefined }))
  });
});

app.get('/api/admin/reports', auth, admin, (req, res) => {
  const reports = db.reports.map(r => {
    const reporter = db.users.find(u => u.id === r.reporter_id);
    const target = r.target_type === 'ad'
      ? db.ads.find(a => a.id === r.target_id)
      : db.users.find(u => u.id === r.target_id);

    return {
      ...r,
      reporter_name: reporter?.name || 'O‘chirilgan akkaunt',
      reporter_email: reporter?.email || '',
      target_label: r.target_type === 'ad'
        ? (target?.title || 'O‘chirilgan e’lon')
        : (target?.name || 'O‘chirilgan profil')
    };
  });

  res.json({ reports });
});

app.post('/api/admin/reports/:id/resolve', auth, admin, (req, res) => {
  const r = db.reports.find(x => x.id === req.params.id);

  if (!r) {
    return res.status(404).json({ error: 'Shikoyat topilmadi.' });
  }

  const status = String(req.body.status || '');

  if (!['Ko‘rib chiqilmoqda', 'Hal qilindi', 'Rad etildi'].includes(status)) {
    return res.status(400).json({ error: 'Holat noto‘g‘ri.' });
  }

  r.status = status;
  r.admin_note = String(req.body.adminNote || '').trim().slice(0, 500);
  r.updated_at = new Date().toISOString();

  audit(req.user, 'REPORT_' + status, r.id, r.admin_note);
  saveDB();

  res.json({ ok: true });
});

app.get('/api/admin/audit', auth, admin, (req, res) => {
  res.json({ logs: db.auditLogs.slice(0, 300) });
});

// GLOBAL CHAT
function safeMessageUser(u) {
  return {
    id: u.id,
    name: u.name,
    plan: u.plan,
    avatar_url: u.avatar_url || ''
  };
}

app.get('/api/chat/global', optionalAuth, (req, res) => {
  const messages = db.globalMessages.slice(-200).map(m => {
    const u = db.users.find(x => x.id === m.user_id);

    return {
      ...m,
      user_avatar_url: u?.avatar_url || '',
      user_plan: u?.plan || 'FREE',
      mine: !!req.user && m.user_id === req.user.id
    };
  });

  res.json({ messages });
});

app.post('/api/chat/global', auth, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 1000) {
    return res.status(400).json({ error: 'Xabar 1–1000 belgi bo‘lishi kerak.' });
  }

  const m = {
    id: crypto.randomUUID(),
    user_id: req.user.id,
    user_name: req.user.name,
    text,
    created_at: new Date().toISOString()
  };

  db.globalMessages.push(m);

  if (db.globalMessages.length > 2000) {
    db.globalMessages = db.globalMessages.slice(-2000);
  }

  saveDB();

  res.status(201).json({ message: m });
});

// DIRECT CHAT
app.get('/api/chat/conversations', auth, (req, res) => {
  const ids = new Set();

  db.directMessages.forEach(m => {
    if (m.from_id === req.user.id) ids.add(m.to_id);
    if (m.to_id === req.user.id) ids.add(m.from_id);
  });

  const conversations = [...ids].map(id => {
    const peer = db.users.find(u => u.id === id);

    const messages = db.directMessages.filter(m =>
      (m.from_id === req.user.id && m.to_id === id) ||
      (m.from_id === id && m.to_id === req.user.id)
    );

    const last = messages[messages.length - 1];

    return peer ? {
      user: safeMessageUser(peer),
      last_message: last?.text || '',
      updated_at: last?.created_at || ''
    } : null;

  }).filter(Boolean).sort((x, y) => y.updated_at.localeCompare(x.updated_at));

  res.json({ conversations });
});

app.get('/api/chat/direct/:userId', auth, (req, res) => {
  const peer = db.users.find(u => u.id === req.params.userId);

  if (!peer || peer.id === req.user.id) {
    return res.status(404).json({ error: 'Suhbatdosh topilmadi.' });
  }

  const messages = db.directMessages
    .filter(m =>
      (m.from_id === req.user.id && m.to_id === peer.id) ||
      (m.from_id === peer.id && m.to_id === req.user.id)
    )
    .slice(-300)
    .map(m => {
      const sender = db.users.find(u => u.id === m.from_id);

      return {
        ...m,
        user_avatar_url: sender?.avatar_url || '',
        mine: m.from_id === req.user.id
      };
    });

  res.json({
    user: safeMessageUser(peer),
    messages
  });
});

app.post('/api/chat/direct/:userId', auth, (req, res) => {
  const peer = db.users.find(u => u.id === req.params.userId);

  if (!peer || peer.id === req.user.id) {
    return res.status(404).json({ error: 'Suhbatdosh topilmadi.' });
  }

  const text = String(req.body.text || '').trim();

  if (!text || text.length > 1000) {
    return res.status(400).json({ error: 'Xabar 1–1000 belgi bo‘lishi kerak.' });
  }

  const m = {
    id: crypto.randomUUID(),
    from_id: req.user.id,
    to_id: peer.id,
    from_name: req.user.name,
    text,
    created_at: new Date().toISOString()
  };

  db.directMessages.push(m);

  if (db.directMessages.length > 10000) {
    db.directMessages = db.directMessages.slice(-10000);
  }

  saveDB();

  res.status(201).json({
    message: {
      ...m,
      mine: true
    }
  });
});

// PAYMENTS
app.get('/api/settings/payment', auth, (req, res) => {
  res.json({
    settings: {
      name: db.settings.name || '',
      card: db.settings.card || ''
    }
  });
});

app.post('/api/plans/free', auth, (req, res) => {
  req.user.plan = 'FREE';
  saveDB();
  res.json({ ok: true });
});

app.post('/api/payments', auth, upload.single('proof'), (req, res) => {
  const plan = String(req.body.plan || '');

  if (!['START', 'PRO', 'VIP'].includes(plan)) {
    return res.status(400).json({ error: 'Tarif noto‘g‘ri.' });
  }

  if (!req.file) {
    return res.status(400).json({ error: 'To‘lov chekini yuklang.' });
  }

  const payer = String(req.body.payerName || '').trim();

  if (!payer) {
    return res.status(400).json({ error: 'To‘lov qilgan ismni kiriting.' });
  }

  if (!db.settings.card) {
    return res.status(400).json({ error: 'Admin hali karta rekvizitlarini sozlamagan.' });
  }

  const p = {
    id: crypto.randomUUID(),
    user_id: req.user.id,
    plan,
    amount: prices[plan],
    payer_name: payer,
    proof_url: fileDataUrl(req.file),
    status: 'Kutilmoqda',
    created_at: new Date().toISOString()
  };

  db.payments.push(p);
  saveDB();

  res.status(201).json({ ok: true });
});

// ADMIN SETTINGS
app.get('/api/admin/settings', auth, admin, (req, res) => {
  res.json({
    settings: {
      name: db.settings.name || '',
      card: db.settings.card || ''
    }
  });
});

app.put('/api/admin/settings', auth, admin, (req, res) => {
  db.settings.name = String(req.body.name || '').trim();
  db.settings.card = String(req.body.card || '').trim();

  saveDB();
  res.json({ ok: true });
});

// ADMIN PAYMENTS
app.get('/api/admin/payments', auth, admin, (req, res) => {
  const requests = db.payments
    .slice()
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map(p => {
      const u = db.users.find(x => x.id === p.user_id);

      return {
        ...p,
        email: u?.email || 'Akkaunt o‘chirilgan'
      };
    });

  res.json({ requests });
});

app.post('/api/admin/payments/:id/approve', auth, admin, (req, res) => {
  const p = db.payments.find(x => x.id === req.params.id);

  if (!p) {
    return res.status(404).json({ error: 'To‘lov so‘rovi topilmadi.' });
  }

  const plan = String(req.body.plan || '');

  if (!Object.hasOwn(prices, plan)) {
    return res.status(400).json({ error: 'Tarif noto‘g‘ri.' });
  }

  const u = db.users.find(x => x.id === p.user_id);

  if (!u) {
    return res.status(404).json({ error: 'Foydalanuvchi topilmadi.' });
  }

  u.plan = plan;
  p.status = 'Tasdiqlandi — ' + plan;

  saveDB();
  res.json({ ok: true });
});

app.post('/api/admin/payments/:id/reject', auth, admin, (req, res) => {
  const p = db.payments.find(x => x.id === req.params.id);

  if (!p) {
    return res.status(404).json({ error: 'So‘rov topilmadi.' });
  }

  p.status = 'Rad etildi';

  saveDB();
  res.json({ ok: true });
});

// ADMIN USERS
app.get('/api/admin/users', auth, admin, (req, res) => {
  res.json({
    users: db.users
      .map(publicUser)
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
  });
});

app.post('/api/admin/users/:id/plan', auth, admin, (req, res) => {
  const u = db.users.find(x => x.id === req.params.id);
  const plan = String(req.body.plan || '');

  if (!u) {
    return res.status(404).json({ error: 'Foydalanuvchi topilmadi.' });
  }

  if (!Object.hasOwn(prices, plan)) {
    return res.status(400).json({ error: 'Tarif noto‘g‘ri.' });
  }

  u.plan = plan;
  saveDB();

  res.json({ ok: true });
});

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error(err);

  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      error: 'Rasm 600 KB dan kichik bo‘lishi kerak.'
    });
  }

  res.status(400).json({
    error: err.message || 'Server xatosi.'
  });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`REKLIX ishlayapti: http://localhost:${PORT}`);
  });
}

module.exports = app;
