const express = require('express');
const multer = require('multer');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const SqliteStore = require('better-sqlite3-session-store')(session);

const app = express();
const PORT = 3000;

// ===== DATABASE SETUP =====
if (!fs.existsSync('./data')) fs.mkdirSync('./data');
const db = new Database('./data/fileshare.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    fullname TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    avatar TEXT DEFAULT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    mimetype TEXT,
    uploaded_by TEXT NOT NULL,
    uploader_name TEXT,
    uploaded_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    assigned_to TEXT NOT NULL,
    assigned_name TEXT NOT NULL,
    file_id TEXT,
    status TEXT DEFAULT 'pending',
    created_at TEXT DEFAULT (datetime('now')),
    done_at TEXT,
    done_note TEXT DEFAULT '',
    done_file_id TEXT,
    accepted INTEGER DEFAULT 0,
    accepted_at TEXT
  );

  CREATE TABLE IF NOT EXISTS admin_notifications (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    task_title TEXT,
    user_id TEXT,
    user_name TEXT,
    note TEXT DEFAULT '',
    done_file_id TEXT,
    read INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS user_notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    task_id TEXT,
    task_title TEXT,
    message TEXT NOT NULL,
    read INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS access_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    fullname TEXT NOT NULL,
    action TEXT NOT NULL,
    ip TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
`);

// Add avatar column if not exists (migration)
try { db.exec("ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT NULL"); } catch(e) {}
// Add access_logs table if not exists (migration)
try { db.exec(`CREATE TABLE IF NOT EXISTS access_logs (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, username TEXT NOT NULL, fullname TEXT NOT NULL, action TEXT NOT NULL, ip TEXT, created_at TEXT DEFAULT (datetime('now')))`); } catch(e) {}

// Create default admin if not exists
const adminExists = db.prepare("SELECT id FROM users WHERE role = 'admin'").get();
if (!adminExists) {
  db.prepare("INSERT INTO users (id, username, password, fullname, role) VALUES (?, ?, ?, ?, ?)").run(
    'admin', 'admin', bcrypt.hashSync('admin123', 10), 'Administrator', 'admin'
  );
  console.log('Admin hasaby doredildi: login=admin parol=admin123');
}

// ===== HELPERS =====
function fixEncoding(str) {
  try { return Buffer.from(str, 'latin1').toString('utf8'); }
  catch(e) { return str; }
}

function getFileById(id) {
  if (!id) return null;
  return db.prepare("SELECT * FROM files WHERE id = ?").get(id) || null;
}

function formatTask(t) {
  const file = getFileById(t.file_id);
  const doneFile = getFileById(t.done_file_id);
  return {
    id: t.id, title: t.title, description: t.description,
    assignedTo: t.assigned_to, assignedName: t.assigned_name,
    status: t.status, createdAt: t.created_at, doneAt: t.done_at,
    doneNote: t.done_note, accepted: !!t.accepted, acceptedAt: t.accepted_at,
    file: file ? { ...file, originalName: file.original_name, uploadedAt: file.uploaded_at } : null,
    doneFile: doneFile ? { ...doneFile, originalName: doneFile.original_name, uploadedAt: doneFile.uploaded_at } : null,
    downloadUrl: file ? `/uploads/${file.filename}` : null,
    doneFileUrl: doneFile ? `/uploads/${doneFile.filename}` : null
  };
}

// Online tracking (in-memory is fine for this)
const onlineUsers = {};
function isOnline(userId) {
  const last = onlineUsers[userId];
  return last && (Date.now() - last) < 2 * 60 * 1000;
}

function getIp(req) {
  return req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?';
}

function addLog(userId, username, fullname, action, ip) {
  const id = Date.now().toString() + Math.random().toString(36).slice(2);
  db.prepare("INSERT INTO access_logs (id, user_id, username, fullname, action, ip) VALUES (?, ?, ?, ?, ?, ?)").run(id, userId, username, fullname, action, ip);
}

// ===== MIDDLEWARE =====
app.use(express.json());
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));
app.use(session({
  secret: 'gizlin-acar-2024',
  resave: false,
  saveUninitialized: false,
  store: new SqliteStore({ client: db, expired: { clear: true, intervalMs: 86400000 } }),
  cookie: { maxAge: 10 * 365 * 24 * 60 * 60 * 1000 } // 10 yyl
}));

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, 'uploads/'),
  filename: (req, file, cb) => {
    const unique = Date.now() + '-' + Math.round(Math.random() * 1e9);
    cb(null, unique + path.extname(file.originalname));
  }
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } });

const requireAuth = (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Giris gerek' });
  onlineUsers[req.session.userId] = Date.now();
  next();
};
const requireAdmin = (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Giris gerek' });
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
  if (!user || user.role !== 'admin') return res.status(403).json({ error: 'Admin rugsat gerek' });
  onlineUsers[req.session.userId] = Date.now();
  next();
};

// ===== AUTH =====
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!user) return res.status(400).json({ error: 'Login ya-da parol yanlysh' });
  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(400).json({ error: 'Login ya-da parol yanlysh' });
  req.session.userId = user.id;
  onlineUsers[user.id] = Date.now();
  addLog(user.id, user.username, user.fullname, 'login', getIp(req));
  res.json({ success: true, user: { id: user.id, username: user.username, fullname: user.fullname, role: user.role, avatar: user.avatar || null } });
});

app.post('/api/logout', (req, res) => {
  if (req.session.userId) {
    const user = db.prepare("SELECT username, fullname FROM users WHERE id = ?").get(req.session.userId);
    if (user) addLog(req.session.userId, user.username, user.fullname, 'logout', getIp(req));
    delete onlineUsers[req.session.userId];
  }
  req.session.destroy();
  res.json({ success: true });
});

// /api/me moved below avatar section

app.post('/api/heartbeat', requireAuth, (req, res) => {
  onlineUsers[req.session.userId] = Date.now();
  res.json({ success: true });
});

// ===== ADMIN: USERS =====
app.get('/api/admin/users', requireAdmin, (req, res) => {
  const users = db.prepare("SELECT id, username, fullname, created_at, avatar FROM users WHERE role != 'admin'").all();
  const list = users.map(u => ({
    ...u, createdAt: u.created_at,
    online: isOnline(u.id),
    filesCount: db.prepare("SELECT COUNT(*) as c FROM files WHERE uploaded_by = ?").get(u.id).c,
    taskCount: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ?").get(u.id).c,
    doneCount: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'done'").get(u.id).c,
    avatar: u.avatar || null
  }));
  res.json(list);
});

app.post('/api/admin/users', requireAdmin, async (req, res) => {
  const { username, password, fullname } = req.body;
  if (!username || !password || !fullname)
    return res.status(400).json({ error: 'Ahli meydanlary doldurun' });
  const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (exists) return res.status(400).json({ error: 'Bu login eyyam bar' });
  const hashed = await bcrypt.hash(password, 10);
  const id = Date.now().toString();
  db.prepare("INSERT INTO users (id, username, password, fullname, role) VALUES (?, ?, ?, ?, 'user')").run(id, username, hashed, fullname);
  res.json({ success: true });
});

app.delete('/api/admin/users/:id', requireAdmin, (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ? AND role != 'admin'").get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Tapylmady' });
  db.prepare("DELETE FROM users WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

app.put('/api/admin/users/:id', requireAdmin, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ? AND role != 'admin'").get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Tapylmady' });
  const { fullname, username, password } = req.body;
  if (username && username !== user.username) {
    const exists = db.prepare("SELECT id FROM users WHERE username = ? AND id != ?").get(username, req.params.id);
    if (exists) return res.status(400).json({ error: 'Bu login eyyam bar' });
  }
  const newUsername = username || user.username;
  const newFullname = fullname || user.fullname;
  const newPassword = password ? await bcrypt.hash(password, 10) : user.password;
  db.prepare("UPDATE users SET username = ?, fullname = ?, password = ? WHERE id = ?").run(newUsername, newFullname, newPassword, req.params.id);
  res.json({ success: true });
});

// ===== ADMIN: FILES =====
app.get('/api/admin/files', requireAdmin, (req, res) => {
  const files = db.prepare("SELECT f.*, u.fullname as uploader_name FROM files f LEFT JOIN users u ON f.uploaded_by = u.id ORDER BY f.uploaded_at DESC").all();
  res.json(files.map(f => ({ ...f, originalName: f.original_name, uploaderName: f.uploader_name || 'Admin', uploadedAt: f.uploaded_at, downloadUrl: `/uploads/${f.filename}` })));
});

app.delete('/api/admin/files/:id', requireAdmin, (req, res) => {
  const file = db.prepare("SELECT * FROM files WHERE id = ?").get(req.params.id);
  if (!file) return res.status(404).json({ error: 'Tapylmady' });
  try { fs.unlinkSync(path.join('uploads', file.filename)); } catch(e) {}
  db.prepare("DELETE FROM files WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// ===== ADMIN: TASKS =====
app.post('/api/admin/tasks', requireAdmin, upload.single('file'), (req, res) => {
  const { assignedTo, title, description } = req.body;
  if (!assignedTo || !title) return res.status(400).json({ error: 'Ulanyjy we at gerek' });
  const targetUser = db.prepare("SELECT * FROM users WHERE id = ?").get(assignedTo);
  if (!targetUser) return res.status(404).json({ error: 'Ulanyjy tapylmady' });

  let fileId = null;
  if (req.file) {
    fileId = Date.now().toString();
    db.prepare("INSERT INTO files (id, original_name, filename, size, mimetype, uploaded_by, uploader_name) VALUES (?, ?, ?, ?, ?, 'admin', 'Admin')").run(
      fileId, fixEncoding(req.file.originalname), req.file.filename, req.file.size, req.file.mimetype
    );
  }

  const taskId = Date.now().toString();
  db.prepare("INSERT INTO tasks (id, title, description, assigned_to, assigned_name, file_id) VALUES (?, ?, ?, ?, ?, ?)").run(
    taskId, title, description || '', assignedTo, targetUser.fullname, fileId
  );
  res.json({ success: true, task: formatTask(db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId)) });
});

app.get('/api/admin/tasks', requireAdmin, (req, res) => {
  const tasks = db.prepare("SELECT * FROM tasks ORDER BY created_at DESC").all();
  res.json(tasks.map(formatTask));
});

// ===== ADMIN: NOTIFICATIONS =====
app.get('/api/admin/notifications', requireAdmin, (req, res) => {
  const notifs = db.prepare("SELECT * FROM admin_notifications ORDER BY created_at DESC").all();
  res.json(notifs.map(n => ({
    ...n, read: !!n.read,
    doneFile: getFileById(n.done_file_id) ? { ...getFileById(n.done_file_id), originalName: getFileById(n.done_file_id).original_name } : null
  })));
});

app.post('/api/admin/notifications/:id/read', requireAdmin, (req, res) => {
  db.prepare("UPDATE admin_notifications SET read = 1 WHERE id = ?").run(req.params.id);
  const unread = db.prepare("SELECT COUNT(*) as c FROM admin_notifications WHERE read = 0").get().c;
  res.json({ success: true, unread });
});

app.post('/api/admin/notifications/read-all', requireAdmin, (req, res) => {
  db.prepare("UPDATE admin_notifications SET read = 1").run();
  res.json({ success: true, unread: 0 });
});

// Admin ishi kabul edyar
app.post('/api/admin/tasks/:id/accept', requireAdmin, (req, res) => {
  const task = db.prepare("SELECT * FROM tasks WHERE id = ? AND status = 'done'").get(req.params.id);
  if (!task) return res.status(404).json({ error: 'Tapylmady' });
  if (task.accepted) return res.status(400).json({ error: 'Eyyam kabul edildi' });
  db.prepare("UPDATE tasks SET accepted = 1, accepted_at = datetime('now') WHERE id = ?").run(req.params.id);
  const notifId = Date.now().toString();
  db.prepare("INSERT INTO user_notifications (id, user_id, task_id, task_title, message) VALUES (?, ?, ?, ?, ?)").run(
    notifId, task.assigned_to, task.id, task.title,
    `"${task.title}" ishi kabul edildi! Indiki isha garasyn.`
  );
  res.json({ success: true });
});

// ===== ADMIN: STATISTICS =====
app.get('/api/admin/stats', requireAdmin, (req, res) => {
  const users = db.prepare("SELECT id, fullname, username FROM users WHERE role != 'admin'").all();

  // Daily stats — last 30 days
  const daily = db.prepare(`
    SELECT date(done_at) as day, assigned_to, COUNT(*) as count
    FROM tasks WHERE status='done' AND done_at >= date('now','-30 days')
    GROUP BY day, assigned_to ORDER BY day
  `).all();

  // Weekly stats — last 12 weeks
  const weekly = db.prepare(`
    SELECT strftime('%Y-W%W', done_at) as week, assigned_to, COUNT(*) as count
    FROM tasks WHERE status='done' AND done_at >= date('now','-84 days')
    GROUP BY week, assigned_to ORDER BY week
  `).all();

  // Monthly stats — last 12 months
  const monthly = db.prepare(`
    SELECT strftime('%Y-%m', done_at) as month, assigned_to, COUNT(*) as count
    FROM tasks WHERE status='done' AND done_at >= date('now','-365 days')
    GROUP BY month, assigned_to ORDER BY month
  `).all();

  // Per user totals
  const perUser = users.map(u => ({
    id: u.id, fullname: u.fullname, username: u.username,
    total: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to=?").get(u.id).c,
    done: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to=? AND status='done'").get(u.id).c,
    pending: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to=? AND status='pending'").get(u.id).c,
  }));

  res.json({ users, daily, weekly, monthly, perUser });
});

// ===== ADMIN: RATING =====
app.get('/api/admin/rating', requireAdmin, (req, res) => {
  const users = db.prepare("SELECT id, username, fullname FROM users WHERE role != 'admin'").all();
  const rating = users.map(u => ({
    ...u,
    doneCount: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'done'").get(u.id).c,
    totalCount: db.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ?").get(u.id).c,
    online: isOnline(u.id)
  })).sort((a, b) => b.doneCount - a.doneCount).slice(0, 5);
  res.json(rating);
});

// ===== USER: TASKS =====
app.get('/api/tasks', requireAuth, (req, res) => {
  const tasks = db.prepare("SELECT * FROM tasks WHERE assigned_to = ? ORDER BY created_at DESC").all(req.session.userId);
  res.json(tasks.map(formatTask));
});

app.post('/api/tasks/:id/done', requireAuth, upload.single('file'), (req, res) => {
  const task = db.prepare("SELECT * FROM tasks WHERE id = ? AND assigned_to = ?").get(req.params.id, req.session.userId);
  if (!task) return res.status(404).json({ error: 'Tapylmady' });

  let doneFileId = null;
  if (req.file) {
    doneFileId = Date.now().toString();
    const user = db.prepare("SELECT fullname FROM users WHERE id = ?").get(req.session.userId);
    db.prepare("INSERT INTO files (id, original_name, filename, size, mimetype, uploaded_by, uploader_name) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
      doneFileId, fixEncoding(req.file.originalname), req.file.filename, req.file.size, req.file.mimetype, req.session.userId, user.fullname
    );
  }

  db.prepare("UPDATE tasks SET status = 'done', done_at = datetime('now'), done_note = ?, done_file_id = ? WHERE id = ?").run(
    req.body.note || '', doneFileId, req.params.id
  );

  const user = db.prepare("SELECT fullname FROM users WHERE id = ?").get(req.session.userId);
  const notifId = Date.now().toString();
  db.prepare("INSERT INTO admin_notifications (id, task_id, task_title, user_id, user_name, note, done_file_id) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
    notifId, task.id, task.title, req.session.userId, user.fullname, req.body.note || '', doneFileId
  );
  res.json({ success: true });
});

// ===== USER: FILES =====
app.post('/api/upload', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Fayl saylan' });
  const user = db.prepare("SELECT fullname FROM users WHERE id = ?").get(req.session.userId);
  const fileId = Date.now().toString();
  db.prepare("INSERT INTO files (id, original_name, filename, size, mimetype, uploaded_by, uploader_name) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
    fileId, fixEncoding(req.file.originalname), req.file.filename, req.file.size, req.file.mimetype, req.session.userId, user.fullname
  );
  res.json({ success: true });
});

app.get('/api/files', requireAuth, (req, res) => {
  const userId = req.session.userId;
  const myFiles = db.prepare("SELECT * FROM files WHERE uploaded_by = ? ORDER BY uploaded_at DESC").all(userId);
  // Admin files sent via tasks to this user
  const taskFiles = db.prepare(`
    SELECT f.* FROM files f
    INNER JOIN tasks t ON t.file_id = f.id
    WHERE t.assigned_to = ? AND f.uploaded_by = 'admin'
  `).all(userId);
  const allIds = new Set(myFiles.map(f=>f.id));
  const combined = [...myFiles, ...taskFiles.filter(f=>!allIds.has(f.id))];
  res.json(combined.map(f => ({ ...f, originalName: f.original_name, uploaderName: f.uploader_name, uploadedAt: f.uploaded_at, downloadUrl: `/uploads/${f.filename}` })));
});

app.delete('/api/files/:id', requireAuth, (req, res) => {
  const file = db.prepare("SELECT * FROM files WHERE id = ? AND uploaded_by = ?").get(req.params.id, req.session.userId);
  if (!file) return res.status(403).json({ error: 'Rugsat yok' });
  try { fs.unlinkSync(path.join('uploads', file.filename)); } catch(e) {}
  db.prepare("DELETE FROM files WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// ===== USER: NOTIFICATIONS =====
app.get('/api/notifications', requireAuth, (req, res) => {
  const notifs = db.prepare("SELECT * FROM user_notifications WHERE user_id = ? ORDER BY created_at DESC").all(req.session.userId);
  res.json(notifs.map(n => ({ ...n, read: !!n.read })));
});

app.post('/api/notifications/:id/read', requireAuth, (req, res) => {
  db.prepare("UPDATE user_notifications SET read = 1 WHERE id = ? AND user_id = ?").run(req.params.id, req.session.userId);
  const unread = db.prepare("SELECT COUNT(*) as c FROM user_notifications WHERE user_id = ? AND read = 0").get(req.session.userId).c;
  res.json({ success: true, unread });
});

app.post('/api/notifications/read-all', requireAuth, (req, res) => {
  db.prepare("UPDATE user_notifications SET read = 1 WHERE user_id = ?").run(req.session.userId);
  res.json({ success: true, unread: 0 });
});

// ===== ADMIN: ACCESS LOGS =====
app.get('/api/admin/logs', requireAdmin, (req, res) => {
  const logs = db.prepare("SELECT * FROM access_logs ORDER BY created_at DESC LIMIT 200").all();
  res.json(logs);
});

// Avatar upload
const avatarStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    if (!fs.existsSync('./public/avatars')) fs.mkdirSync('./public/avatars');
    cb(null, './public/avatars/');
  },
  filename: (req, file, cb) => {
    cb(null, req.session.userId + path.extname(file.originalname));
  }
});
const avatarUpload = multer({
  storage: avatarStorage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (!file.mimetype.startsWith('image/')) return cb(new Error('Diňe surat'));
    cb(null, true);
  }
});

app.post('/api/avatar', requireAuth, avatarUpload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Surat saýlan' });
  const avatarPath = '/avatars/' + req.file.filename;
  db.prepare("UPDATE users SET avatar = ? WHERE id = ?").run(avatarPath, req.session.userId);
  res.json({ success: true, avatar: avatarPath });
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Giris gerek' });
  const user = db.prepare("SELECT id, username, fullname, role, avatar FROM users WHERE id = ?").get(req.session.userId);
  if (!user) return res.status(401).json({ error: 'Tapylmady' });
  res.json(user);
});

app.listen(PORT, () => {
  console.log(`Server isleyar: http://localhost:${PORT}`);
  console.log(`Admin: login=admin  parol=admin123`);
});
