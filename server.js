const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const morgan = require('morgan');

const app = express();
app.use(express.json());
app.use(cors());
app.use(morgan('dev'));

// ===== Config =====
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key-change-this';
const TOKEN_EXPIRES_IN = process.env.TOKEN_EXPIRES_IN || '2h';
const PORT = process.env.PORT || 3000;

// ===== In-memory stores =====
let users = [
  {
    id: 1,
    name: 'Admin',
    email: 'admin@example.com',
    passwordHash: bcrypt.hashSync('admin123', 10),
    role: 'admin',
    createdAt: new Date().toISOString(),
  },
];
let nextUserId = 2;

let vacancies = [
  { id: 1, title: 'Frontend Developer', company: 'Nusantara Tech', location: 'Bandung', summary: 'Build UI with React.', description: 'Strong JS, React, CSS.', createdBy: 1, createdAt: new Date().toISOString() },
  { id: 2, title: 'Backend Engineer', company: 'Garuda Systems', location: 'Jakarta', summary: 'Node.js APIs.', description: 'Design scalable REST APIs with Node.js and JWT.', createdBy: 1, createdAt: new Date().toISOString() },
];
let nextVacancyId = 3;

let applications = []; // { id, vacancyId, userId, coverLetter, createdAt }
let nextApplicationId = 1;

// ===== Utilities =====
const ok = (data, meta) => ({ success: true, data, meta });
const fail = (message, code = 'BAD_REQUEST', details = null) => ({ success: false, error: { message, code, details } });

function generateToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role, email: user.email },
    JWT_SECRET,
    { expiresIn: TOKEN_EXPIRES_IN }
  );
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json(fail('Missing Bearer token', 'UNAUTHORIZED'));
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // { sub, role, email }
    next();
  } catch {
    return res.status(401).json(fail('Invalid or expired token', 'UNAUTHORIZED'));
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json(fail('Forbidden: insufficient role', 'FORBIDDEN'));
    }
    next();
  };
}

function pick(obj, keys) {
  return keys.reduce((acc, k) => {
    if (obj[k] !== undefined) acc[k] = obj[k];
    return acc;
  }, {});
}

// ===== Health =====
app.get('/', (req, res) => {
  res.json(ok({ status: 'ok', message: 'Job Portal API running' }));
});

// ===== Auth =====
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password, role } = req.body || {};
  if (!name || !email || !password) {
    return res.status(400).json(fail('name, email, password are required'));
  }
  if (users.some(u => u.email === email)) {
    return res.status(409).json(fail('Email already registered', 'CONFLICT'));
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const newUser = {
    id: nextUserId++,
    name,
    email,
    passwordHash,
    role: role === 'admin' ? 'admin' : 'member',
    createdAt: new Date().toISOString(),
  };
  users.push(newUser);
  const token = generateToken(newUser);
  res.status(201).json(ok({ token, user: pick(newUser, ['id', 'name', 'email', 'role']) }));
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json(fail('email and password are required'));
  }
  const user = users.find(u => u.email === email);
  if (!user) return res.status(401).json(fail('Invalid credentials', 'UNAUTHORIZED'));
  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) return res.status(401).json(fail('Invalid credentials', 'UNAUTHORIZED'));
  const token = generateToken(user);
  res.json(ok({ token, user: pick(user, ['id', 'name', 'email', 'role']) }));
});

// ===== Public vacancies (summary + pagination) =====
app.get('/api/vacancies', (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 10));
  const start = (page - 1) * limit;
  const end = start + limit;

  const list = vacancies.map(v => pick(v, ['id', 'title', 'company', 'location', 'summary']));
  const paged = list.slice(start, end);

  res.json(ok(paged, { page, limit, total: list.length }));
});

// ===== Protected vacancy detail =====
app.get('/api/vacancies/:id', authMiddleware, (req, res) => {
  const id = Number(req.params.id);
  const vacancy = vacancies.find(v => v.id === id);
  if (!vacancy) return res.status(404).json(fail('Vacancy not found', 'NOT_FOUND'));
  res.json(ok(vacancy));
});

// ===== Member apply =====
app.post('/api/vacancies/:id/apply', authMiddleware, (req, res) => {
  if (req.user.role !== 'member') {
    return res.status(403).json(fail('Only members can apply', 'FORBIDDEN'));
  }
  const vacancyId = Number(req.params.id);
  const vacancy = vacancies.find(v => v.id === vacancyId);
  if (!vacancy) return res.status(404).json(fail('Vacancy not found', 'NOT_FOUND'));

  const { coverLetter } = req.body || {};
  if (!coverLetter || coverLetter.trim().length < 10) {
    return res.status(400).json(fail('coverLetter is required (min 10 chars)'));
  }

  const alreadyApplied = applications.some(a => a.vacancyId === vacancyId && a.userId === req.user.sub);
  if (alreadyApplied) {
    return res.status(409).json(fail('You already applied to this job', 'CONFLICT'));
  }

  const application = {
    id: nextApplicationId++,
    vacancyId,
    userId: req.user.sub,
    coverLetter: coverLetter.trim(),
    createdAt: new Date().toISOString(),
  };
  applications.push(application);
  res.status(201).json(ok({ message: 'Application submitted', application }));
});

// ===== Member: view own applications =====
app.get('/api/me/applications', authMiddleware, (req, res) => {
  const myApps = applications
    .filter(a => a.userId === req.user.sub)
    .map(a => ({
      id: a.id,
      vacancyId: a.vacancyId,
      coverLetter: a.coverLetter,
      createdAt: a.createdAt,
      vacancy: (() => {
        const v = vacancies.find(vv => vv.id === a.vacancyId);
        return v ? pick(v, ['id', 'title', 'company', 'location']) : null;
      })(),
    }));
  res.json(ok(myApps, { total: myApps.length }));
});

// ===== Admin: manage vacancies =====
app.post('/api/admin/vacancies', authMiddleware, requireRole('admin'), (req, res) => {
  const { title, company, location, summary, description } = req.body || {};
  if (!title || !company || !location || !summary || !description) {
    return res.status(400).json(fail('title, company, location, summary, description are required'));
  }
  const vacancy = {
    id: nextVacancyId++,
    title,
    company,
    location,
    summary,
    description,
    createdBy: req.user.sub,
    createdAt: new Date().toISOString(),
  };
  vacancies.push(vacancy);
  res.status(201).json(ok(vacancy));
});

app.put('/api/admin/vacancies/:id', authMiddleware, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  const idx = vacancies.findIndex(v => v.id === id);
  if (idx === -1) return res.status(404).json(fail('Vacancy not found', 'NOT_FOUND'));

  const allowed = ['title', 'company', 'location', 'summary', 'description'];
  const updates = pick(req.body || {}, allowed);
  vacancies[idx] = { ...vacancies[idx], ...updates };
  res.json(ok(vacancies[idx]));
});

app.delete('/api/admin/vacancies/:id', authMiddleware, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  const idx = vacancies.findIndex(v => v.id === id);
  if (idx === -1) return res.status(404).json(fail('Vacancy not found', 'NOT_FOUND'));
  const removed = vacancies.splice(idx, 1)[0];
  applications = applications.filter(a => a.vacancyId !== id);
  res.json(ok({ message: 'Vacancy deleted', vacancy: removed }));
});

// ===== Admin: list users =====
app.get('/api/admin/users', authMiddleware, requireRole('admin'), (req, res) => {
  const list = users.map(u => pick(u, ['id', 'name', 'email', 'role', 'createdAt']));
  res.json(ok(list, { total: list.length }));
});

// ===== 404 fallback =====
app.use((req, res) => {
  res.status(404).json(fail('Route not found', 'NOT_FOUND'));
});

// ===== Start server =====
app.listen(PORT, () => {
  console.log(`Job Portal API listening on http://localhost:${PORT}`);
});
