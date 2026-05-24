const path = require('path');
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const classContentDefaults = require('./default-class-content');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 10;
const DB_PATH = path.join(__dirname, 'data', 'ipsa.db');

// ── Database ─────────────────────────────────────────
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) { console.error('Impossible d\'ouvrir la base :', err.message); process.exit(1); }
  console.log('SQLite connecté :', DB_PATH);
});

function dbGet(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => err ? reject(err) : resolve(row));
  });
}

function dbAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows));
  });
}

function dbRun(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) { err ? reject(err) : resolve(this); });
  });
}

// ── Middleware ────────────────────────────────────────
const isProduction = process.env.NODE_ENV === 'production' || process.env.VERCEL === '1';

if (isProduction) {
  app.set('trust proxy', 1);
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const sessionSecret = process.env.SESSION_SECRET || 'ipsa-plateforme-secret-key-2025';
if (isProduction && !process.env.SESSION_SECRET) {
  console.warn('SESSION_SECRET non défini — utilisez une valeur aléatoire en production.');
}

const sessionOptions = {
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 * 60 * 24 * 7, // 7 jours
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
  },
};

if (process.env.MONGO_URI) {
  sessionOptions.store = MongoStore.create({
    mongoUrl: process.env.MONGO_URI,
    collectionName: 'sessions',
  });
} else if (isProduction) {
  console.error('MONGO_URI manquant : les sessions en mémoire ne fonctionnent pas sur Vercel.');
}

app.use(session(sessionOptions));

function sanitizeUser(row) {
  if (!row) return null;
  const { password, ...user } = row;
  return {
    ...user,
    createdAt: user.created_at,
    classe: user.classe || '',
    manages_classe: user.manages_classe || '',
  };
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Non authentifié' });
  next();
}

async function requireAdmin(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Non authentifié' });
  try {
    const user = await dbGet('SELECT role FROM users WHERE id = ?', [req.session.userId]);
    if (!user || user.role !== 'admin') return res.status(403).json({ error: 'Accès refusé' });
    next();
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
}

const VALID_CLASSES = ['3APS', '3APV'];
const CONTENT_SECTIONS = classContentDefaults.SECTIONS;

async function ensureClassContentSchema() {
  try {
    await dbRun(`ALTER TABLE users ADD COLUMN manages_classe TEXT DEFAULT ''`);
  } catch (e) { /* colonne déjà présente */ }
  await dbRun(`
    CREATE TABLE IF NOT EXISTS class_content (
      classe TEXT NOT NULL,
      section TEXT NOT NULL,
      payload TEXT NOT NULL,
      updated_at INTEGER,
      updated_by TEXT,
      PRIMARY KEY (classe, section)
    )
  `);
}

const schemaReady = ensureClassContentSchema().catch((e) => {
  console.error('Schéma class_content :', e);
  throw e;
});

app.use(async (req, res, next) => {
  try {
    await schemaReady;
    next();
  } catch (e) {
    res.status(500).json({ error: 'Erreur initialisation serveur' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));

async function getOrSeedSection(classe, section) {
  const row = await dbGet(
    'SELECT payload FROM class_content WHERE classe = ? AND section = ?',
    [classe, section]
  );
  if (row) return JSON.parse(row.payload);
  const pack = classContentDefaults.getPack(classe);
  const data = pack[section];
  const json = JSON.stringify(data);
  await dbRun(
    `INSERT INTO class_content (classe, section, payload, updated_at, updated_by) VALUES (?,?,?,?,?)`,
    [classe, section, json, Date.now(), 'seed']
  );
  return data;
}

async function buildClassPayload(classe) {
  const out = { classe };
  for (const sec of CONTENT_SECTIONS) {
    out[sec] = await getOrSeedSection(classe, sec);
  }
  return out;
}

// ── Routes API ───────────────────────────────────────

// Vérifier la session courante
app.get('/api/me', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Non authentifié' });
  try {
    const row = await dbGet('SELECT * FROM users WHERE id = ?', [req.session.userId]);
    if (!row) { req.session.destroy(); return res.status(401).json({ error: 'Utilisateur introuvable' }); }
    res.json({ user: sanitizeUser(row) });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Connexion
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email et mot de passe requis' });

  try {
    const row = await dbGet('SELECT * FROM users WHERE LOWER(email) = LOWER(?)', [email.trim()]);
    if (!row) return res.status(401).json({ error: 'Email ou mot de passe incorrect' });

    const match = await bcrypt.compare(password, row.password);
    if (!match) return res.status(401).json({ error: 'Email ou mot de passe incorrect' });

    req.session.userId = row.id;
    res.json({ user: sanitizeUser(row) });
  } catch (e) {
    console.error('Erreur login :', e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Inscription
app.post('/api/register', async (req, res) => {
  const { prenom, nom, email, promo, classe, password } = req.body;
  if (!prenom || !nom || !email || !password) {
    return res.status(400).json({ error: 'Tous les champs sont requis' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Mot de passe trop court (6 caractères min)' });
  }

  try {
    const existing = await dbGet('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [email.trim()]);
    if (existing) return res.status(409).json({ error: 'Cet email est déjà utilisé' });

    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const colors = ['#4f46e5', '#e5395f', '#16a34a', '#d97706', '#0284c7'];
    const count = (await dbGet('SELECT COUNT(*) as c FROM users')).c;
    const id = 'u' + Date.now();

    await dbRun(
      `INSERT INTO users (id, email, password, name, prenom, nom, promo, classe, role, color, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'student', ?, ?)`,
      [id, email.trim().toLowerCase(), hash, `${prenom} ${nom}`, prenom, nom, promo || '', classe || '', colors[count % colors.length], Date.now()]
    );

    const row = await dbGet('SELECT * FROM users WHERE id = ?', [id]);
    req.session.userId = id;
    res.status(201).json({ user: sanitizeUser(row) });
  } catch (e) {
    console.error('Erreur register :', e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Déconnexion
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ ok: true });
  });
});

// Liste des utilisateurs (admin)
app.get('/api/users', requireAdmin, async (req, res) => {
  try {
    const rows = await dbAll('SELECT * FROM users ORDER BY created_at DESC');
    res.json(rows.map(sanitizeUser));
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Contenu pédagogique (emploi du temps, cours, etc.) — une classe = données isolées
app.get('/api/my-class-content', requireAuth, async (req, res) => {
  try {
    const user = await dbGet('SELECT * FROM users WHERE id = ?', [req.session.userId]);
    if (!user) return res.status(401).json({ error: 'Utilisateur introuvable' });

    const classe =
      user.role === 'admin'
        ? (user.manages_classe || '').trim()
        : (user.classe || '').trim();

    if (!VALID_CLASSES.includes(classe)) {
      return res.status(400).json({
        error:
          user.role === 'admin'
            ? 'Compte admin sans classe assignée (manages_classe).'
            : 'Classe étudiant manquante ou invalide.',
      });
    }

    const payload = await buildClassPayload(classe);
    res.json(payload);
  } catch (e) {
    console.error('Erreur my-class-content :', e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Mise à jour d’une section (admin de la classe uniquement)
app.put('/api/class-content/:section', requireAuth, async (req, res) => {
  const { section } = req.params;
  if (!CONTENT_SECTIONS.includes(section)) {
    return res.status(400).json({ error: 'Section inconnue' });
  }
  try {
    const user = await dbGet('SELECT * FROM users WHERE id = ?', [req.session.userId]);
    if (!user || user.role !== 'admin') return res.status(403).json({ error: 'Accès refusé' });

    const manages = (user.manages_classe || '').trim();
    if (!VALID_CLASSES.includes(manages)) {
      return res.status(400).json({ error: 'Aucune classe gérée sur ce compte admin' });
    }

    const body = req.body;
    if (body === undefined || body === null) {
      return res.status(400).json({ error: 'Corps JSON requis (tableau ou objet)' });
    }

    const json = typeof body === 'string' ? body : JSON.stringify(body);
    JSON.parse(json);

    await dbRun(
      `INSERT INTO class_content (classe, section, payload, updated_at, updated_by)
       VALUES (?,?,?,?,?)
       ON CONFLICT(classe, section) DO UPDATE SET
         payload = excluded.payload,
         updated_at = excluded.updated_at,
         updated_by = excluded.updated_by`,
      [manages, section, json, Date.now(), user.id]
    );

    res.json({ ok: true, classe: manages, section });
  } catch (e) {
    console.error('Erreur PUT class-content :', e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Supprimer un utilisateur (admin)
app.delete('/api/users/:id', requireAdmin, async (req, res) => {
  const { id } = req.params;
  try {
    const target = await dbGet('SELECT role FROM users WHERE id = ?', [id]);
    if (!target) return res.status(404).json({ error: 'Utilisateur introuvable' });
    if (target.role === 'admin') return res.status(403).json({ error: 'Impossible de supprimer un admin' });

    await dbRun('DELETE FROM users WHERE id = ?', [id]);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Route protégée — dashboard (redirige vers login si non connecté)
app.get('/dashboard', (req, res) => {
  if (!req.session.userId) return res.redirect('/');
  res.sendFile(path.join(__dirname, 'public', 'ipsa_plateforme.html'));
});

module.exports = app;

// ── Démarrage local (node server.js) ─────────────────
if (require.main === module) {
  schemaReady.then(() => {
    app.listen(PORT, () => {
      console.log(`\n🚀 Serveur IPSA démarré sur http://localhost:${PORT}`);
      console.log(`   Dashboard : http://localhost:${PORT}/ipsa_plateforme.html`);
      console.log(`   Mobile    : http://localhost:${PORT}/ipsa_plateforme_mobile.html\n`);
      if (!process.env.MONGO_URI) {
        console.log('   Sessions : mémoire (définissez MONGO_URI pour la prod)\n');
      }
    });
  }).catch(() => process.exit(1));

  process.on('SIGINT', () => {
    db.close();
    process.exit(0);
  });
}
