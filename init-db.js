const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');

const DB_PATH = path.join(__dirname, 'data', 'ipsa.db');
const SALT_ROUNDS = 10;

const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) { console.error('Erreur ouverture DB :', err.message); process.exit(1); }
  console.log('Connecté à', DB_PATH);
});

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id          TEXT PRIMARY KEY,
      email       TEXT UNIQUE NOT NULL,
      password    TEXT NOT NULL,
      name        TEXT NOT NULL,
      prenom      TEXT,
      nom         TEXT,
      promo       TEXT,
      classe      TEXT DEFAULT '',
      role        TEXT DEFAULT 'student',
      color       TEXT,
      created_at  INTEGER
    )
  `);

  db.run(`ALTER TABLE users ADD COLUMN manages_classe TEXT DEFAULT ''`, () => {});

  const rayanHash = bcrypt.hashSync('Rayan@9019.', SALT_ROUNDS);
  const amarHash = bcrypt.hashSync('Amar@app26.', SALT_ROUNDS);
  const testHash = bcrypt.hashSync('Test1234!', SALT_ROUNDS);

  // Retire l’ancien admin démo et toute ligne qui utiliserait déjà ces emails (pour recréer les admins)
  db.run(
    `DELETE FROM users WHERE id = 'admin-root'
       OR email IN ('admin@ipsa.fr', 'rayan.belaidi@ipsa.fr', 'amar.belaidi@ipsa.fr')`
  );

  db.run(
    `INSERT INTO users (id, email, password, name, prenom, nom, promo, classe, role, color, manages_classe, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      'admin-rayan',
      'rayan.belaidi@ipsa.fr',
      rayanHash,
      'Rayan Belaidi',
      'Rayan',
      'Belaidi',
      'Admin',
      '',
      'admin',
      '#e5395f',
      '3APS',
      Date.now(),
    ]
  );

  db.run(
    `INSERT INTO users (id, email, password, name, prenom, nom, promo, classe, role, color, manages_classe, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      'admin-amar',
      'amar.belaidi@ipsa.fr',
      amarHash,
      'Amar Belaidi',
      'Amar',
      'Belaidi',
      'Admin',
      '',
      'admin',
      '#0284c7',
      '3APV',
      Date.now(),
    ]
  );

  db.run(
    `INSERT OR IGNORE INTO users (id, email, password, name, prenom, nom, promo, classe, role, color, manages_classe, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ['test-user', 'etudiant@ipsa.fr', testHash, 'Jean Dupont', 'Jean', 'Dupont', '2028', '3APS', 'student', '#4f46e5', '', Date.now()]
  );
});

db.close((err) => {
  if (err) console.error('Erreur fermeture DB :', err.message);
  console.log('\n=== Base de données initialisée ===');
  console.log('Admin 1 : rayan.belaidi@ipsa.fr  / Rayan@9019.');
  console.log('Admin 2 : amar.belaidi@ipsa.fr  / Amar@app26.');
  console.log('Test    : etudiant@ipsa.fr       / Test1234!');
  console.log('Fichier DB :', DB_PATH);
});
