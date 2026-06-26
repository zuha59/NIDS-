const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database(':memory:'); // Use in-memory database for demonstration

// Initialize database with tables and sample data
function initDb() {
  return new Promise((resolve, reject) => {
    db.serialize(() => {
      // Create users table
      db.run(`
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE,
          password TEXT,
          secret_note TEXT
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Create failed login attempts table (for intrusion monitoring)
      db.run(`
        CREATE TABLE IF NOT EXISTS failed_logins (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ip TEXT,
          username TEXT,
          timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Insert dummy records for demonstration
      const stmt = db.prepare('INSERT OR IGNORE INTO users (username, password, secret_note) VALUES (?, ?, ?)');
      stmt.run('admin', 'SuperSecurePass123!', 'FLAG{parameterized_queries_save_lives}');
      stmt.run('alice', 'alice123', 'Alice private diary entry: Bob is nice.');
      stmt.run('bob', 'bobsecretpassword', 'Bob private diary entry: Alice has a secret.');
      stmt.finalize((err) => {
        if (err) return reject(err);
        console.log('Database initialized with sample user records.');
        resolve();
      });
    });
  });
}

/**
 * VULNERABLE: Insecure query using string concatenation
 * This is vulnerable to SQL Injection.
 * Example payload: admin' --
 */
function insecureLogin(username, password) {
  return new Promise((resolve, reject) => {
    // Constructing raw SQL via interpolation - HIGHLY INSECURE!
    const query = `SELECT id, username, secret_note FROM users WHERE username = '${username}' AND password = '${password}'`;
    console.log(`[SQL Execution] Executing INSECURE query: ${query}`);
    
    db.get(query, [], (err, row) => {
      if (err) {
        return reject(err);
      }
      resolve(row);
    });
  });
}

/**
 * SECURE: Parameterized query (Prepared Statements)
 * Safe from SQL Injection because input values are treated strictly as data, not executable code.
 */
function secureLogin(username, password) {
  return new Promise((resolve, reject) => {
    // Using placeholders (?) and passing parameters as an array - SECURE!
    const query = 'SELECT id, username, secret_note FROM users WHERE username = ? AND password = ?';
    console.log(`[SQL Execution] Executing SECURE parameterized query: ${query} with params: [${username}, ****]`);
    
    db.get(query, [username, password], (err, row) => {
      if (err) {
        return reject(err);
      }
      resolve(row);
    });
  });
}

/**
 * Logs a failed login attempt for threat monitoring.
 */
function logFailedAttempt(ip, username) {
  return new Promise((resolve, reject) => {
    const query = 'INSERT INTO failed_logins (ip, username) VALUES (?, ?)';
    db.run(query, [ip, username], (err) => {
      if (err) {
        return reject(err);
      }
      resolve();
    });
  });
}

/**
 * Checks how many failed attempts have been recorded for an IP within the last X minutes.
 */
function getFailedAttemptsCount(ip, minutes = 5) {
  return new Promise((resolve, reject) => {
    const query = `
      SELECT COUNT(*) AS count 
      FROM failed_logins 
      WHERE ip = ? 
        AND timestamp >= datetime('now', '-${minutes} minutes')
    `;
    db.get(query, [ip], (err, row) => {
      if (err) {
        return reject(err);
      }
      resolve(row ? row.count : 0);
    });
  });
}

module.exports = {
  initDb,
  insecureLogin,
  secureLogin,
  logFailedAttempt,
  getFailedAttemptsCount,
  db
};
