const bcrypt = require('bcrypt');
const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const nodemailer = require('nodemailer');

const app = express();
const dbFile = path.join(__dirname, 'messages.db');
const db = new sqlite3.Database(dbFile);
const SALT_ROUNDS = 10;

const session = require('express-session');

// Session (used for admin login)
app.use(session({
  secret: process.env.SESSION_SECRET || 'change_this_secret',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

// init DB
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.all(`PRAGMA table_info(admins)`, (err, rows) => {
    if (!err && Array.isArray(rows) && !rows.some(col => col.name === 'email')) {
      db.run('ALTER TABLE admins ADD COLUMN email TEXT');
    }
  });

  const defaultAdminUser = process.env.ADMIN_USER || 'admin';
  const defaultAdminEmail = (process.env.ADMIN_EMAIL || 'ashishkushwah20040301@gmail.com').trim().toLowerCase();
  const defaultAdminPass = process.env.ADMIN_PASS || 'password';

  db.run(
    'UPDATE admins SET email = ? WHERE username = ? AND (email IS NULL OR TRIM(email) = "")',
    [defaultAdminEmail, defaultAdminUser],
    (updateErr) => {
      if (updateErr) console.error('Failed to normalize default admin email:', updateErr);
    }
  );

  db.get('SELECT COUNT(*) AS count FROM admins', (err, row) => {
    if (!err && row && row.count === 0) {
      bcrypt.hash(defaultAdminPass, SALT_ROUNDS, (hashErr, hash) => {
        if (!hashErr) {
          db.run('INSERT INTO admins (username, email, password_hash) VALUES (?, ?, ?)', [defaultAdminUser, defaultAdminEmail, hash], (insertErr) => {
            if (insertErr) console.error('Failed to create default admin:', insertErr);
            else console.log(`Created default admin account: ${defaultAdminEmail}`);
          });
        } else {
          console.error('Failed to hash default admin password:', hashErr);
        }
      });
    }
  });
});

const transporter = process.env.MAIL_HOST ? nodemailer.createTransport({
  host: process.env.MAIL_HOST,
  port: Number(process.env.MAIL_PORT) || 587,
  secure: process.env.MAIL_SECURE === 'true',
  auth: {
    user: process.env.MAIL_USER,
    pass: process.env.MAIL_PASS
  }
}) : null;
const mailFrom = process.env.MAIL_FROM || 'no-reply@example.com';

if (transporter) {
  transporter.verify((err) => {
    if (err) {
      console.error('SMTP configuration invalid:', err.message || err);
    } else {
      console.log('SMTP is configured and ready.');
    }
  });
} else {
  console.log('SMTP is not configured.');
}

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const adminPageStyles = `<link rel="stylesheet" href="/css/admin.css">`;

// Simple auth middleware
function requireLogin(req, res, next) {
  if (req.session && req.session.authenticated) return next();
  return res.redirect('/admin/login');
}

app.post('/api/messages', (req, res) => {
  const { name, email, message } = req.body;
  if (!name || !email || !message) return res.status(400).json({ error: 'Missing fields' });

  const stmt = db.prepare('INSERT INTO messages (name, email, message) VALUES (?, ?, ?)');
  stmt.run(name, email, message, function (err) {
    if (err) return res.status(500).json({ error: 'Database error' });
    res.json({ success: true, id: this.lastID });
  });
  stmt.finalize();
});

// Delete a single message
app.delete('/api/messages/:id', requireLogin, (req, res) => {
  const id = req.params.id;
  db.run('DELETE FROM messages WHERE id = ?', [id], function (err) {
    if (err) return res.status(500).json({ error: 'Database error' });
    res.json({ success: true });
  });
});

// Delete all messages
app.post('/api/messages/delete-all', requireLogin, (req, res) => {
  db.run('DELETE FROM messages', function (err) {
    if (err) return res.status(500).json({ error: 'Database error' });
    res.json({ success: true });
  });
});

app.get('/admin', (req, res) => {
  return res.redirect('/admin/login');
});

app.get('/admin/messages', requireLogin, (req, res) => {
  const searchQuery = req.query.search ? req.query.search.toLowerCase() : '';
  const filterType = req.query.filter || 'all';
  
  db.all('SELECT * FROM messages ORDER BY created_at DESC', (err, rows) => {
    if (err) return res.status(500).send('Database error');

    // Filter messages based on search and filter type
    let filtered = rows;
    if (searchQuery) {
      filtered = rows.filter(r => 
        r.name.toLowerCase().includes(searchQuery) ||
        r.email.toLowerCase().includes(searchQuery) ||
        r.message.toLowerCase().includes(searchQuery)
      );
    }

    const total = rows.length;
    const displayed = filtered.length;

    let tableRows = '';
    if (filtered.length === 0) {
      tableRows = `<tr><td colspan="6" style="text-align: center; padding: 2.4rem;">No messages found</td></tr>`;
    } else {
      filtered.forEach(r => {
        const date = new Date(r.created_at).toLocaleDateString() + ' ' + new Date(r.created_at).toLocaleTimeString();
        tableRows += `<tr>
          <td>${r.id}</td>
          <td>${escapeHtml(r.name)}</td>
          <td><a href="mailto:${escapeHtml(r.email)}">${escapeHtml(r.email)}</a></td>
          <td>${escapeHtml(r.message.substring(0, 50))}${r.message.length > 50 ? '...' : ''}</td>
          <td>${date}</td>
          <td><div class="admin-actions-col">
            <button class="btn-delete" onclick="deleteMessage(${r.id})">Delete</button>
          </div></td>
        </tr>`;
      });
    }

    const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Messages - Admin</title>
  <link rel="stylesheet" href="/css/admin.css">
</head>
<body>
  <div class="admin-shell">
    <div class="admin-section">
      <div class="admin-header">
        <h1>Messages</h1>
        <p>Manage all contact form submissions from your website</p>
      </div>

      <div class="stats">
        <div class="stat-box">
          <div class="stat-number">${total}</div>
          <div class="stat-label">Total Messages</div>
        </div>
        <div class="stat-box">
          <div class="stat-number">${displayed}</div>
          <div class="stat-label">Displaying</div>
        </div>
      </div>

      <div class="admin-controls">
        <div class="admin-search">
          <input type="text" id="searchInput" placeholder="Search by name, email, or message..." onkeyup="filterMessages()">
        </div>
        <div class="admin-filters">
          <button class="active" onclick="resetSearch()">All</button>
          <button onclick="sortByRecent()">Recent</button>
          <button onclick="sortByOldest()">Oldest</button>
        </div>
      </div>

      <div class="admin-table-wrapper">
        <table class="admin-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Name</th>
              <th>Email</th>
              <th>Message</th>
              <th>Date</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody id="messagesTable">
            ${tableRows}
          </tbody>
        </table>
      </div>

      <div class="admin-meta">
        <button onclick="deleteAllRead()" class="btn-delete" style="background: #5b5b5c; color: white;">Clear All</button>
        <a href="/admin/logout">Logout</a>
        <a href="/">Back to site</a>
      </div>
    </div>
  </div>

  <script>
    let allMessages = ${JSON.stringify(rows)};

    function deleteMessage(id) {
      if (!confirm('Are you sure you want to delete this message?')) return;
      
      fetch('/api/messages/' + id, { method: 'DELETE' })
        .then(res => res.json())
        .then(data => {
          if (data.success) {
            location.reload();
          } else {
            alert('Error deleting message');
          }
        })
        .catch(err => {
          console.error(err);
          alert('Error deleting message');
        });
    }

    function deleteAllRead() {
      if (!confirm('Are you sure you want to delete ALL messages? This cannot be undone.')) return;
      
      fetch('/api/messages/delete-all', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
          if (data.success) {
            location.reload();
          } else {
            alert('Error deleting messages');
          }
        })
        .catch(err => {
          console.error(err);
          alert('Error deleting messages');
        });
    }

    function filterMessages() {
      const search = document.getElementById('searchInput').value.toLowerCase();
      const filtered = allMessages.filter(m => 
        m.name.toLowerCase().includes(search) ||
        m.email.toLowerCase().includes(search) ||
        m.message.toLowerCase().includes(search)
      );
      updateTable(filtered);
    }

    function sortByRecent() {
      const sorted = [...allMessages].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
      updateTable(sorted);
    }

    function sortByOldest() {
      const sorted = [...allMessages].sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
      updateTable(sorted);
    }

    function resetSearch() {
      document.getElementById('searchInput').value = '';
      updateTable(allMessages);
    }

    function updateTable(messages) {
      let tableRows = '';
      if (messages.length === 0) {
        tableRows = '<tr><td colspan="6" style="text-align: center; padding: 2.4rem;">No messages found</td></tr>';
      } else {
        messages.forEach(r => {
          const date = new Date(r.created_at).toLocaleDateString() + ' ' + new Date(r.created_at).toLocaleTimeString();
          tableRows += \`<tr>
            <td>\${r.id}</td>
            <td>\${escapeHtml(r.name)}</td>
            <td><a href="mailto:\${escapeHtml(r.email)}">\${escapeHtml(r.email)}</a></td>
            <td>\${escapeHtml(r.message.substring(0, 50))}\${r.message.length > 50 ? '...' : ''}</td>
            <td>\${date}</td>
            <td><div class="admin-actions-col">
              <button class="btn-delete" onclick="deleteMessage(\${r.id})">Delete</button>
            </div></td>
          </tr>\`;
        });
      }
      document.getElementById('messagesTable').innerHTML = tableRows;
    }

    function escapeHtml(str) {
      if (!str) return '';
      const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
      };
      return String(str).replace(/[&<>"']/g, m => map[m]);
    }
  </script>
</body>
</html>`;
    res.send(html);
  });
});

app.get('/admin/login', (req, res) => {
  const error = req.query.error ? escapeHtml(req.query.error) : '';
  const info = req.query.info ? escapeHtml(req.query.info) : '';
  const messageHtml = error ? `<p class="admin-error">${error}</p>` : info ? `<p class="admin-alert">${info}</p>` : '';

  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin Login</title>
  <link rel="stylesheet" href="/css/admin.css">
</head>
<body>
  <div class="admin-shell admin-login-shell">
    <div class="admin-section">
      <div class="admin-header" style="text-align:center;">
        <h1>Admin Dashboard</h1>
        <p>Sign in to access your message dashboard</p>
      </div>
      <div class="admin-login-card">
        <div class="admin-card">
          <form method="post" action="/admin/login">
            <div class="admin-field">
              <label>Username</label>
              <input name="username" type="text" required>
            </div>
            <div class="admin-field">
              <label>Password</label>
              <input name="password" type="password" required>
            </div>
            <button type="submit" class="btn-primary">Login</button>
          </form>
          ${messageHtml}
          <p class="admin-note admin-login-note">Enter your admin credentials to continue.</p>
          <div class="admin-meta">
            <a href="/" style="flex: 1;">Back to homepage</a>
          </div>
        </div>
      </div>
    </div>
  </div>
</body>
</html>`;
  res.send(html);
});

app.post('/admin/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.send('<p>Invalid credentials. <a href="/admin/login">Try again</a></p>');

  db.get('SELECT password_hash FROM admins WHERE username = ?', [username], (err, row) => {
    if (err) return res.status(500).send('Database error');

    const invalid = () => res.send('<p>Invalid credentials. <a href="/admin/login">Try again</a></p>');
    if (row && row.password_hash) {
      return bcrypt.compare(password, row.password_hash, (err, match) => {
        if (err || !match) return invalid();
        req.session.authenticated = true;
        return res.redirect('/admin/messages');
      });
    }

    const envUser = process.env.ADMIN_USER || 'admin';
    const envPass = process.env.ADMIN_PASS || 'password';
    if (username === envUser && password === envPass) {
      req.session.authenticated = true;
      return res.redirect('/admin/messages');
    }

    return invalid();
  });
});

app.get('/admin/setup', (req, res) => {
  db.get('SELECT COUNT(*) AS count FROM admins', (err, row) => {
    if (err) return res.status(500).send('Database error');
    if (row && row.count > 0) return res.redirect('/admin/login');

    const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin Setup</title>
  <link rel="stylesheet" href="/css/admin.css">
</head>
<body>
  <div class="admin-shell admin-login-shell">
    <div class="admin-section">
      <div class="admin-header" style="text-align:center;">
        <h1>Admin Setup</h1>
        <p>Create your admin account and secure the dashboard.</p>
      </div>
      <div class="admin-login-card">
        <div class="admin-card">
          <form method="post" action="/admin/setup">
            <div class="admin-field">
              <label>Username</label>
              <input name="username" type="text" required>
            </div>
            <div class="admin-field">
              <label>Email</label>
              <input name="email" type="email" required>
            </div>
            <div class="admin-field">
              <label>Password</label>
              <input name="password" type="password" required>
            </div>
            <div class="admin-field">
              <label>Confirm Password</label>
              <input name="confirmPassword" type="password" required>
            </div>
            <button type="submit" class="btn-primary">Create Admin</button>
          </form>
          <p class="admin-note admin-login-note">After setup, sign in through the admin login.</p>
          <div class="admin-meta">
            <a href="/admin/login">Back to login</a>
          </div>
        </div>
      </div>
    </div>
  </div>
</body>
</html>`;
    res.send(html);
  });
});

app.post('/admin/setup', (req, res) => {
  const { username, email, password, confirmPassword } = req.body;
  if (!username || !email || !password || password !== confirmPassword) {
    return res.send('<p>Passwords must match and fields must not be empty. <a href="/admin/setup">Try again</a></p>');
  }

  const normalizedEmail = email.trim().toLowerCase();
  bcrypt.hash(password, SALT_ROUNDS, (err, hash) => {
    if (err) return res.status(500).send('Error creating admin');

    db.run('INSERT INTO admins (username, email, password_hash) VALUES (?, ?, ?)', [username, normalizedEmail, hash], function (err) {
      if (err) return res.status(500).send('Database error or username already exists');
      res.send('<p>Admin account created. <a href="/admin/login">Login now</a></p>');
    });
  });
});

app.get('/admin/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

app.use(express.static(__dirname));

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
