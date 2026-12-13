require("dotenv").config();
const path = require("path");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));

app.use(
  session({
    secret: process.env.SESSION_SECRET || "capstone_secret_2026",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24
    }
  })
);

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  allowPublicKeyRetrieval: true,
  ssl: { rejectUnauthorized: false },
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

const ALLOWED_STATUSES = ["Active", "Pending", "Completed"];

async function initDatabase() {
  const conn = await pool.getConnection();
  try {
    await conn.ping();
    console.log("Connected to Railway Cloud MySQL database!");

    await conn.query(`
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        full_name VARCHAR(120) NOT NULL,
        email VARCHAR(160) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(30) NOT NULL DEFAULT 'user',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await conn.query(`
      CREATE TABLE IF NOT EXISTS items (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        title VARCHAR(180) NOT NULL,
        description TEXT,
        status VARCHAR(40) NOT NULL DEFAULT 'Active',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT fk_items_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `);

    console.log("Tables ready (users, items).");
  } finally {
    conn.release();
  }
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ ok: false, message: "Unauthorized. Please log in first." });
  }
  next();
}

function normalizeStatus(status) {
  const clean = status ? String(status).trim() : "Active";
  const matched = ALLOWED_STATUSES.find((s) => s.toLowerCase() === clean.toLowerCase());
  return matched || null;
}

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      ok: true,
      message: "Cloud API and Railway MySQL are connected!",
      user: req.session.user || null
    });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Database health check failed: " + err.message });
  }
});

app.post("/api/register", async (req, res) => {
  try {
    const { full_name, email, password } = req.body;
    const cleanName = full_name ? String(full_name).trim() : "";
    const cleanEmail = email ? String(email).trim().toLowerCase() : "";
    const rawPassword = password ? String(password) : "";

    if (!cleanName || !cleanEmail || !rawPassword) {
      return res.status(400).json({ ok: false, message: "Full name, email, and password are required." });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ ok: false, message: "Please enter a valid email address." });
    }
    if (rawPassword.length < 6) {
      return res.status(400).json({ ok: false, message: "Password must be at least 6 characters." });
    }

    const [existing] = await pool.query("SELECT id FROM users WHERE email = ?", [cleanEmail]);
    if (existing.length > 0) {
      return res.status(409).json({ ok: false, message: "Email is already registered." });
    }

    const passwordHash = await bcrypt.hash(rawPassword, 10);
    const [result] = await pool.query(
      "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
      [cleanName, cleanEmail, passwordHash]
    );

    const sessionUser = {
      id: result.insertId,
      full_name: cleanName,
      email: cleanEmail,
      role: "user"
    };
    req.session.user = sessionUser;

    res.status(201).json({ ok: true, message: "Registered successfully.", user: sessionUser });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Registration failed: " + err.message });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const cleanEmail = email ? String(email).trim().toLowerCase() : "";
    const rawPassword = password ? String(password) : "";

    if (!cleanEmail || !rawPassword) {
      return res.status(400).json({ ok: false, message: "Email and password are required." });
    }

    const [rows] = await pool.query(
      "SELECT id, full_name, email, password_hash, role FROM users WHERE email = ? LIMIT 1",
      [cleanEmail]
    );
    if (rows.length === 0) {
      return res.status(401).json({ ok: false, message: "Invalid email or password." });
    }

    const userRow = rows[0];
    const match = await bcrypt.compare(rawPassword, userRow.password_hash);
    if (!match) {
      return res.status(401).json({ ok: false, message: "Invalid email or password." });
    }

    const sessionUser = {
      id: userRow.id,
      full_name: userRow.full_name,
      email: userRow.email,
      role: userRow.role
    };
    req.session.user = sessionUser;

    res.json({ ok: true, message: "Logged in successfully.", user: sessionUser });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Login failed: " + err.message });
  }
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true, message: "Logged out." });
  });
});

app.get("/api/me", (req, res) => {
  res.json({ ok: true, user: req.session.user || null });
});

// READ with Query (search), Filtering (status), and Sorting
app.get("/api/items", requireAuth, async (req, res) => {
  try {
    const q = req.query.q ? String(req.query.q).trim() : "";
    const statusFilter = req.query.status ? String(req.query.status).trim() : "All";
    const sortBy = req.query.sort ? String(req.query.sort).trim() : "newest";

    let sql = "SELECT id, user_id, title, description, status, created_at FROM items WHERE user_id = ?";
    const params = [req.session.user.id];

    if (q) {
      sql += " AND (title LIKE ? OR description LIKE ?)";
      const likeTerm = `%${q}%`;
      params.push(likeTerm, likeTerm);
    }

    if (statusFilter && statusFilter.toLowerCase() !== "all") {
      const normalized = normalizeStatus(statusFilter);
      if (!normalized) {
        return res.status(400).json({ ok: false, message: "Invalid status filter." });
      }
      sql += " AND status = ?";
      params.push(normalized);
    }

    const sortMap = {
      newest: "id DESC",
      oldest: "id ASC",
      title_asc: "title ASC, id DESC",
      title_desc: "title DESC, id DESC",
      status_asc: "status ASC, id DESC"
    };
    sql += ` ORDER BY ${sortMap[sortBy] || "id DESC"}`;

    const [rows] = await pool.query(sql, params);
    res.json({ ok: true, items: rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Failed to fetch items: " + err.message });
  }
});

// CREATE
app.post("/api/items", requireAuth, async (req, res) => {
  try {
    const { title, description, status } = req.body;
    const cleanTitle = title ? String(title).trim() : "";
    const cleanDesc = description ? String(description).trim() : "";
    const cleanStatus = normalizeStatus(status);

    if (!cleanTitle) {
      return res.status(400).json({ ok: false, message: "Item title is required." });
    }
    if (cleanTitle.length > 180) {
      return res.status(400).json({ ok: false, message: "Title must not exceed 180 characters." });
    }
    if (!cleanStatus) {
      return res.status(400).json({ ok: false, message: "Status must be Active, Pending, or Completed." });
    }

    const [result] = await pool.query(
      "INSERT INTO items (user_id, title, description, status) VALUES (?, ?, ?, ?)",
      [req.session.user.id, cleanTitle, cleanDesc, cleanStatus]
    );

    const [rows] = await pool.query(
      "SELECT id, user_id, title, description, status, created_at FROM items WHERE id = ?",
      [result.insertId]
    );

    res.status(201).json({ ok: true, item: rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Failed to create item: " + err.message });
  }
});

// UPDATE
app.put("/api/items/:id", requireAuth, async (req, res) => {
  try {
    const itemId = Number(req.params.id);
    if (!Number.isInteger(itemId) || itemId <= 0) {
      return res.status(400).json({ ok: false, message: "Invalid item ID." });
    }

    const { title, description, status } = req.body;
    const cleanTitle = title ? String(title).trim() : "";
    const cleanDesc = description ? String(description).trim() : "";
    const cleanStatus = normalizeStatus(status);

    if (!cleanTitle) {
      return res.status(400).json({ ok: false, message: "Item title is required." });
    }
    if (cleanTitle.length > 180) {
      return res.status(400).json({ ok: false, message: "Title must not exceed 180 characters." });
    }
    if (!cleanStatus) {
      return res.status(400).json({ ok: false, message: "Status must be Active, Pending, or Completed." });
    }

    const [result] = await pool.query(
      "UPDATE items SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?",
      [cleanTitle, cleanDesc, cleanStatus, itemId, req.session.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ ok: false, message: "Item not found." });
    }

    const [rows] = await pool.query(
      "SELECT id, user_id, title, description, status, created_at FROM items WHERE id = ?",
      [itemId]
    );

    res.json({ ok: true, message: "Item updated.", item: rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Failed to update item: " + err.message });
  }
});

// DELETE
app.delete("/api/items/:id", requireAuth, async (req, res) => {
  try {
    const itemId = Number(req.params.id);
    if (!Number.isInteger(itemId) || itemId <= 0) {
      return res.status(400).json({ ok: false, message: "Invalid item ID." });
    }

    const [result] = await pool.query(
      "DELETE FROM items WHERE id = ? AND user_id = ?",
      [itemId, req.session.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ ok: false, message: "Item not found." });
    }

    res.json({ ok: true, message: "Item deleted." });
  } catch (err) {
    res.status(500).json({ ok: false, message: "Failed to delete item: " + err.message });
  }
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server running on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database connection error:", err.message);
    process.exit(1);
  });