require("dotenv").config();

const express = require("express");
const cors = require("cors");
const db = require("./db");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const multer = require("multer");
const path = require("path");

const app = express();

const SECRET_KEY = process.env.JWT_SECRET || "dev_secret_key";

app.use(cors());
app.use(express.json());

// ─────────────────────────────────────────────
// AUDIT  FUNCTION (REAL SYSTEM)
// ─────────────────────────────────────────────

const logAction = (user_id, action) => {
  db.query(
    "INSERT INTO access_logs (user_id, action) VALUES (?, ?)",
    [user_id, action],
    (err) => {
      if (err) console.error("Audit failed:", err);
    }
  );
};

// ─────────────────────────────────────────────
// MULTER CONFIG
// ─────────────────────────────────────────────

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "uploads/");
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + path.extname(file.originalname));
  },
});

const upload = multer({ storage });

app.use("/uploads", express.static("uploads"));

// ─────────────────────────────────────────────
// TEST ROUTE
// ─────────────────────────────────────────────

app.get("/", (req, res) => {
  res.send("Server is running");
});

// ─────────────────────────────────────────────
// AUTH MIDDLEWARE
// ─────────────────────────────────────────────

const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "No token" });
  }

  const token = authHeader.split(" ")[1]; // IMPORTANT

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      return res.status(403).json({ message: "Invalid token" });
    }

    req.user = user;
    next();
  });
};

const authorizeRole = (roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return res.status(403).send("Forbidden");
  }
  next();
};

// ─────────────────────────────────────────────
// DASHBOARD STATS
// ─────────────────────────────────────────────

app.get("/dashboard-stats", verifyToken, (req, res) => {
  const stats = {};

  db.query("SELECT COUNT(*) AS totalCases FROM cases", (err, r1) => {
    if (err) return res.status(500).send(err);

    stats.totalCases = r1[0].totalCases;

    db.query(
      "SELECT COUNT(*) AS activeCases FROM cases WHERE status='Active'",
      (err, r2) => {
        if (err) return res.status(500).send(err);

        stats.activeCases = r2[0].activeCases;

        db.query(
          "SELECT COUNT(*) AS totalEvidence FROM evidence",
          (err, r3) => {
            if (err) return res.status(500).send(err);

            stats.totalEvidence = r3[0].totalEvidence;

            res.json(stats);
          }
        );
      }
    );
  });
});

// ─────────────────────────────────────────────
// LOGIN (WITH AUDIT )
// ─────────────────────────────────────────────

app.post("/login", (req, res) => {

  const { username, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, result) => {

      if (err) {
        return res.status(500).json({ error: "DB error" });
      }

      if (!result.length) {
        return res.status(401).json({ error: "User not found" });
      }

      const user = result[0];

      // ⚠️ TEMP FIX (since bcrypt not used yet)
      const isMatch = true;

      if (!isMatch) {
        return res.status(401).json({ error: "Invalid password" });
      }

      const token = jwt.sign(
        { id: user.user_id, role: user.role },
        SECRET_KEY,
        { expiresIn: "1h" }
      );

      logAction(user.user_id, "User logged in");

      res.json({
        token,
        user: {
          id: user.user_id,
          username: user.username,
          role: user.role,
        },
      });
    }
  );
});

// ─────────────────────────────────────────────
// USERS (FIXED AUDIT)
// ─────────────────────────────────────────────

app.get("/users", verifyToken, authorizeRole(["admin"]), (req, res) => {
  db.query("SELECT * FROM users", (err, result) => {
    if (err) return res.status(500).send(err);

    // ✅ correct log
    logAction(req.user.id, "Viewed users list");

    res.json(result);
  });
});

// ─────────────────────────────────────────────
// CASES
// ─────────────────────────────────────────────

app.get("/cases", verifyToken, (req, res) => {
  db.query("SELECT * FROM cases", (err, result) => {
    if (err) return res.status(500).send(err);
    res.json(result);
  });
});

// CREATE CASE (WITH LOG)
app.post(
  "/cases",
  verifyToken,
  authorizeRole(["admin", "officer"]),
  (req, res) => {
    const { title, description, status, priority } = req.body;

    db.query(
      `INSERT INTO cases (title, description, status, priority, created_by)
       VALUES (?, ?, ?, ?, ?)`,
      [title, description, status, priority, req.user.id],
      (err, result) => {
        if (err) return res.status(500).send(err);

        // ✅ AUDIT 
        logAction(req.user.id, `Created case: ${title}`);

        res.json({
          message: "Case created",
          caseId: result.insertId,
        });
      }
    );
  }
);

// UPDATE CASE (WITH LOG)
app.put(
  "/cases/:id",
  verifyToken,
  authorizeRole(["admin", "officer"]),
  (req, res) => {
    const { title, status, priority } = req.body;

    db.query(
      "UPDATE cases SET title=?, status=?, priority=? WHERE case_id=?",
      [title, status, priority, req.params.id],
      (err) => {
        if (err) return res.status(500).send(err);

        logAction(req.user.id, `Updated case ID: ${req.params.id}`);

        res.json({ message: "Case updated" });
      }
    );
  }
);

// DELETE CASE (WITH LOG)
app.delete(
  "/cases/:id",
  verifyToken,
  authorizeRole(["admin"]),
  (req, res) => {
    db.query(
      "DELETE FROM cases WHERE case_id=?",
      [req.params.id],
      (err) => {
        if (err) return res.status(500).send(err);

        logAction(req.user.id, `Deleted case ID: ${req.params.id}`);

        res.json({ message: "Case deleted" });
      }
    );
  }
);

// ─────────────────────────────────────────────
// EVIDENCE UPLOAD (WITH LOG)
// ─────────────────────────────────────────────

app.post(
  "/upload-evidence",
  verifyToken,
  authorizeRole(["admin", "officer", "stf"]),
  upload.single("evidence"),
  (req, res) => {
    if (!req.file) return res.status(400).send("No file uploaded");

    db.query(
      `INSERT INTO evidence (case_id, report_id, image_path, uploaded_by)
       VALUES (?, ?, ?, ?)`,
      [1, 1, `/uploads/${req.file.filename}`, req.user.id],
      (err) => {
        if (err) return res.status(500).send(err);

        logAction(req.user.id, "Uploaded evidence");

        res.json({
          message: "Uploaded",
          path: `/uploads/${req.file.filename}`,
        });
      }
    );
  }
);

// ─────────────────────────────────────────────
// EVIDENCE GET
// ─────────────────────────────────────────────

app.get("/evidence", verifyToken, (req, res) => {
  db.query(
    "SELECT * FROM evidence ORDER BY uploaded_at DESC",
    (err, result) => {
      if (err) return res.status(500).send(err);
      res.json(result);
    }
  );
});

// ─────────────────────────────────────────────
// AUDIT 
// ─────────────────────────────────────────────

app.get("/audit-logs", verifyToken, authorizeRole(["admin"]), (req, res) => {
  db.query(
    "SELECT * FROM access_logs ORDER BY timestamp DESC",
    (err, result) => {
      if (err) return res.status(500).send(err);
      res.json(result);
    }
  );
});

// ─────────────────────────────────────────────
// START SERVER
// ─────────────────────────────────────────────

app.listen(5001, () => {
  console.log("Server running on port 5001");
});