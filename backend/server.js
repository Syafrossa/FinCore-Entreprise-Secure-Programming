require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const session = require("express-session");

const pool = require("./db");

const authRoutes = require("./routes/auth");
const accountRoutes = require("./routes/accounts");
const transactionRoutes = require("./routes/transactions");

const vulnerableTransactionRoutes =
    require("../flaw-1-idor/vulnerable/transactions");
const vulnerableCsrfRoutes =
    require("../flaw-2-csrf/vulnerable/password");
const secureCsrfRoutes =
    require("../flaw-2-csrf/secure/password");

const app = express();
const PORT = process.env.PORT || 3000;

// =====================================
// MIDDLEWARE
// =====================================

app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({
    extended: false
}));

// Session configuration
app.use(session({
    name: "fincore.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false,
        sameSite: "lax",
        maxAge: 30 * 60 * 1000
    }
}));

// =====================================
// HOME ROUTE
// =====================================

app.get("/", (req, res) => {
    res.json({
        message: "Welcome to FinCore Enterprise API",
        status: "Server is running"
    });
});

// =====================================
// DATABASE CONNECTION TEST
// =====================================

app.get("/api/health", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT current_database() AS database, NOW() AS server_time"
        );

        res.json({
            status: "success",
            message: "PostgreSQL connected successfully!",
            database: result.rows[0].database,
            serverTime: result.rows[0].server_time
        });

    } catch (error) {
        console.error("Database connection failed:", error.message);

        res.status(500).json({
            status: "error",
            message: "Database connection failed"
        });
    }
});

// =====================================
// AUTHENTICATION ROUTES
// =====================================

app.use("/api/auth", authRoutes);
app.use("/api/accounts", accountRoutes);
app.use("/api/transactions", transactionRoutes);

// Secure CSRF implementation
app.use("/api/secure/security", secureCsrfRoutes);

// Vulnerable demonstrations - local testing only
if (process.env.ENABLE_VULNERABLE_DEMO === "true") {

    app.use(
        "/api/vulnerable/transactions",
        vulnerableTransactionRoutes
    );

    app.use(
        "/account/security",
        vulnerableCsrfRoutes
    );
}

// =====================================
// START SERVER
// =====================================

app.listen(PORT, "127.0.0.1", () => {
    console.log(`FinCore server running at http://127.0.0.1:${PORT}`);
});
