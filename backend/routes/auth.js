
const express = require("express");
const bcrypt = require("bcryptjs");
const pool = require("../db");

const router = express.Router();

// =====================================
// 1. USER REGISTRATION
// =====================================

router.post("/register", async (req, res) => {
    try {
        const { full_name, email, password } = req.body;

        // Validate input
        if (!full_name || !email || !password) {
            return res.status(400).json({
                status: "error",
                message: "All fields are required"
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                status: "error",
                message: "Password must be at least 8 characters"
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        // Check whether email already exists
        const existingUser = await pool.query(
            "SELECT id FROM users WHERE email = $1",
            [normalizedEmail]
        );

        if (existingUser.rows.length > 0) {
            return res.status(409).json({
                status: "error",
                message: "Email already registered"
            });
        }

        // Hash password
        const passwordHash = await bcrypt.hash(password, 12);

        // Insert new user into PostgreSQL
        const result = await pool.query(
            `INSERT INTO users (full_name, email, password_hash)
             VALUES ($1, $2, $3)
             RETURNING id, full_name, email, created_at`,
            [full_name.trim(), normalizedEmail, passwordHash]
        );

        res.status(201).json({
            status: "success",
            message: "Registration successful",
            user: result.rows[0]
        });

    } catch (error) {
        console.error("Registration error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Registration failed"
        });
    }
});


// =====================================
// 2. USER LOGIN
// =====================================

router.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                status: "error",
                message: "Email and password are required"
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        // Find user
        const result = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [normalizedEmail]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                status: "error",
                message: "Invalid email or password"
            });
        }

        const user = result.rows[0];

        // Compare password with stored hash
        const passwordMatch = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!passwordMatch) {
            return res.status(401).json({
                status: "error",
                message: "Invalid email or password"
            });
        }

        // Regenerate session after successful login
        req.session.regenerate((err) => {
            if (err) {
                console.error("Session error:", err);

                return res.status(500).json({
                    status: "error",
                    message: "Unable to create session"
                });
            }

            req.session.user = {
                id: user.id,
                full_name: user.full_name,
                email: user.email
            };

            res.json({
                status: "success",
                message: "Login successful",
                user: req.session.user
            });
        });

    } catch (error) {
        console.error("Login error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Login failed"
        });
    }
});


// =====================================
// 3. CHECK LOGIN STATUS
// =====================================

router.get("/me", (req, res) => {

    if (!req.session.user) {
        return res.status(401).json({
            status: "error",
            message: "Not authenticated"
        });
    }

    res.json({
        status: "success",
        user: req.session.user
    });
});


// =====================================
// 4. USER LOGOUT
// =====================================

router.post("/logout", (req, res) => {

    req.session.destroy((err) => {

        if (err) {
            return res.status(500).json({
                status: "error",
                message: "Logout failed"
            });
        }

        res.clearCookie("fincore.sid");

        res.json({
            status: "success",
            message: "Logout successful"
        });
    });
});

module.exports = router;

