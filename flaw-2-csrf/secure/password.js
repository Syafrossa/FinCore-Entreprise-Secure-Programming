
const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const pool = require("../../backend/db");

const router = express.Router();

// =====================================
// 1. AUTHENTICATION MIDDLEWARE
// =====================================

function authenticateUser(req, res, next) {

    if (!req.session || !req.session.user) {
        return res.status(401).json({
            status: "error",
            message: "Please login first"
        });
    }

    next();
}

router.use(authenticateUser);

// =====================================
// 2. GENERATE CSRF TOKEN
// =====================================

router.get("/csrf-token", (req, res) => {

    if (!req.session.csrfToken) {
        req.session.csrfToken =
            crypto.randomBytes(32).toString("hex");
    }

    res.set("Cache-Control", "no-store");

    res.json({
        status: "success",
        csrfToken: req.session.csrfToken
    });
});

// =====================================
// 3. VALIDATE CSRF TOKEN
// =====================================

function validateCsrfToken(req, res, next) {

    const submittedToken = req.get("X-CSRF-Token");
    const sessionToken = req.session.csrfToken;

    if (
        typeof submittedToken !== "string" ||
        typeof sessionToken !== "string"
    ) {
        return res.status(403).json({
            status: "error",
            message: "Missing CSRF token"
        });
    }

    const submitted = Buffer.from(submittedToken);
    const expected = Buffer.from(sessionToken);

    if (
        submitted.length !== expected.length ||
        !crypto.timingSafeEqual(submitted, expected)
    ) {
        return res.status(403).json({
            status: "error",
            message: "Invalid CSRF token"
        });
    }

    next();
}

// =====================================
// 4. VALIDATE REQUEST ORIGIN
// =====================================

function validateOrigin(req, res, next) {

    const trustedOrigin = process.env.APP_ORIGIN;

    let requestOrigin = req.get("Origin");

    if (!requestOrigin) {
        const referer = req.get("Referer");

        if (referer) {
            try {
                requestOrigin = new URL(referer).origin;
            } catch {
                requestOrigin = null;
            }
        }
    }

    if (!trustedOrigin || requestOrigin !== trustedOrigin) {
        return res.status(403).json({
            status: "error",
            message: "Untrusted request origin"
        });
    }

    next();
}

// =====================================
// 5. SECURE PASSWORD UPDATE
// =====================================

router.post(
    "/update-password",
    validateCsrfToken,
    validateOrigin,
    async (req, res) => {

        try {

            const userId = req.session.user.id;

            const {
                current_password,
                new_password
            } = req.body || {};

            // Validate required fields

            if (
                typeof current_password !== "string" ||
                typeof new_password !== "string" ||
                !current_password ||
                !new_password
            ) {
                return res.status(400).json({
                    status: "error",
                    message: "Both passwords are required"
                });
            }

            // Validate new password length

            if (
                new_password.length < 8 ||
                Buffer.byteLength(new_password, "utf8") > 72
            ) {
                return res.status(400).json({
                    status: "error",
                    message: "Invalid new password length"
                });
            }

            // Retrieve current password hash

            const result = await pool.query(
                `SELECT password_hash
                 FROM users
                 WHERE id = $1`,
                [userId]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    status: "error",
                    message: "User not found"
                });
            }

            // Verify current password

            const passwordMatch = await bcrypt.compare(
                current_password,
                result.rows[0].password_hash
            );

            if (!passwordMatch) {
                return res.status(401).json({
                    status: "error",
                    message: "Incorrect current password"
                });
            }

            // Hash new password

            const passwordHash = await bcrypt.hash(
                new_password,
                12
            );

            // Secure database update

            const updateResult = await pool.query(
                `UPDATE users
                 SET password_hash = $1
                 WHERE id = $2
                 AND password_hash = $3`,
                [
                    passwordHash,
                    userId,
                    result.rows[0].password_hash
                ]
            );

            if (updateResult.rowCount !== 1) {
                return res.status(409).json({
                    status: "error",
                    message: "Password update conflict"
                });
            }

            // Rotate CSRF token after successful update

            req.session.csrfToken =
                crypto.randomBytes(32).toString("hex");

            res.json({
                status: "success",
                message: "Password updated securely"
            });

        } catch (error) {

            console.error(
                "Secure password update error:",
                error.message
            );

            res.status(500).json({
                status: "error",
                message: "Password update failed"
            });
        }
    }
);

module.exports = router;
