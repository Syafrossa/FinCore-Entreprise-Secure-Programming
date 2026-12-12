
const express = require("express");
const bcrypt = require("bcryptjs");
const pool = require("../../backend/db");

const router = express.Router();

// =====================================
// AUTHENTICATION MIDDLEWARE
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
// VULNERABLE PASSWORD UPDATE
// =====================================

router.post("/update-password", async (req, res) => {

    try {
        const userId = req.session.user.id;
        const { new_password } = req.body;

        if (!new_password || new_password.length < 8) {
            return res.status(400).json({
                status: "error",
                message: "Password must be at least 8 characters"
            });
        }

        // Hash the new password
        const passwordHash = await bcrypt.hash(
            new_password,
            12
        );

        // Update password in database
        await pool.query(
            `UPDATE users
             SET password_hash = $1
             WHERE id = $2`,
            [passwordHash, userId]
        );

        res.json({
            status: "success",
            message: "Password updated successfully"
        });

    } catch (error) {
        console.error("Password update error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Password update failed"
        });
    }
});

module.exports = router;
