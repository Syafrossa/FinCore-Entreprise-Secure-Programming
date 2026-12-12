
const express = require("express");
const crypto = require("crypto");
const pool = require("../db");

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

// Protect all account routes
router.use(authenticateUser);


// =====================================
// 1. VIEW ALL USER ACCOUNTS
// =====================================

router.get("/", async (req, res) => {

    try {

        const userId = req.session.user.id;

        const result = await pool.query(
            `SELECT id, account_number, balance,
                    currency, created_at
             FROM accounts
             WHERE user_id = $1
             ORDER BY id`,
            [userId]
        );

        res.json({
            status: "success",
            message: "Accounts retrieved successfully",
            accounts: result.rows
        });

    } catch (error) {

        console.error("Get accounts error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to retrieve accounts"
        });
    }
});


// =====================================
// 2. VIEW SPECIFIC ACCOUNT
// =====================================

router.get("/:id", async (req, res) => {

    try {

        const userId = req.session.user.id;
        const accountId = Number(req.params.id);

        if (!Number.isInteger(accountId) || accountId <= 0) {
            return res.status(400).json({
                status: "error",
                message: "Invalid account ID"
            });
        }

        const result = await pool.query(
            `SELECT id, account_number, balance,
                    currency, created_at
             FROM accounts
             WHERE id = $1 AND user_id = $2`,
            [accountId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                status: "error",
                message: "Account not found"
            });
        }

        res.json({
            status: "success",
            account: result.rows[0]
        });

    } catch (error) {

        console.error("Get account error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to retrieve account"
        });
    }
});


// =====================================
// 3. CREATE NEW ACCOUNT
// =====================================

router.post("/", async (req, res) => {

    try {

        const userId = req.session.user.id;

        // Generate a unique account number
        const accountNumber =
            "FC" + crypto.randomInt(1000000000, 10000000000);

        const result = await pool.query(
            `INSERT INTO accounts
                (user_id, account_number, balance, currency)
             VALUES ($1, $2, $3, $4)
             RETURNING id, account_number, balance,
                       currency, created_at`,
            [userId, accountNumber, 0, "MYR"]
        );

        res.status(201).json({
            status: "success",
            message: "Account created successfully",
            account: result.rows[0]
        });

    } catch (error) {

        console.error("Create account error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to create account"
        });
    }
});

module.exports = router;
