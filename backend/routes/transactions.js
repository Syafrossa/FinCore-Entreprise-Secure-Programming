
const express = require("express");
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

router.use(authenticateUser);


// =====================================
// 1. VIEW TRANSACTION HISTORY
// =====================================

router.get("/", async (req, res) => {

    try {

        const userId = req.session.user.id;

        const result = await pool.query(
            `SELECT
                t.id,
                t.amount,
                t.status,
                t.created_at,
                sa.account_number AS sender_account_number,
                ra.account_number AS recipient_account_number
             FROM transactions t
             JOIN accounts sa
                ON t.sender_account_id = sa.id
             JOIN accounts ra
                ON t.recipient_account_id = ra.id
             WHERE sa.user_id = $1
                OR ra.user_id = $1
             ORDER BY t.created_at DESC`,
            [userId]
        );

        res.json({
            status: "success",
            message: "Transaction history retrieved",
            transactions: result.rows
        });

    } catch (error) {

        console.error("Transaction history error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to retrieve transactions"
        });
    }
});


// =====================================
// 2. VIEW SPECIFIC TRANSACTION
// =====================================

router.get("/:id", async (req, res) => {

    try {

        const userId = req.session.user.id;
        const transactionId = Number(req.params.id);

        if (!Number.isInteger(transactionId) || transactionId <= 0) {
            return res.status(400).json({
                status: "error",
                message: "Invalid transaction ID"
            });
        }

        const result = await pool.query(
            `SELECT
                t.id,
                t.amount,
                t.status,
                t.created_at,
                sa.account_number AS sender_account_number,
                ra.account_number AS recipient_account_number
             FROM transactions t
             JOIN accounts sa
                ON t.sender_account_id = sa.id
             JOIN accounts ra
                ON t.recipient_account_id = ra.id
             WHERE t.id = $1
                AND (sa.user_id = $2 OR ra.user_id = $2)`,
            [transactionId, userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                status: "error",
                message: "Transaction not found"
            });
        }

        res.json({
            status: "success",
            transaction: result.rows[0]
        });

    } catch (error) {

        console.error("Transaction detail error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to retrieve transaction"
        });
    }
});


// =====================================
// 3. P2P MONEY TRANSFER
// =====================================

router.post("/transfer", async (req, res) => {

    let client;
    let transactionStarted = false;

    try {
        const client = await pool.connect();
        const userId = req.session.user.id;

        const {
            sender_account_id,
            recipient_account_id,
            amount
        } = req.body;

        // Validate account IDs

        if (
            !Number.isInteger(sender_account_id) ||
            !Number.isInteger(recipient_account_id) ||
            sender_account_id <= 0 ||
            recipient_account_id <= 0
        ) {
            return res.status(400).json({
                status: "error",
                message: "Invalid account ID"
            });
        }

        // Validate transfer amount

        const transferAmount = Number(amount);

        if (
            !Number.isFinite(transferAmount) ||
            transferAmount <= 0 ||
            !/^\d+(\.\d{1,2})?$/.test(String(amount))
        ) {
            return res.status(400).json({
                status: "error",
                message: "Invalid transfer amount"
            });
        }

        // Prevent transferring to the same account

        if (sender_account_id === recipient_account_id) {
            return res.status(400).json({
                status: "error",
                message: "Cannot transfer to the same account"
            });
        }

        // Start database transaction

        await client.query("BEGIN");
        transactionStarted = true;

        // Lock both accounts in ID order

        const accountResult = await client.query(
            `SELECT id, user_id, balance, currency
             FROM accounts
             WHERE id = ANY($1::int[])
             ORDER BY id
             FOR UPDATE`,
            [[sender_account_id, recipient_account_id]]
        );

        const sender = accountResult.rows.find(
            account => account.id === sender_account_id
        );

        const recipient = accountResult.rows.find(
            account => account.id === recipient_account_id
        );

        // Verify sender account ownership

        if (!sender || sender.user_id !== userId) {

            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(403).json({
                status: "error",
                message: "You are not authorized to use this sender account"
            });
        }

        // Verify recipient account exists

        if (!recipient) {

            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(404).json({
                status: "error",
                message: "Recipient account not found"
            });
        }

        // Check currency compatibility

        if (sender.currency !== recipient.currency) {

            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(400).json({
                status: "error",
                message: "Account currencies do not match"
            });
        }

        // Check sufficient balance

        if (Number(sender.balance) < transferAmount) {

            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(400).json({
                status: "error",
                message: "Insufficient account balance"
            });
        }

        // Deduct money from sender

        await client.query(
            `UPDATE accounts
             SET balance = balance - $1
             WHERE id = $2`,
            [transferAmount, sender_account_id]
        );

        // Add money to recipient

        await client.query(
            `UPDATE accounts
             SET balance = balance + $1
             WHERE id = $2`,
            [transferAmount, recipient_account_id]
        );

        // Record transaction

        const transactionResult = await client.query(
            `INSERT INTO transactions
                (sender_account_id,
                 recipient_account_id,
                 amount,
                 status)
             VALUES ($1, $2, $3, $4)
             RETURNING *`,
            [
                sender_account_id,
                recipient_account_id,
                transferAmount,
                "completed"
            ]
        );

        // Commit all changes

        await client.query("COMMIT");
        transactionStarted = false;

        res.status(201).json({
            status: "success",
            message: "Money transferred successfully",
            transaction: transactionResult.rows[0]
        });

    } catch (error) {

        if (transactionStarted) {
            await client.query("ROLLBACK");
        }

        console.error("Transfer error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Money transfer failed"
        });

    } finally {

        client.release();
    }
});

module.exports = router;
