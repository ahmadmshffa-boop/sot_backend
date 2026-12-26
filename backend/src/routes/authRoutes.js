const express = require('express');
const authController = require('../controllers/authController');
const authMiddleware = require('../middleware/authMiddleware');
const { createRateLimiter } = require('../middleware/rateLimiter');

const router = express.Router();
const loginRateLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, maxAttempts: 20 });
const forgotPasswordRateLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, maxAttempts: 10 });
const verifyOtpRateLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, maxAttempts: 20 });

router.post('/login', loginRateLimiter, authController.login);
router.post('/forgot-password', forgotPasswordRateLimiter, authController.forgotPassword);
router.post('/verify-reset-token', verifyOtpRateLimiter, authController.verifyResetToken);
router.post('/reset-password', verifyOtpRateLimiter, authController.resetPassword);
router.get('/me', authMiddleware, authController.getMe);
router.post('/logout', authMiddleware, authController.logout);

module.exports = router;
