const authService = require('../services/authService');
const {
  validateLoginPayload,
  validateForgotPasswordPayload,
  validateVerifyResetTokenPayload,
  validateResetPasswordPayload,
} = require('../middleware/validate');
const { sendSuccess } = require('../utils/response');

async function login(req, res, next) {
  try {
    const credentials = validateLoginPayload(req.body);
    const result = await authService.login(credentials);
    return sendSuccess(res, {
      statusCode: 200,
      message: 'Login berhasil',
      data: result,
    });
  } catch (err) {
    return next(err);
  }
}

async function getMe(req, res, next) {
  try {
    const user = await authService.getProfile(req.user.id);
    return sendSuccess(res, {
      statusCode: 200,
      message: 'Data profil pengguna berhasil dimuat',
      data: user,
    });
  } catch (err) {
    return next(err);
  }
}

async function logout(_req, res, next) {
  try {
    return sendSuccess(res, {
      statusCode: 200,
      message: 'Berhasil keluar dari sesi aplikasi',
      data: null,
    });
  } catch (err) {
    return next(err);
  }
}

async function forgotPassword(req, res, next) {
  try {
    const { email } = validateForgotPasswordPayload(req.body);
    const result = await authService.forgotPassword(email);
    return sendSuccess(res, {
      statusCode: 200,
      message: result.message,
      data: null,
    });
  } catch (err) {
    return next(err);
  }
}

async function verifyResetToken(req, res, next) {
  try {
    const payload = validateVerifyResetTokenPayload(req.body);
    const result = await authService.verifyResetToken(payload);
    return sendSuccess(res, {
      statusCode: 200,
      message: 'Kode OTP/token valid.',
      data: result,
    });
  } catch (err) {
    return next(err);
  }
}

async function resetPassword(req, res, next) {
  try {
    const payload = validateResetPasswordPayload(req.body);
    await authService.resetPassword(payload);
    return sendSuccess(res, {
      statusCode: 200,
      message: 'Password baru berhasil diperbarui. Silakan login kembali.',
      data: null,
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  login,
  getMe,
  logout,
  forgotPassword,
  verifyResetToken,
  resetPassword,
};
