const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const AppError = require('../utils/AppError');
const db = require('../config/db');
const { getEnv } = require('../config/env');
const userRepository = require('../repositories/userRepository');
const passwordResetRepository = require('../repositories/passwordResetRepository');
const mailer = require('../utils/mailer');

const BCRYPT_SALT_ROUNDS = 10;
const GENERIC_FORGOT_MESSAGE =
  'Jika email terdaftar dan aktif, kode OTP pemulihan telah dikirim.';

function hashResetToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

function safeCompareTokenHash(rawToken, storedHash) {
  if (!rawToken || !storedHash) {
    return false;
  }
  const computed = Buffer.from(hashResetToken(rawToken), 'hex');
  const stored = Buffer.from(String(storedHash), 'hex');
  if (computed.length !== stored.length) {
    return false;
  }
  return crypto.timingSafeEqual(computed, stored);
}

function stripPasswordHash(authUser) {
  if (!authUser) {
    return null;
  }
  const { passwordHash: _ignored, ...publicUser } = authUser;
  return publicUser;
}

/**
 * Memverifikasi kredensial login dan menerbitkan JWT Bearer token jika akun ACTIVE.
 */
async function login({ identifier, password }) {
  const user = await userRepository.findAuthByIdentifier(identifier);
  if (!user) {
    throw new AppError(401, 'Username/email atau password salah.', 'INVALID_CREDENTIALS');
  }

  const isPasswordValid = await bcrypt.compare(password, user.passwordHash);
  if (!isPasswordValid) {
    throw new AppError(401, 'Username/email atau password salah.', 'INVALID_CREDENTIALS');
  }

  if (user.status !== 'ACTIVE') {
    throw new AppError(
      403,
      'Akun Anda berstatus nonaktif. Silakan hubungi Administrator.',
      'ACCOUNT_INACTIVE'
    );
  }

  const { jwt: jwtConfig } = getEnv();
  if (!jwtConfig.secret) {
    throw new AppError(500, 'Konfigurasi JWT_SECRET belum tersedia', 'SERVER_CONFIG_ERROR');
  }

  const token = jwt.sign(
    {
      sub: String(user.id),
      role: user.role,
    },
    jwtConfig.secret,
    {
      expiresIn: jwtConfig.expiresIn,
    }
  );

  return {
    token,
    expiresIn: jwtConfig.expiresIn,
    user: stripPasswordHash(user),
  };
}

/**
 * Mengambil profil terbaru pengguna yang sedang login dari database.
 */
async function getProfile(userId) {
  const user = await userRepository.findById(userId);
  if (!user) {
    throw new AppError(404, 'Pengguna tidak ditemukan', 'ACCOUNT_NOT_FOUND');
  }
  return user;
}

/**
 * Mengirim kode OTP 6 digit untuk pemulihan password.
 * Selalu mengembalikan pesan generik agar tidak terjadi email enumeration.
 */
async function forgotPassword(email) {
  const user = await userRepository.findByEmail(email);
  if (!user || user.status !== 'ACTIVE') {
    return { message: GENERIC_FORGOT_MESSAGE };
  }

  const { resetOtpExpiresMinutes } = getEnv();
  const otp = crypto.randomInt(100000, 1000000).toString();
  const tokenHash = hashResetToken(otp);

  await db.withTransaction(async (connection) => {
    await passwordResetRepository.invalidateActiveTokensByUserId(connection, user.id);
    await passwordResetRepository.createResetToken(connection, {
      userId: user.id,
      tokenHash,
      expiresMinutes: resetOtpExpiresMinutes,
    });
  });

  await mailer.sendPasswordResetOtp({
    to: user.email,
    name: user.name,
    otp,
    expiresMinutes: resetOtpExpiresMinutes,
  });

  return { message: GENERIC_FORGOT_MESSAGE };
}

/**
 * Memverifikasi kecocokan OTP/token reset password terhadap token aktif di database.
 */
async function verifyResetToken({ email, token }) {
  const user = await userRepository.findByEmail(email);
  if (!user || user.status !== 'ACTIVE') {
    throw new AppError(400, 'Kode OTP/token tidak valid atau sudah kedaluwarsa.', 'INVALID_RESET_TOKEN');
  }

  const activeToken = await passwordResetRepository.findLatestActiveTokenByUserId(user.id);
  if (!activeToken || !safeCompareTokenHash(token, activeToken.token_hash)) {
    throw new AppError(400, 'Kode OTP/token tidak valid atau sudah kedaluwarsa.', 'INVALID_RESET_TOKEN');
  }

  return { valid: true };
}

/**
 * Mengatur ulang password menggunakan OTP/token yang valid dalam transaksi SQL atomik.
 */
async function resetPassword({ email, token, password }) {
  return db.withTransaction(async (connection) => {
    const user = await userRepository.findByEmail(email, null, connection);
    if (!user || user.status !== 'ACTIVE') {
      throw new AppError(
        400,
        'Kode OTP/token tidak valid atau sudah kedaluwarsa.',
        'INVALID_RESET_TOKEN'
      );
    }

    const activeToken = await passwordResetRepository.findLatestActiveTokenByUserId(
      user.id,
      connection
    );
    if (!activeToken || !safeCompareTokenHash(token, activeToken.token_hash)) {
      throw new AppError(
        400,
        'Kode OTP/token tidak valid atau sudah kedaluwarsa.',
        'INVALID_RESET_TOKEN'
      );
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);
    await userRepository.updatePasswordHash(connection, user.id, passwordHash);
    await passwordResetRepository.invalidateActiveTokensByUserId(connection, user.id);

    return null;
  });
}

module.exports = {
  login,
  getProfile,
  forgotPassword,
  verifyResetToken,
  resetPassword,
  hashResetToken,
};
