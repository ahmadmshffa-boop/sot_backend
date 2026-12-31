const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.resolve(__dirname, '../../.env') });

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  return String(value).toLowerCase() === 'true';
}

function parsePositiveInt(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function parseCorsOrigins(rawOrigin) {
  if (!rawOrigin || !String(rawOrigin).trim()) {
    return ['http://localhost:5173'];
  }
  return String(rawOrigin)
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

function getEnv() {
  return {
    nodeEnv: process.env.NODE_ENV || 'development',
    port: parsePositiveInt(process.env.PORT, 5000),
    db: {
      host: process.env.DB_HOST || '127.0.0.1',
      port: parsePositiveInt(process.env.DB_PORT, 3306),
      user: process.env.DB_USER || 'root',
      password: process.env.DB_PASSWORD || '',
      database: process.env.DB_NAME || 'teteh_laundry',
      ssl: parseBoolean(process.env.DB_SSL, false),
      connectionLimit: parsePositiveInt(
        process.env.DB_CONNECTION_LIMIT,
        process.env.VERCEL ? 5 : 10
      ),
    },
    jwt: {
      secret: process.env.JWT_SECRET || '',
      expiresIn: process.env.JWT_EXPIRES_IN || '8h',
    },
    corsOrigins: parseCorsOrigins(process.env.CORS_ORIGIN),
    fonnte: {
      enabled: parseBoolean(process.env.FONNTE_ENABLED, true),
      apiUrl: process.env.FONNTE_API_URL || 'https://api.fonnte.com/send',
      token: process.env.FONNTE_TOKEN || '',
    },
    smtp: {
      host: process.env.SMTP_HOST || 'smtp.gmail.com',
      port: parsePositiveInt(process.env.SMTP_PORT, 587),
      secure: parseBoolean(process.env.SMTP_SECURE, false),
      user: process.env.SMTP_USER || '',
      pass: process.env.SMTP_PASS || '',
      from: process.env.MAIL_FROM || 'Teteth Laundry <no-reply@tetehlaundry.local>',
    },
    brevo: {
      apiKey: process.env.BREVO_API_KEY || '',
      apiUrl: process.env.BREVO_API_URL || 'https://api.brevo.com/v3/smtp/email',
      senderName: process.env.BREVO_SENDER_NAME || 'Teteth Laundry',
      senderEmail: process.env.BREVO_SENDER_EMAIL || '',
    },
    resetOtpExpiresMinutes: parsePositiveInt(process.env.RESET_OTP_EXPIRES_MINUTES, 15),
  };
}

function validateEnv() {
  const env = getEnv();
  if (!env.jwt.secret) {
    throw new Error('JWT_SECRET wajib dikonfigurasi pada environment variables.');
  }
  if (env.nodeEnv === 'production' && env.jwt.secret.length < 32) {
    throw new Error('JWT_SECRET pada mode production minimal 32 karakter.');
  }
  return env;
}

module.exports = {
  getEnv,
  validateEnv,
};
