const nodemailer = require('nodemailer');
const AppError = require('./AppError');
const { getEnv } = require('../config/env');

const MAIL_TIMEOUT_MS = 10000;

function createTransporter(smtp) {
  return nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.secure,
    connectionTimeout: MAIL_TIMEOUT_MS,
    greetingTimeout: MAIL_TIMEOUT_MS,
    socketTimeout: 15000,
    auth: {
      user: String(smtp.user || '').trim(),
      pass: String(smtp.pass || '').replace(/\s+/g, ''),
    },
  });
}

function resolveBrevoSender(brevo, smtp) {
  const explicitEmail = String(brevo.senderEmail || '').trim();
  if (explicitEmail) {
    return {
      name: String(brevo.senderName || 'Teteth Laundry').trim(),
      email: explicitEmail,
    };
  }

  const fromMatch = String(smtp.from || '').match(/<([^>]+)>/);
  const fallbackEmail = (fromMatch ? fromMatch[1] : smtp.user || '').trim();

  return {
    name: String(brevo.senderName || 'Teteth Laundry').trim(),
    email: fallbackEmail,
  };
}

/**
 * Mengirim email melalui Brevo Transactional Email HTTP API (port 443 HTTPS — aman untuk Railway Free/Trial).
 */
async function sendViaBrevo({ brevo, smtp, to, safeName, subject, textBody, htmlBody }) {
  const sender = resolveBrevoSender(brevo, smtp);
  if (!sender.email) {
    throw new AppError(
      500,
      'Email pengirim Brevo belum dikonfigurasi. Isi BREVO_SENDER_EMAIL pada environment variables.',
      'BREVO_SENDER_MISSING'
    );
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), MAIL_TIMEOUT_MS);

  try {
    const response = await fetch(brevo.apiUrl, {
      method: 'POST',
      headers: {
        'api-key': String(brevo.apiKey).trim(),
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        sender,
        to: [{ email: to, name: safeName }],
        subject,
        textContent: textBody,
        htmlContent: htmlBody,
      }),
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = '';
      try {
        const errBody = await response.json();
        detail = errBody?.message || errBody?.code || '';
      } catch (_) {
        detail = '';
      }
      if (process.env.NODE_ENV !== 'test') {
        console.error('[Brevo Error]', response.status, detail);
      }
      throw new AppError(
        502,
        'Gagal mengirim email OTP pemulihan password. Periksa konfigurasi Brevo API.',
        'MAIL_SEND_FAILED'
      );
    }
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }
    if (process.env.NODE_ENV !== 'test') {
      console.error('[Brevo Network Error]', err.name, err.message);
    }
    throw new AppError(
      502,
      'Gagal mengirim email OTP pemulihan password. Periksa konfigurasi Brevo API.',
      'MAIL_SEND_FAILED'
    );
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Mengirim email berisi kode OTP 6 digit untuk pemulihan password Teteth Laundry.
 * Memprioritaskan Brevo HTTP API jika BREVO_API_KEY diisi; fallback ke SMTP (nodemailer).
 */
async function sendPasswordResetOtp({ to, name, otp, expiresMinutes = 15 }) {
  const { brevo, smtp } = getEnv();
  const safeName = name || 'Pengguna';
  const subject = 'Kode OTP Reset Password — Teteth Laundry';

  const textBody = [
    `Halo ${safeName},`,
    '',
    'Kami menerima permintaan reset password untuk akun Teteth Laundry Anda.',
    `Kode OTP pemulihan Anda: ${otp}`,
    `Kode ini berlaku selama ${expiresMinutes} menit dan hanya dapat digunakan satu kali.`,
    '',
    'Jika Anda tidak meminta reset password, abaikan email ini.',
    '',
    'Salam,',
    'Teteth Laundry (Teteh OS)',
  ].join('\n');

  const htmlBody = `
    <div style="font-family: Arial, sans-serif; max-width: 520px; margin: 0 auto; color: #1f2937;">
      <h2 style="color: #0f766e; margin-bottom: 12px;">Teteth Laundry — Reset Password</h2>
      <p>Halo <strong>${safeName}</strong>,</p>
      <p>Kami menerima permintaan pemulihan password untuk akun Teteth Laundry Anda. Gunakan kode OTP berikut:</p>
      <div style="background: #f0fdfa; border: 1px solid #99f6e4; border-radius: 8px; padding: 16px; text-align: center; margin: 20px 0;">
        <span style="font-size: 28px; font-weight: bold; letter-spacing: 6px; color: #0f766e;">${otp}</span>
      </div>
      <p>Kode OTP ini berlaku selama <strong>${expiresMinutes} menit</strong> dan hanya dapat digunakan satu kali.</p>
      <p style="font-size: 13px; color: #6b7280;">Jika Anda tidak merasa meminta reset password, silakan abaikan email ini.</p>
      <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 20px 0;" />
      <p style="font-size: 12px; color: #9ca3af;">Teteth Laundry (Teteh OS)</p>
    </div>
  `;

  if (String(brevo.apiKey || '').trim()) {
    await sendViaBrevo({ brevo, smtp, to, safeName, subject, textBody, htmlBody });
    return;
  }

  if (!smtp.user || !smtp.pass) {
    throw new AppError(
      500,
      'Konfigurasi email belum tersedia. Isi BREVO_API_KEY atau SMTP_USER dan SMTP_PASS pada environment variables.',
      'SMTP_NOT_CONFIGURED'
    );
  }

  const transporter = createTransporter(smtp);
  try {
    await transporter.sendMail({
      from: smtp.from,
      to,
      subject,
      text: textBody,
      html: htmlBody,
    });
  } catch (err) {
    if (process.env.NODE_ENV !== 'production' && process.env.NODE_ENV !== 'test') {
      console.error('[SMTP Error]', err.code || '', err.responseCode || '', err.message);
    }
    throw new AppError(
      502,
      'Gagal mengirim email OTP pemulihan password. Periksa konfigurasi SMTP server.',
      'MAIL_SEND_FAILED'
    );
  }
}

module.exports = {
  sendPasswordResetOtp,
};
