const nodemailer = require('nodemailer');
const AppError = require('./AppError');
const { getEnv } = require('../config/env');

function createTransporter(smtp) {
  return nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.secure,
    auth: {
      user: String(smtp.user || '').trim(),
      pass: String(smtp.pass || '').replace(/\s+/g, ''),
    },
  });
}

/**
 * Mengirim email berisi kode OTP 6 digit untuk pemulihan password Teteth Laundry.
 */
async function sendPasswordResetOtp({ to, name, otp, expiresMinutes = 15 }) {
  const { smtp } = getEnv();

  if (!smtp.user || !smtp.pass) {
    throw new AppError(
      500,
      'Konfigurasi SMTP email belum tersedia. Lengkapi SMTP_USER dan SMTP_PASS pada file .env.',
      'SMTP_NOT_CONFIGURED'
    );
  }

  const transporter = createTransporter(smtp);
  const safeName = name || 'Pengguna';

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

  try {
    await transporter.sendMail({
      from: smtp.from,
      to,
      subject: 'Kode OTP Reset Password — Teteth Laundry',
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
