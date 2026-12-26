const nodemailer = require('nodemailer');
const { getEnv } = require('../src/config/env');

async function verifySmtp() {
  const { smtp } = getEnv();
  const user = String(smtp.user || '').trim();
  const pass = String(smtp.pass || '').replace(/\s+/g, '');

  if (!user || !pass) {
    console.error('GAGAL: SMTP_USER atau SMTP_PASS masih kosong di backend/.env');
    process.exit(1);
  }

  const transporter = nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.secure,
    auth: { user, pass },
  });

  try {
    await transporter.verify();
    console.log(`BERHASIL: Koneksi SMTP ke ${smtp.host}:${smtp.port} sebagai ${user} siap digunakan.`);
  } catch (err) {
    console.error(`GAGAL SMTP (${err.code || 'ERROR'} ${err.responseCode || ''}): ${err.message}`);
    process.exit(1);
  }
}

verifySmtp();
