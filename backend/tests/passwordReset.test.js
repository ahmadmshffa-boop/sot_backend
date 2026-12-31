const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { PassThrough } = require('node:stream');
const bcrypt = require('bcryptjs');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_jwt_secret_for_teteh_laundry_32chars';
process.env.JWT_EXPIRES_IN = '8h';
process.env.CORS_ORIGIN = 'http://localhost:5173';
process.env.RESET_OTP_EXPIRES_MINUTES = '15';

const db = require('../src/config/db');
const mailer = require('../src/utils/mailer');
const app = require('../src/app');

function invokeApp(expressApp, { method = 'GET', url = '/', headers = {}, body = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const reqStream = new PassThrough();
    const rawBody = body !== undefined ? JSON.stringify(body) : null;

    const reqHeaders = {
      host: 'localhost:5000',
      ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])),
    };

    if (rawBody !== null) {
      reqHeaders['content-type'] = reqHeaders['content-type'] || 'application/json';
      reqHeaders['content-length'] = String(Buffer.byteLength(rawBody));
    }

    reqStream.method = method.toUpperCase();
    reqStream.url = url;
    reqStream.headers = reqHeaders;
    reqStream.httpVersion = '1.1';
    reqStream.httpVersionMajor = 1;
    reqStream.httpVersionMinor = 1;
    reqStream.connection = { remoteAddress: '127.0.0.1' };
    reqStream.socket = { remoteAddress: '127.0.0.1' };

    const res = new http.ServerResponse(reqStream);
    const chunks = [];
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = (chunk, encoding, cb) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
      return origWrite(chunk, encoding, cb);
    };

    res.end = (chunk, encoding, cb) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
      const rawText = Buffer.concat(chunks).toString('utf8');
      const separatorIdx = rawText.indexOf('\r\n\r\n');
      const payloadText = separatorIdx !== -1 ? rawText.slice(separatorIdx + 4) : rawText;

      let parsedBody = payloadText;
      try {
        parsedBody = payloadText ? JSON.parse(payloadText) : null;
      } catch (_) {
        // biarkan raw string
      }

      const result = {
        status: res.statusCode,
        headers: res.getHeaders(),
        body: parsedBody,
      };
      origEnd(chunk, encoding, cb);
      resolve(result);
    };

    res.on('error', reject);
    if (rawBody !== null) reqStream.push(rawBody);
    reqStream.push(null);
    expressApp(reqStream, res);
  });
}

function createPasswordResetMockDb(passwordHash) {
  const state = {
    users: [
      {
        id: 1,
        username: 'admin',
        full_name: 'Admin FreshFold',
        email: 'admin@tetehlaundry.local',
        password_hash: passwordHash,
        user_role: 'ADMIN',
        account_status: 'ACTIVE',
        created_at: new Date('2026-10-11T02:00:00.000Z'),
        updated_at: new Date('2026-10-11T02:00:00.000Z'),
      },
      {
        id: 2,
        username: 'pegawai',
        full_name: 'Staf Operasional',
        email: 'pegawai@tetehlaundry.local',
        password_hash: passwordHash,
        user_role: 'STAFF',
        account_status: 'ACTIVE',
        created_at: new Date('2026-10-12T02:00:00.000Z'),
        updated_at: new Date('2026-10-12T02:00:00.000Z'),
      },
      {
        id: 3,
        username: 'admin2',
        full_name: 'Admin Kedua',
        email: 'admin2@tetehlaundry.local',
        password_hash: passwordHash,
        user_role: 'ADMIN',
        account_status: 'ACTIVE',
        created_at: new Date('2026-10-13T02:00:00.000Z'),
        updated_at: new Date('2026-10-13T02:00:00.000Z'),
      },
    ],
    tokens: [],
  };
  let nextTokenId = 1;

  async function execute(sql, params = []) {
    const q = sql.replace(/\s+/g, ' ').trim();

    // Users queries
    if (q.includes('FROM users')) {
      if (q.includes('LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)')) {
        const idf = String(params[0]).toLowerCase();
        const found = state.users.find(
          (u) => u.username.toLowerCase() === idf || u.email.toLowerCase() === idf
        );
        return [found ? [{ ...found }] : [], []];
      }
      if (q.includes('WHERE LOWER(email) = LOWER(?)')) {
        const email = String(params[0]).toLowerCase();
        const found = state.users.find((u) => u.email.toLowerCase() === email);
        return [found ? [{ ...found }] : [], []];
      }
      if (q.includes('WHERE id = ?')) {
        const found = state.users.find((u) => u.id === Number(params[0]));
        return [found ? [{ ...found }] : [], []];
      }
    }

    if (q.startsWith('UPDATE users SET password_hash = ? WHERE id = ?')) {
      const [passwordHashNew, id] = params;
      const target = state.users.find((u) => u.id === Number(id));
      if (!target) return [{ affectedRows: 0 }, []];
      target.password_hash = passwordHashNew;
      target.updated_at = new Date();
      return [{ affectedRows: 1 }, []];
    }

    // password_reset_tokens queries
    if (q.startsWith('UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL')) {
      const userId = Number(params[0]);
      for (const tok of state.tokens) {
        if (tok.user_id === userId && tok.used_at === null) {
          tok.used_at = new Date();
        }
      }
      return [{ affectedRows: 1 }, []];
    }

    if (q.startsWith('INSERT INTO password_reset_tokens')) {
      const [user_id, token_hash, expiresMinutes] = params;
      const created = {
        id: nextTokenId++,
        user_id: Number(user_id),
        token_hash,
        expires_at: new Date(Date.now() + Number(expiresMinutes) * 60 * 1000),
        used_at: null,
        created_at: new Date(),
      };
      state.tokens.push(created);
      return [{ insertId: created.id, affectedRows: 1 }, []];
    }

    if (q.includes('FROM password_reset_tokens') && q.includes('WHERE user_id = ? AND used_at IS NULL AND expires_at > NOW()')) {
      const userId = Number(params[0]);
      const now = Date.now();
      const matching = state.tokens
        .filter((t) => t.user_id === userId && t.used_at === null && t.expires_at.getTime() > now)
        .sort((a, b) => b.id - a.id);
      return [matching.length > 0 ? [{ ...matching[0] }] : [], []];
    }

    throw new Error(`Unhandled mock SQL: ${q}`);
  }

  return {
    state,
    execute,
    async withTransaction(callback) {
      return callback({ execute });
    },
  };
}

describe('Teteth Laundry Backend — Lupa Password (OTP) & Reset Staff oleh Admin', () => {
  let mockDb;
  let adminToken;
  let staffToken;
  let lastSentOtp;
  let sentEmailsCount;

  beforeEach(async () => {
    lastSentOtp = null;
    sentEmailsCount = 0;

    const hash = await bcrypt.hash('laundry123', 4);
    mockDb = createPasswordResetMockDb(hash);
    db.execute = mockDb.execute;
    db.withTransaction = mockDb.withTransaction;

    mailer.sendPasswordResetOtp = async ({ otp }) => {
      sentEmailsCount += 1;
      lastSentOtp = otp;
    };

    const adminLogin = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/login',
      body: { identifier: 'admin', password: 'laundry123' },
    });
    adminToken = adminLogin.body.data.token;

    const staffLogin = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/login',
      body: { identifier: 'pegawai', password: 'laundry123' },
    });
    staffToken = staffLogin.body.data.token;
  });

  it('Alur penuh forgot-password → verify-reset-token → reset-password bekerja dan mencegah email enumeration', async () => {
    // Email tidak terdaftar tetap 200 OK generik tanpa kirim email
    const unknownRes = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      body: { email: 'tidakada@tetehlaundry.local' },
    });
    assert.equal(unknownRes.status, 200);
    assert.equal(sentEmailsCount, 0);

    // Email format invalid ditolak 422
    const invalidEmail = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      body: { email: 'bukan-email' },
    });
    assert.equal(invalidEmail.status, 422);

    // Email valid & aktif → OTP dikirim, tidak dibocorkan di response
    const forgotRes = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      body: { email: 'admin@tetehlaundry.local' },
    });
    assert.equal(forgotRes.status, 200);
    assert.equal(forgotRes.body.data, null);
    assert.equal(sentEmailsCount, 1);
    assert.match(lastSentOtp, /^\d{6}$/);

    // OTP salah → 400
    const wrongOtp = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/verify-reset-token',
      body: { email: 'admin@tetehlaundry.local', token: '000000' },
    });
    assert.equal(wrongOtp.status, 400);

    // OTP benar → 200 valid: true
    const validOtp = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/verify-reset-token',
      body: { email: 'admin@tetehlaundry.local', token: lastSentOtp },
    });
    assert.equal(validOtp.status, 200);
    assert.equal(validOtp.body.data.valid, true);

    // Konfirmasi password tidak cocok → 422
    const mismatch = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      body: {
        email: 'admin@tetehlaundry.local',
        token: lastSentOtp,
        password: 'PasswordBaru123',
        confirmPassword: 'PasswordBeda123',
      },
    });
    assert.equal(mismatch.status, 422);

    // Reset berhasil → token tidak bisa dipakai ulang & login password baru berhasil
    const resetRes = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      body: {
        email: 'admin@tetehlaundry.local',
        token: lastSentOtp,
        password: 'PasswordBaru123',
        confirmPassword: 'PasswordBaru123',
      },
    });
    assert.equal(resetRes.status, 200);

    const reuseOtp = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/verify-reset-token',
      body: { email: 'admin@tetehlaundry.local', token: lastSentOtp },
    });
    assert.equal(reuseOtp.status, 400);

    const loginNew = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/login',
      body: { identifier: 'admin@tetehlaundry.local', password: 'PasswordBaru123' },
    });
    assert.equal(loginNew.status, 200);
  });

  it('OTP kedaluwarsa ditolak dengan 400 Bad Request', async () => {
    await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      body: { email: 'admin@tetehlaundry.local' },
    });

    // Paksa token menjadi kedaluwarsa
    mockDb.state.tokens[0].expires_at = new Date(Date.now() - 60 * 1000);

    const expiredVerify = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/verify-reset-token',
      body: { email: 'admin@tetehlaundry.local', token: lastSentOtp },
    });
    assert.equal(expiredVerify.status, 400);
  });

  it('PATCH /api/v1/admin/accounts/:id/reset-password menjaga RBAC dan mendukung mode instruction & password', async () => {
    // STAFF mencoba akses → 403
    const staffAttempt = await invokeApp(app, {
      method: 'PATCH',
      url: '/api/v1/admin/accounts/2/reset-password',
      headers: { Authorization: `Bearer ${staffToken}` },
      body: { mode: 'instruction' },
    });
    assert.equal(staffAttempt.status, 403);

    // ADMIN mencoba reset dirinya sendiri → 403
    const selfAttempt = await invokeApp(app, {
      method: 'PATCH',
      url: '/api/v1/admin/accounts/1/reset-password',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { mode: 'instruction' },
    });
    assert.equal(selfAttempt.status, 403);
    assert.equal(selfAttempt.body.meta.code, 'SELF_PASSWORD_RESET_FORBIDDEN');

    // ADMIN mencoba reset ADMIN lain → 403
    const otherAdminAttempt = await invokeApp(app, {
      method: 'PATCH',
      url: '/api/v1/admin/accounts/3/reset-password',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { mode: 'instruction' },
    });
    assert.equal(otherAdminAttempt.status, 403);
    assert.equal(otherAdminAttempt.body.meta.code, 'ADMIN_RESET_ONLY_STAFF');

    // Mode instruction untuk STAFF → 200 dengan RST-XXXXXXXX yang bisa diverifikasi
    const instructionRes = await invokeApp(app, {
      method: 'PATCH',
      url: '/api/v1/admin/accounts/2/reset-password',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { mode: 'instruction' },
    });
    assert.equal(instructionRes.status, 200);
    assert.match(instructionRes.body.data.recoveryToken, /^RST-[A-F0-9]{8}$/);

    const verifyRecovery = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/verify-reset-token',
      body: {
        email: 'pegawai@tetehlaundry.local',
        token: instructionRes.body.data.recoveryToken,
      },
    });
    assert.equal(verifyRecovery.status, 200);

    // Mode atur password baru langsung untuk STAFF → 200 dan password tidak diekspos
    const directReset = await invokeApp(app, {
      method: 'PATCH',
      url: '/api/v1/admin/accounts/2/reset-password',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: {
        password: 'StaffPasswordBaru123',
        confirmPassword: 'StaffPasswordBaru123',
      },
    });
    assert.equal(directReset.status, 200);
    assert.equal(directReset.body.data, null);

    const staffLoginNew = await invokeApp(app, {
      method: 'POST',
      url: '/api/v1/auth/login',
      body: { identifier: 'pegawai', password: 'StaffPasswordBaru123' },
    });
    assert.equal(staffLoginNew.status, 200);
  });

  it('mailer.sendPasswordResetOtp mengirim lewat Brevo HTTP API jika BREVO_API_KEY dikonfigurasi', async () => {
    delete require.cache[require.resolve('../src/utils/mailer')];
    const freshMailer = require('../src/utils/mailer');
    const originalFetch = globalThis.fetch;
    const prevKey = process.env.BREVO_API_KEY;
    const prevSender = process.env.BREVO_SENDER_EMAIL;

    let captured = null;
    process.env.BREVO_API_KEY = 'xkeysib-test-brevo-key';
    process.env.BREVO_SENDER_EMAIL = 'laundryteteh885@gmail.com';
    globalThis.fetch = async (url, options) => {
      captured = { url, headers: options.headers, body: JSON.parse(options.body) };
      return { ok: true, status: 201, async json() { return { messageId: 'msg-123' }; } };
    };

    try {
      await freshMailer.sendPasswordResetOtp({
        to: 'brodikancayana@gmail.com',
        name: 'Staf Operasional',
        otp: '654321',
        expiresMinutes: 15,
      });

      assert.equal(captured.url, 'https://api.brevo.com/v3/smtp/email');
      assert.equal(captured.headers['api-key'], 'xkeysib-test-brevo-key');
      assert.equal(captured.body.sender.email, 'laundryteteh885@gmail.com');
      assert.equal(captured.body.to[0].email, 'brodikancayana@gmail.com');
      assert.equal(captured.body.textContent.includes('654321'), true);
    } finally {
      globalThis.fetch = originalFetch;
      if (prevKey === undefined) delete process.env.BREVO_API_KEY;
      else process.env.BREVO_API_KEY = prevKey;
      if (prevSender === undefined) delete process.env.BREVO_SENDER_EMAIL;
      else process.env.BREVO_SENDER_EMAIL = prevSender;
    }
  });
});
