const db = require('../config/db');

/**
 * Menandai seluruh token reset password milik user yang belum terpakai sebagai sudah dipakai.
 */
async function invalidateActiveTokensByUserId(connection, userId) {
  const sql = `
    UPDATE password_reset_tokens
    SET used_at = NOW()
    WHERE user_id = ? AND used_at IS NULL
  `;
  await connection.execute(sql, [userId]);
}

/**
 * Menyimpan hash token reset password baru dengan masa berlaku (menit) dihitung oleh MySQL.
 */
async function createResetToken(connection, { userId, tokenHash, expiresMinutes }) {
  const sql = `
    INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
    VALUES (?, ?, DATE_ADD(NOW(), INTERVAL ? MINUTE))
  `;
  const [result] = await connection.execute(sql, [userId, tokenHash, expiresMinutes]);
  return result.insertId;
}

/**
 * Mengambil token reset terbaru yang masih aktif (belum dipakai dan belum kedaluwarsa).
 */
async function findLatestActiveTokenByUserId(userId, conn = db) {
  const sql = `
    SELECT id, user_id, token_hash, expires_at, used_at, created_at
    FROM password_reset_tokens
    WHERE user_id = ? AND used_at IS NULL AND expires_at > NOW()
    ORDER BY id DESC
    LIMIT 1
  `;
  const [rows] = await conn.execute(sql, [userId]);
  return rows.length > 0 ? rows[0] : null;
}

/**
 * Menandai satu token reset sebagai sudah dipakai.
 */
async function markTokenUsed(connection, tokenId) {
  const sql = 'UPDATE password_reset_tokens SET used_at = NOW() WHERE id = ?';
  await connection.execute(sql, [tokenId]);
}

module.exports = {
  invalidateActiveTokensByUserId,
  createResetToken,
  findLatestActiveTokenByUserId,
  markTokenUsed,
};
