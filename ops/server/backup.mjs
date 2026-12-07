import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import { createReadStream, createWriteStream, writeFileSync, appendFileSync, openSync, readSync, closeSync, statSync, unlinkSync, existsSync, renameSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { DatabaseSync } from 'node:sqlite';
import { canonical, mac, equal } from './crypto.mjs';

const magic = 'REM-OPS-BACKUP-1\n';
export async function hashFile(path) { const hash = createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk); return hash.digest('hex'); }
export async function encryptSnapshot(snapshot, destination, key, auditKey) {
  // Derive the anchor from the consistent snapshot, not the concurrently changing live database.
  const db = new DatabaseSync(snapshot, { readOnly: true });
  let tail;
  try {
    tail = db.prepare('SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1').get();
    if (!tail) { const row = db.prepare("SELECT value FROM meta WHERE key='audit_checkpoint'").get(); tail = row ? JSON.parse(row.value) : { id: 0, hash: '0'.repeat(64) }; }
    delete tail.mac;
  } finally { db.close(); }
  const anchor = { ...tail, mac: mac(auditKey, canonical(tail)) }, iv = randomBytes(12);
  const header = `${magic}${JSON.stringify({ version: 1, iv: iv.toString('base64'), createdAt: new Date().toISOString(), anchor })}\n`;
  const cipher = createCipheriv('aes-256-gcm', key, iv); cipher.setAAD(Buffer.from(header));
  writeFileSync(destination, header, { flag: 'wx', mode: 0o600 });
  try { await pipeline(createReadStream(snapshot), cipher, createWriteStream(destination, { flags: 'a', mode: 0o600 })); appendFileSync(destination, cipher.getAuthTag()); }
  catch (error) { if (existsSync(destination)) unlinkSync(destination); throw error; }
  return { bytes: statSync(destination).size, sha256: await hashFile(destination) };
}
export async function decryptSnapshot(source, destination, key, auditKey) {
  if (existsSync(destination)) throw new Error('恢复目标已存在，拒绝覆盖');
  const fd = openSync(source, 'r'), prefix = Buffer.alloc(8192), size = statSync(source).size;
  let header, metadata, offset, tag;
  try {
    const count = readSync(fd, prefix, 0, prefix.length, 0), bytes = prefix.subarray(0, count);
    if (!bytes.toString('utf8', 0, magic.length).startsWith(magic)) throw new Error('备份格式不支持');
    offset = bytes.indexOf(10, magic.length) + 1;
    if (offset <= magic.length || size < offset + 16) throw new Error('备份文件不完整');
    header = bytes.subarray(0, offset); metadata = JSON.parse(bytes.toString('utf8', magic.length, offset - 1));
    if (metadata.version !== 1 || Buffer.from(metadata.iv, 'base64').length !== 12) throw new Error('备份元数据不正确');
    const { mac: signature, ...anchor } = metadata.anchor;
    if (!equal(signature, mac(auditKey, canonical(anchor)))) throw new Error('备份锚点校验失败');
    tag = Buffer.alloc(16); readSync(fd, tag, 0, 16, size - 16);
  } finally { closeSync(fd); }
  const temporary = `${destination}.restore.tmp`;
  if (existsSync(temporary)) throw new Error('恢复临时文件已存在，请先核实上次恢复状态');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(metadata.iv, 'base64')); decipher.setAAD(header); decipher.setAuthTag(tag);
  try {
    await pipeline(createReadStream(source, { start: offset, end: size - 17 }), decipher, createWriteStream(temporary, { flags: 'wx', mode: 0o600 }));
    const db = new DatabaseSync(temporary, { readOnly: true });
    try { if (db.prepare('PRAGMA quick_check').get().quick_check !== 'ok' || db.prepare('PRAGMA user_version').get().user_version !== 1) throw new Error('数据库备份校验失败'); } finally { db.close(); }
    renameSync(temporary, destination);
    return metadata;
  } catch (error) { if (existsSync(temporary)) unlinkSync(temporary); throw error; }
}
