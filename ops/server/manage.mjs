import { mkdirSync, writeFileSync, existsSync, unlinkSync, mkdtempSync, renameSync, rmSync } from 'node:fs';
import { resolve, join, relative, isAbsolute } from 'node:path';
import { randomBytes } from 'node:crypto';
import { buildConfig, loadMasterKey } from './config.mjs';
import { Store, uuid, iso } from './store.mjs';
import { hashPassword, derive } from './crypto.mjs';
import { username } from './auth.mjs';
import { decryptSnapshot } from './backup.mjs';
import { acquireWriterLock, clearStaleLock } from './lock.mjs';

const [command, argument] = process.argv.slice(2);
const config = buildConfig();
mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
if (command === 'unlock') { console.log(clearStaleLock(config) ? '已清理失效锁。' : '没有失效锁。'); process.exit(0); }
const release = acquireWriterLock(config);

async function secret(prompt) {
  if (!process.stdin.isTTY) throw new Error('请在交互终端执行，密码不能通过命令参数或聊天传递');
  process.stdout.write(prompt); process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
  return new Promise((resolveSecret, reject) => {
    let value = '';
    const done = () => { process.stdin.off('data', onData); process.stdin.setRawMode(false); process.stdin.pause(); process.stdout.write('\n'); };
    const onData = chunk => {
      for (const character of chunk) {
        if (character === '\u0003') { done(); reject(new Error('已取消')); return; }
        if (character === '\r' || character === '\n') { done(); resolveSecret(value); return; }
        if (character === '\u007f' || character === '\b') value = value.slice(0, -1);
        else if (character >= ' ' && value.length < 256) value += character;
      }
    };
    process.stdin.on('data', onData);
  });
}

try {
if (command === 'init-key') {
  const path = config.keyFile ? resolve(config.keyFile) : join(config.dataDir, 'master.key');
  writeFileSync(path, randomBytes(32).toString('base64'), { mode: 0o600, flag: 'wx' });
  console.log(`主密钥已创建：${path}。请单独离线备份，勿随网站发布。`);
} else if (command === 'restore') {
  if (!argument) throw new Error('用法：npm run ops:manage -- restore <绝对备份路径>');
  if (existsSync(join(config.dataDir, 'ops.sqlite'))) throw new Error('目标数据目录已有数据库，拒绝覆盖；请设置一个新的空 OPS_DATA_DIR');
  if (existsSync(join(config.dataDir, '.restore-in-progress'))) throw new Error('此目录有未完成恢复；请检查后改用另一个空数据目录');
  const key = loadMasterKey(config);
  const marker = join(config.dataDir, '.restore-in-progress'), stage = mkdtempSync(join(config.dataDir, '.restore-'));
  writeFileSync(marker, 'Restoration is incomplete. Do not start this data directory.', { flag: 'wx', mode: 0o600 });
  try {
    const metadata = await decryptSnapshot(resolve(argument), join(stage, 'ops.sqlite'), derive(key, 'backup'), derive(key, 'audit'));
    writeFileSync(join(stage, 'audit-anchor.json'), JSON.stringify(metadata.anchor), { flag: 'wx', mode: 0o600 });
    const store = new Store({ ...config, dataDir: stage }, key);
    try {
      if (!store.integrity.ok) throw new Error('恢复数据库审计校验失败，拒绝发布');
      store.db.exec('DELETE FROM sessions; DELETE FROM api_keys; DELETE FROM challenges; DELETE FROM backups;');
      store.audit('backup.restored', null, { createdAt: metadata.createdAt });
      if (!store.checkIntegrity().ok) throw new Error('恢复后审计校验失败');
    } finally { store.close(); }
    renameSync(join(stage, 'ops.sqlite'), join(config.dataDir, 'ops.sqlite'));
    renameSync(join(stage, 'audit-anchor.json'), join(config.dataDir, 'audit-anchor.json'));
    unlinkSync(marker); // Commit marker is removed only after every security step succeeds.
    console.log('已恢复至新目录并撤销全部会话和 API 密钥。');
  } finally {
    const stageRelative = relative(config.dataDir, stage);
    if (stageRelative.startsWith('.restore-') && !stageRelative.includes('..') && !isAbsolute(stageRelative)) rmSync(stage, { recursive: true, force: true });
  }
} else if (['create-owner', 'reset-password', 'reset-mfa', 'verify-audit', 'backup', 'unban', 'status'].includes(command)) {
  const store = new Store(config, loadMasterKey(config));
  try {
    if (command === 'verify-audit') console.log(JSON.stringify(store.checkIntegrity(), null, 2));
    else if (command === 'status') console.log(JSON.stringify({ mode: config.mode, accounts: store.db.prepare('SELECT COUNT(*) AS n FROM users').get().n, audit: store.integrity, geoProvider: config.geoProvider, dataDir: config.dataDir }, null, 2));
    else {
      if (!store.integrity.ok) throw new Error('审计校验失败，拒绝修改；请从可信加密备份恢复');
      if (command === 'create-owner') {
        const name = username(argument);
        if (store.db.prepare('SELECT id FROM users WHERE username_norm=?').get(name.toLowerCase())) throw new Error('用户名已存在');
        const password = await secret('设置独立长密码（输入隐藏）：'), confirmation = await secret('再次输入：');
        if (password !== confirmation) throw new Error('两次密码不一致');
        const id = uuid(), hash = await hashPassword(password);
        store.db.prepare('INSERT INTO users(id,username,username_norm,password_hash,role,created_at) VALUES(?,?,?,?,?,?)').run(id, name, name.toLowerCase(), hash, 'owner', iso()); store.audit('cli.owner_created', id, { username: name });
        console.log('所有者账户已创建，首次登录需绑定验证器。');
      } else if (command === 'reset-password' || command === 'reset-mfa') {
        const name = username(argument), user = store.db.prepare('SELECT * FROM users WHERE username_norm=?').get(name.toLowerCase());
        if (!user) throw new Error('账户不存在');
        if (command === 'reset-password') {
          const password = await secret('设置新长密码（输入隐藏）：'), confirmation = await secret('再次输入：');
          if (password !== confirmation) throw new Error('两次密码不一致');
          store.db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(await hashPassword(password), user.id);
        } else {
          const confirmation = await secret(`此命令将解除 ${name} 的二步验证。输入 RESET ${name} 确认：`);
          if (confirmation !== `RESET ${name}`) throw new Error('确认不匹配');
          store.db.prepare("UPDATE users SET mfa_secret=NULL,mfa_pending=NULL,mfa_pending_at=NULL,recovery='[]',mfa_last_counter=-1 WHERE id=?").run(user.id);
        }
        store.db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id); store.db.prepare('DELETE FROM api_keys WHERE created_by=?').run(user.id); store.audit(`cli.${command.replace('-', '_')}`, user.id);
        console.log('已更新账户并撤销其全部会话和服务密钥。');
      } else if (command === 'backup') console.log(JSON.stringify(await store.createBackup(null), null, 2));
      else if (command === 'unban') {
        if (!/^[a-f0-9-]{36}$/.test(argument || '')) throw new Error('请指定封禁记录 ID');
        store.db.prepare('DELETE FROM bans WHERE id=?').run(argument); store.audit('cli.ip_unbanned', null, { id: argument }); console.log('已移除指定封禁。');
      }
    }
  } finally { store.close(); }
} else console.log('命令：init-key | create-owner <用户名> | reset-password <用户名> | reset-mfa <用户名> | verify-audit | backup | restore <备份路径> | unban <记录ID> | status | unlock');
} finally { release(); }
