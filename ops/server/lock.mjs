import { mkdirSync, writeFileSync, readFileSync, existsSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

export function readWriterLock(config) {
  const path = join(config.dataDir, 'writer.lock');
  if (!existsSync(path)) return null;
  try { const value = JSON.parse(readFileSync(path, 'utf8')); let running = false; try { process.kill(value.pid, 0); running = true; } catch (error) { if (error.code === 'EPERM') running = true; } return { ...value, running, path }; }
  catch { return { running: true, invalid: true, path }; }
}
export function acquireWriterLock(config) {
  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  const path = join(config.dataDir, 'writer.lock'), value = { pid: process.pid, nonce: randomUUID() };
  const recoveryPath = join(config.dataDir, 'writer-recovery.lock');
  if (existsSync(recoveryPath)) throw new Error('失效锁恢复正在进行，请稍后再启动');
  try { writeFileSync(path, JSON.stringify(value), { flag: 'wx', mode: 0o600 }); }
  catch (error) { if (error.code === 'EEXIST') throw new Error('数据目录已被锁定；请先停止服务或其他管理命令。异常退出后用 ops:manage unlock 核实并清理旧锁'); throw error; }
  if (existsSync(recoveryPath)) { if (readWriterLock(config)?.nonce === value.nonce) unlinkSync(path); throw new Error('失效锁恢复与启动冲突，请稍后重试'); }
  return () => { if (readWriterLock(config)?.nonce === value.nonce) unlinkSync(path); };
}
export function clearStaleLock(config) {
  const recoveryPath = join(config.dataDir, 'writer-recovery.lock'), nonce = randomUUID();
  // Reserve recovery atomically. A losing recovery attempt must never delete this marker.
  writeFileSync(recoveryPath, JSON.stringify({ pid: process.pid, nonce }), { flag: 'wx', mode: 0o600 });
  try {
    const lock = readWriterLock(config);
    if (!lock) return false;
    if (lock.running) throw new Error('锁所属进程仍在运行或状态无法核实，拒绝移除');
    unlinkSync(lock.path); return true;
  } finally {
    try { if (JSON.parse(readFileSync(recoveryPath, 'utf8')).nonce === nonce) unlinkSync(recoveryPath); } catch { /* preserve a contested marker */ }
  }
}
