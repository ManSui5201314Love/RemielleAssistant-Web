import { createApp } from './app.mjs';
import { buildConfig } from './config.mjs';
import { acquireWriterLock } from './lock.mjs';

const config = buildConfig();
const release = acquireWriterLock(config);
let app;
try { app = await createApp({ config }); await app.listen({ port: config.port, host: config.host }); }
catch (error) { if (app) await app.close(); release(); throw error; }
console.log(`Remielle Ops 已启动：${config.origin}/ops/login (${config.mode})`);
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => { await app.close(); release(); process.exit(0); });
