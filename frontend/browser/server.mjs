// Launches a disposable KyPost for the browser suite: the prebuilt server binary
// (frontend/.browser/server) serving the prebuilt frontend/dist, with an owned
// temporary data directory removed on exit. Builds nothing itself.
import { mkdirSync, openSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:tls';
import { ADMIN, PORT, PROTECTION_IMAP_PORT } from './setup.mjs';
import { HTML_MAILS, wire as htmlWire } from './fixtures/html-mails.mjs';

const bin = fileURLToPath(new URL('../.browser/server', import.meta.url));
const dir = await mkdtemp(join(tmpdir(), 'kypost-browser-'));
const env = {
  PATH: process.env.PATH,
  PUSH_RELAY_URL: "", APNS_RELAY_URL: "", KY_PUSH_ENABLED: "false",
  CONFIG_DIR: join(dir, 'config'), STATE_DIR: join(dir, 'state'),
  LOG_DIR: join(dir, 'logs'), SECRET_DIR: join(dir, 'secrets'),
  FRONTEND_DIR: fileURLToPath(new URL('../dist', import.meta.url)),
  WEB_PORT: String(PORT),
};
const remove = () => rm(dir, { recursive: true, force: true });

if (process.env.KYPOST_BROWSER_IMAP_REPO) {
  try {
    const demo = (file) => import(pathToFileURL(join(process.env.KYPOST_BROWSER_IMAP_REPO, 'src', file)).href);
    const { ensureCert } = await demo('tls.js');
    const { store, addMessage } = await demo('store.js');
    const { createImapSession } = await demo('imap.js');
    const publishDir = join(dir, 'imap-certs');
    const tls = ensureCert({ keyDir: join(dir, 'imap-key'), publishDir, hostnames: ['localhost'], ips: ['127.0.0.1'], log: () => {} });
    env.SSL_CERT_FILE = join(publishDir, 'kypost-demo-mail.crt');
    env.SANDBOX_PRIVATE_HOSTS = 'localhost';
    // No Ollama runs here: without this every fixture message waits out the
    // classifier's transient-error retries (~10 s each) before it is listed.
    env.KYPOST_DISABLE_AI_SORTING = 'true';
    const mailbox = store.forUser('lock-fixture');
    const wires = {};
    for (const name of ['arrival', 'sender', 'legacy', 'pixel', 'bare']) {
      wires[name] = (await readFile(new URL(`fixtures/${name}.eml`, import.meta.url), 'utf8')).replace(/\r?\n/g, '\r\n');
    }
    // KYPOST_BROWSER_LIST_COPIES=N first adds N copies of each placeholder-subject
    // fixture, for the list-decrypt performance check in message-protection.spec.mjs.
    // Copies are dated a day earlier so the five originals (Morgan included) stay
    // on page 1 of the newest-first list.
    const older = (wire) => wire.replace(/^Date: .*$/m, 'Date: Tue, 1 Dec 2026 16:21:00 +0000');
    for (let i = 0; i < Number(process.env.KYPOST_BROWSER_LIST_COPIES || 0); i++) {
      addMessage(mailbox, 'INBOX', older(wires.arrival));
      addMessage(mailbox, 'INBOX', older(wires.legacy));
    }
    for (const mail of HTML_MAILS) addMessage(mailbox, 'INBOX', htmlWire(mail));
    for (const wire of Object.values(wires)) addMessage(mailbox, 'INBOX', wire);
    const imap = createServer(tls, (socket) => {
      socket.on('error', () => {});
      createImapSession(socket, { log: () => {}, allowLogin: (user, pass) => user === 'lock-fixture@example.test' && pass === 'browser-fixture' });
    });
    await new Promise((resolve, reject) => imap.once('error', reject).listen(PROTECTION_IMAP_PORT, '127.0.0.1', resolve));
  } catch (error) {
    await remove();
    throw error;
  }
}

// First-run admin exactly as the container entrypoint seeds it (MUST_CHANGE_PASSWORD=true).
const seeded = spawnSync(bin, ['--mode', 'bootstrap-admin'], {
  env: { ...env, BOOTSTRAP_ADMIN_USER: ADMIN.user, BOOTSTRAP_ADMIN_PASS: ADMIN.initial }, stdio: 'inherit',
});
if (seeded.status !== 0) { console.error(seeded.error?.message ?? 'bootstrap-admin failed'); await remove(); process.exit(1); }

// Default mode (all): API plus daemon, as the container runs it. Its JSON log
// goes to test-results/server.log rather than flooding the reporter.
mkdirSync('test-results', { recursive: true });
const log = openSync('test-results/server.log', 'w');
const server = spawn(bin, [], { cwd: dir, env, stdio: ['ignore', log, log] });
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => server.kill('SIGTERM'));
server.on('error', async (error) => { console.error(error.message); await remove(); process.exit(1); });
server.on('exit', async (code) => { await remove(); process.exit(code ?? 1); });
