// bridge-gate.test.mjs — Firewall Map+ 보안 가드 회귀 시험 (Node 18+ · 의존성 0 · node:test)
//
// 지키는 것
//   ① 브리지(tools/opnsense-bridge.mjs) 기본 바인딩은 127.0.0.1 (외부 인터페이스 노출 없음)
//   ② CORS 는 허용 출처(changgi.github.io · 로컬 개발)만 — 낯선 출처에는 Access-Control-Allow-Origin 을 주지 않는다
//   ③ 브리지는 GET 만 — 쓰기 메서드는 405
//   ④ 콘솔 출력에 OPN_KEY · OPN_SECRET · Basic 인증 값을 남기지 않는다
//   ⑤ 필수 환경변수가 없으면 exit 2 로 멈춘다(fail-closed)
//   ⑥ 대시보드는 브리지 주소로 로컬(127.0.0.1 · localhost · [::1])만 받는다
//
// 실행: node --test tests/bridge-gate.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BRIDGE = path.join(ROOT, 'tools', 'opnsense-bridge.mjs');
const BRIDGE_SRC = readFileSync(BRIDGE, 'utf8');
const APP_SRC = readFileSync(path.join(ROOT, 'assets', 'app.js'), 'utf8');

const KEY = 'test-key-123';
const SECRET = 'super-secret-xyz';
const BASIC = Buffer.from(KEY + ':' + SECRET).toString('base64');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function startBridge(extraEnv = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, [BRIDGE], {
    cwd: ROOT,
    env: {
      ...process.env,
      OPN_URL: 'https://127.0.0.1:9',
      OPN_KEY: KEY,
      OPN_SECRET: SECRET,
      BRIDGE_HOST: '127.0.0.1',
      BRIDGE_PORT: String(port),
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('브리지가 뜨지 않았다: ' + out)), 8000);
    const tick = setInterval(() => {
      if (out.includes('listening on')) { clearTimeout(timer); clearInterval(tick); resolve(); }
    }, 20);
    child.once('exit', (code) => {
      clearTimeout(timer); clearInterval(tick);
      if (out.includes('listening on')) resolve();
      else reject(new Error('브리지가 exit ' + code + ' 로 끝났다: ' + out));
    });
  });
  return { child, port, output: () => out };
}

test('브리지 기본 바인딩은 루프백 127.0.0.1 이다', () => {
  assert.match(BRIDGE_SRC, /const HOST = process\.env\.BRIDGE_HOST \|\| '127\.0\.0\.1';/);
});

test('브리지: /api/health 200 · 허용 출처만 CORS · GET 만 · 모르는 경로 404', async () => {
  const { child, port } = await startBridge();
  try {
    const base = 'http://127.0.0.1:' + port;
    const health = await fetch(base + '/api/health');
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);

    const allowed = await fetch(base + '/api/health', { headers: { Origin: 'https://changgi.github.io' } });
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://changgi.github.io');

    const stranger = await fetch(base + '/api/health', { headers: { Origin: 'https://evil.example' } });
    assert.equal(stranger.headers.get('access-control-allow-origin'), null);

    const post = await fetch(base + '/api/firewall/log', { method: 'POST' });
    assert.equal(post.status, 405);

    const missing = await fetch(base + '/api/not-a-route');
    assert.equal(missing.status, 404);
  } finally {
    child.kill();
  }
});

test('브리지: 콘솔 출력에 키·시크릿·Basic 값을 남기지 않는다', async () => {
  const { child, output } = await startBridge();
  try {
    await new Promise((r) => setTimeout(r, 80));
    const text = output();
    assert.ok(text.includes('listening on'), text);
    assert.equal(text.includes(SECRET), false, '시크릿이 출력에 남았다');
    assert.equal(text.includes(KEY), false, '키가 출력에 남았다');
    assert.equal(text.includes(BASIC), false, 'Basic 인증 값이 출력에 남았다');
  } finally {
    child.kill();
  }
});

test('브리지: 필수 환경변수가 없으면 exit 2 로 멈춘다(fail-closed)', async () => {
  const code = await new Promise((resolve) => {
    const env = { ...process.env, OPN_KEY: '', OPN_SECRET: '', OPN_URL: '', BRIDGE_PORT: '0' };
    const child = spawn(process.execPath, [BRIDGE], { cwd: ROOT, env, stdio: 'ignore' });
    child.once('exit', resolve);
  });
  assert.equal(code, 2);
});

test('대시보드: 브리지 주소로 로컬(127.0.0.1 · localhost · [::1])만 받는다', () => {
  assert.ok(APP_SRC.includes(String.raw`/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?\/?$/i`),
    'testConnection 의 로컬 주소 전용 검사가 사라졌다');
});
