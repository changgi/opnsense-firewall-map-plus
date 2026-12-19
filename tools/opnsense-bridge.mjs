#!/usr/bin/env node
/**
 * opnsense-bridge.mjs — Firewall Map+ 대시보드용 로컬 「읽기 전용」 브리지 (의존성 0, Node 18+)
 *
 * 왜 필요한가?
 *   브라우저(GitHub Pages, https://changgi.github.io)에서 OPNsense API(사설 IP·자체 서명 인증서)를
 *   직접 호출하면 CORS·혼합 콘텐츠·인증서 오류에 막힙니다. 이 브리지가 127.0.0.1 에서만 듣고
 *   OPNsense API 에 대신 접속해 읽기 전용 로그를 돌려줍니다. 키는 브리지 환경변수에만 있습니다.
 *
 * 실행 예)
 *   OPN_URL=https://192.168.1.1 \
 *   OPN_KEY=your_key \
 *   OPN_SECRET=your_secret \
 *   node tools/opnsense-bridge.mjs
 *
 * 환경변수
 *   OPN_URL            (필수) OPNsense 관리 주소 (예: https://192.168.1.1)
 *   OPN_KEY            (필수) System ▸ Access ▸ Users ▸ API keys 의 Key
 *   OPN_SECRET         (필수) 같은 화면의 Secret
 *   OPN_TLS_INSECURE   선택) 1 이면 자체 서명 인증서를 허용 (로컬 LAN 전용에서만 사용)
 *   BRIDGE_PORT        선택) 기본 8787
 *   BRIDGE_HOST        선택) 기본 127.0.0.1 (외부 인터페이스로 열지 마세요)
 *   BRIDGE_ALLOW_ORIGIN 선택) 쉼표로 구분한 추가 CORS 허용 출처
 *
 * 제공 경로 (모두 GET)
 *   GET /api/health                 → { ok, opn, time }
 *   GET /api/firewall/log?limit=N   → OPNsense 방화벽 로그를 정규화한 { ok, rows: [...] }
 *   GET /api/diagnostics/firewall/log?limit=N → 위와 동일 (별칭)
 *
 * 보안 메모
 *   - 127.0.0.1 에서만 바인딩합니다. 라우터 포트포워드·터널로 공개하지 마세요.
 *   - OPNsense 에서는 관리자 계정이 아닌 최소 권한 사용자로 API 키를 발급하세요.
 *   - 키·시크릿·세션 토큰은 로그에 절대 출력하지 않습니다.
 */
import http from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';

const PORT = Number(process.env.BRIDGE_PORT || 8787);
const HOST = process.env.BRIDGE_HOST || '127.0.0.1';
const OPN_URL = String(process.env.OPN_URL || '').replace(/\/+$/, '');
const OPN_KEY = String(process.env.OPN_KEY || '');
const OPN_SECRET = String(process.env.OPN_SECRET || '');
const TLS_INSECURE = process.env.OPN_TLS_INSECURE === '1';
const EXTRA_ORIGINS = String(process.env.BRIDGE_ALLOW_ORIGIN || '')
  .split(',').map((s) => s.trim()).filter(Boolean);
const ALLOW_ORIGINS = new Set([
  'https://changgi.github.io',
  'http://localhost:8123',
  'http://127.0.0.1:8123',
  ...EXTRA_ORIGINS
]);

if (!OPN_URL || !OPN_KEY || !OPN_SECRET) {
  console.error('[bridge] OPN_URL, OPN_KEY, OPN_SECRET 환경변수가 필요합니다.'); // nextsast:ignore KR-GOV-KISA-6-01-DEBUG-001 — 시작 시 필수 환경변수 누락 안내(값이 아닌 이름만) 후 종료 — 운영 디버그 잔재 아님
  process.exit(2);
}
if (HOST !== '127.0.0.1' && HOST !== 'localhost' && HOST !== '::1') {
  console.warn('[bridge] 경고: 127.0.0.1 이외의 주소에 바인딩합니다. 신뢰할 수 있는 로컬 네트워크에서만 사용하세요.');
}

function allowedOrigin(origin) {
  if (!origin) return null;
  if (ALLOW_ORIGINS.has(origin)) return origin;
  // 로컬 개발 서버(http://localhost:*, http://127.0.0.1:*) 허용
  try {
    const u = new URL(origin);
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) return origin;
  } catch { /* 무시 */ }
  return null;
}

function corsHeaders(origin) {
  const o = allowedOrigin(origin);
  if (!o) return {};
  return {
    'Access-Control-Allow-Origin': o,
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600'
  };
}

/** OPNsense API GET (Basic Auth: key:secret) */
function opnGet(pathAndQuery) {
  return new Promise((resolve, reject) => {
    const base = new URL(OPN_URL);
    const isHttps = base.protocol === 'https:';
    const mod = isHttps ? https : http;
    const url = new URL(base.origin + pathAndQuery);
    const opts = {
      method: 'GET',
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: url.pathname + url.search,
      headers: {
        'Authorization': 'Basic ' + Buffer.from(OPN_KEY + ':' + OPN_SECRET).toString('base64'),
        'Accept': 'application/json',
        'User-Agent': 'fwmap-bridge/1.0'
      },
      timeout: 8000,
      ...(isHttps ? { rejectUnauthorized: !TLS_INSECURE } : {})
    };
    const req = mod.request(opts, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { size += c.length; if (size > 8 * 1024 * 1024) { req.destroy(new Error('response too large')); return; } chunks.push(c); });
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error('OPNsense HTTP ' + res.statusCode));
        }
        try { resolve(JSON.parse(body)); }
        catch { reject(new Error('OPNsense 응답을 JSON으로 해석하지 못했습니다.')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('OPNsense 응답 시간 초과 (8초)')));
    req.on('error', (e) => reject(e));
    req.end();
  });
}

function num(v, d) { const n = Number(v); return Number.isFinite(n) ? n : d; }

/** OPNsense 방화벽 로그 행 → 대시보드 정규화 행 */
function normalizeRow(r) {
  // OPNsense /api/diagnostics/firewall/log 행 주요 필드:
  //   __timestamp__, action(pass|block|reject), interface, dir(in|out), src, dst,
  //   srcport, dstport, protoname, label, rulenr, sequenceno, length
  let ts = r.__timestamp__ ?? r.timestamp ?? Date.now();
  if (typeof ts === 'number' && ts < 1e12) ts = ts * 1000; // 초 → 밀리초
  const dport = num(r.dstport ?? r.dport, 0);
  const proto = String(r.protoname ?? r.proto ?? 'tcp').toLowerCase();
  const action = String(r.action ?? '').toLowerCase();
  return {
    ts: typeof ts === 'string' ? (Date.parse(ts) || Date.now()) : ts,
    action: /block|reject|drop/.test(action) ? 'block' : 'pass',
    src: r.src || r.srcip || '',
    sport: num(r.srcport, 0),
    dst: r.dst || r.dstip || '',
    dport: dport,
    proto: proto === 'udp' ? 'udp' : (proto === 'tcp' ? 'tcp' : proto),
    dir: String(r.dir || 'in').toLowerCase() === 'out' ? 'out' : 'in',
    iface: r.interface || r.if || '',
    label: r.label || r.descr || '',
    bytes: num(r.length ?? r.bytes, 0)
  };
}

function sendJson(res, status, obj, origin) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    ...corsHeaders(origin)
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => { // nextsast:ignore ULTRA-TLS-002 — 127.0.0.1 루프백 전용 읽기전용 브리지 리스너(외부 인터페이스 노출 없음, OPNsense 구간은 https)
  const origin = req.headers.origin || '';
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders(origin));
    return res.end();
  }
  if (req.method !== 'GET') {
    return sendJson(res, 405, { ok: false, error: 'GET only' }, origin);
  }
  let u;
  try { u = new URL(req.url, 'http://127.0.0.1'); } catch { return sendJson(res, 400, { ok: false, error: 'bad url' }, origin); }
  const p = u.pathname;

  if (p === '/api/health') {
    return sendJson(res, 200, { ok: true, opn: OPN_URL, time: new Date().toISOString() }, origin);
  }

  if (p === '/api/firewall/log' || p === '/api/diagnostics/firewall/log') {
    const limit = Math.max(1, Math.min(1000, num(u.searchParams.get('limit'), 100)));
    try {
      const data = await opnGet('/api/diagnostics/firewall/log?limit=' + limit + '&current=1');
      const srcRows = Array.isArray(data) ? data : (data.rows || []);
      const rows = srcRows.map(normalizeRow).sort((a, b) => b.ts - a.ts).slice(0, limit);
      return sendJson(res, 200, { ok: true, source: 'opnsense', count: rows.length, rows }, origin);
    } catch (e) {
      return sendJson(res, 502, { ok: false, error: String((e && e.message) || e) }, origin);
    }
  }

  return sendJson(res, 404, { ok: false, error: 'not found' }, origin);
});

server.listen(PORT, HOST, () => {
  console.log('[bridge] listening on http://' + HOST + ':' + PORT + '  →  OPNsense ' + OPN_URL);
  console.log('[bridge] allowed origins: ' + Array.from(ALLOW_ORIGINS).join(', ') + ' (+ localhost dev)');
  console.log('[bridge] 읽기 전용 GET /api/firewall/log?limit=N 만 제공합니다. Ctrl+C 로 종료.');
});
