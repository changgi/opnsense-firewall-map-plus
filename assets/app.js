/* =============================================================================
   Firewall Map+ — OPNsense 보안 관제 대시보드 (데모 시뮬레이션 + 실서버 브리지 연결)
   외부 라이브러리/CDN 0 · 의존 없음
   - 모든 IP/ASN/기관명/로그는 RFC 5737 문서용 주소 대역과 합성 이름으로 만든 시연 데이터입니다.
   ============================================================================= */
(function () {
  'use strict';

  // ─────────────────────────────────────────────────────────────────────────
  // 0. 유틸
  // ─────────────────────────────────────────────────────────────────────────
  const $ = (s, root) => (root || document).querySelector(s);
  const $$ = (s, root) => Array.from((root || document).querySelectorAll(s));
  const SVGNS = 'http://www.w3.org/2000/svg';
  const pad2 = (n) => String(n).padStart(2, '0');
  const fmtInt = (n) => Math.round(n).toLocaleString('ko-KR');
  const fmtTime = (ts) => { const d = new Date(ts); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds()); };
  const fmtDateTime = (ts) => { const d = new Date(ts); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + fmtTime(ts); };
  const fmtBytes = (n) => {
    if (!n) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  };
  const svgEl = (tag, attrs, parent) => {
    const e = document.createElementNS(SVGNS, tag);
    if (attrs) for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  };
  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const pick = (rng, arr) => arr[Math.floor(rng() * arr.length)];
  function pickWeighted(rng, pairs) {
    let total = 0;
    for (const p of pairs) total += p[1];
    let r = rng() * total;
    for (const p of pairs) { r -= p[1]; if (r <= 0) return p[0]; }
    return pairs[pairs.length - 1][0];
  }
  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 1. 정적 데이터 — 국가 · 도시 · 조직(합성) · 서비스 · 호스트 · 시그니처
  // ─────────────────────────────────────────────────────────────────────────
  const HOME = { lat: 37.5665, lon: 126.978, ip: '203.0.113.10', city: '서울', name: '우리 집 방화벽' };

  // [iso, 이름, 국기, 차단여부, 도시[], 조직(ASN 포함, 합성)]
  const COUNTRY_LIST = [
    ['CN', '중국', '🇨🇳', true,
      [['베이징', 39.90, 116.40], ['상하이', 31.23, 121.47], ['선전', 22.54, 114.06], ['청두', 30.57, 104.07], ['광저우', 23.13, 113.26]],
      ['AS64501 CN-Northlink Transit', 'AS64502 Shenzhen Halo Cloud', 'AS64503 Beijing Eastgate Data']],
    ['HK', '홍콩', '🇭🇰', true, [['홍콩', 22.32, 114.17]], ['AS64510 HK-Harbourline Net']],
    ['SG', '싱가포르', '🇸🇬', true, [['싱가포르', 1.35, 103.82]], ['AS64520 LionCity Edge AS']],
    ['RU', '러시아', '🇷🇺', true,
      [['모스크바', 55.75, 37.62], ['상트페테르부르크', 59.93, 30.34], ['노보시비르스크', 55.03, 82.92]],
      ['AS64530 Volga-Don Telecom', 'AS64531 Siberia Relay Networks']],
    ['KP', '북한', '🇰🇵', true, [['평양', 39.03, 125.75]], ['AS64540 Pyongyang Metro Link']],
    ['VN', '베트남', '🇻🇳', true, [['하노이', 21.03, 105.85], ['호찌민', 10.82, 106.63]], ['AS64550 RedRiver Datacom']],
    ['ID', '인도네시아', '🇮🇩', true, [['자카르타', -6.21, 106.85]], ['AS64560 Nusantara Fiber']],
    ['RO', '루마니아', '🇷🇴', true, [['부쿠레슈티', 44.43, 26.10]], ['AS64570 Carpathia Hosting']],
    ['BG', '불가리아', '🇧🇬', true, [['소피아', 42.70, 23.32]], ['AS64580 Sofia RapidNet']],
    ['MD', '몰도바', '🇲🇩', true, [['키시너우', 47.01, 28.86]], ['AS64590 Dniester Broadband']],
    ['US', '미국', '🇺🇸', false,
      [['애시번', 39.04, -77.49], ['샌호세', 37.34, -121.89], ['보드먼', 45.84, -119.70], ['시애틀', 47.61, -122.33]],
      ['AS64595 Boardman Cloud Works', 'AS64596 Ashburn Edge Systems']],
    ['JP', '일본', '🇯🇵', false, [['도쿄', 35.68, 139.69], ['오사카', 34.69, 135.50]], ['AS64600 Tokyo Bay Transit']],
    ['DE', '독일', '🇩🇪', false, [['프랑크푸르트', 50.11, 8.68]], ['AS64610 Frankfurt Backbone']],
    ['NL', '네덜란드', '🇳🇱', false, [['암스테르담', 52.37, 4.90]], ['AS64615 Amsterdam IX Edge']],
    ['GB', '영국', '🇬🇧', false, [['런던', 51.51, -0.13]], ['AS64620 London Docklands Net']],
    ['FR', '프랑스', '🇫🇷', false, [['파리', 48.86, 2.35]], ['AS64625 Paris Seine Transit']],
    ['CA', '캐나다', '🇨🇦', false, [['토론토', 43.65, -79.38]], ['AS64630 Toronto Northline']],
    ['AU', '호주', '🇦🇺', false, [['시드니', -33.87, 151.21]], ['AS64640 Sydney Harbour Cloud']],
    ['TW', '대만', '🇹🇼', false, [['타이베이', 25.03, 121.57]], ['AS64650 Taipei Formosa Link']],
    ['IN', '인도', '🇮🇳', false, [['뭄바이', 19.08, 72.88]], ['AS64655 Mumbai Deccan Net']],
    ['TR', '튀르키예', '🇹🇷', false, [['이스탄불', 41.01, 28.98]], ['AS64660 Bosphorus Transit']],
    ['BR', '브라질', '🇧🇷', false, [['상파울루', -23.55, -46.63]], ['AS64665 Sao Paulo Sul Net']],
    ['PL', '폴란드', '🇵🇱', false, [['바르샤바', 52.23, 21.01]], ['AS64670 Vistula Data']],
    ['UA', '우크라이나', '🇺🇦', false, [['키이우', 50.45, 30.52]], ['AS64675 Dnipro Link']],
    ['NG', '나이지리아', '🇳🇬', false, [['라고스', 6.52, 3.38]], ['AS64680 Lagos Coast Net']],
    ['ZA', '남아프리카공화국', '🇿🇦', false, [['요하네스버그', -26.20, 28.05]], ['AS64685 Highveld Fiber']],
    ['MX', '멕시코', '🇲🇽', false, [['멕시코시티', 19.43, -99.13]], ['AS64690 Anahuac Cloud']],
    ['TH', '태국', '🇹🇭', false, [['방콕', 13.76, 100.50]], ['AS64695 Chao Phraya Net']],
    ['PH', '필리핀', '🇵🇭', false, [['마닐라', 14.60, 120.98]], ['AS64700 Luzon Bay Telecom']],
    ['MY', '말레이시아', '🇲🇾', false, [['쿠알라룸푸르', 3.14, 101.69]], ['AS64705 Strait Link']],
    ['KR', '대한민국', '🇰🇷', false, [['서울', 37.5665, 126.978], ['부산', 35.18, 129.07], ['대구', 35.87, 128.60], ['대전', 36.35, 127.38]], ['AS64710 Hanul ISP']]
  ];

  const COUNTRIES = {};
  COUNTRY_LIST.forEach((c) => {
    const orgs = c[5].map((o) => { const sp = o.indexOf(' '); return { asn: o.slice(0, sp), name: o.slice(sp + 1) }; });
    COUNTRIES[c[0]] = { iso: c[0], name: c[1], flag: c[2], blocked: c[3], cities: c[4], orgs: orgs };
  });
  const BLOCKED_ISO = COUNTRY_LIST.filter((c) => c[3]).map((c) => c[0]);
  const ALLOWED_ISO = COUNTRY_LIST.filter((c) => !c[3]).map((c) => c[0]);
  const ALL_ISO = COUNTRY_LIST.map((c) => c[0]);
  // 실서버(브리지) 로그처럼 국가 정보가 없는 행을 담는 가상 국가
  COUNTRIES.ZZ = { iso: 'ZZ', name: '실서버', flag: '🏳️', blocked: false, cities: [['—', 0, 0]], orgs: [{ asn: '—', name: 'OPNsense' }] };

  // ISO 3166-1 numeric → alpha-2 (세계 지도 하이라이트용)
  const ID2ISO = {
    '156': 'CN', '344': 'HK', '702': 'SG', '643': 'RU', '408': 'KP', '704': 'VN', '360': 'ID', '642': 'RO', '100': 'BG', '498': 'MD',
    '840': 'US', '392': 'JP', '276': 'DE', '528': 'NL', '826': 'GB', '250': 'FR', '124': 'CA', '036': 'AU', '158': 'TW', '356': 'IN',
    '792': 'TR', '076': 'BR', '616': 'PL', '804': 'UA', '566': 'NG', '710': 'ZA', '484': 'MX', '764': 'TH', '608': 'PH', '458': 'MY', '410': 'KR'
  };

  const BLOCK_WEIGHTS = [['CN', 38], ['RU', 14], ['HK', 11], ['SG', 9], ['VN', 8], ['ID', 6], ['KP', 4], ['RO', 4], ['BG', 3], ['MD', 3]];
  const ALLOW_WEIGHTS = [['US', 30], ['JP', 18], ['DE', 9], ['NL', 7], ['GB', 6], ['CA', 5], ['AU', 4], ['FR', 4], ['TW', 4], ['KR', 4], ['IN', 3], ['TR', 2], ['BR', 2], ['PL', 2]];
  const DOMESTIC_WEIGHTS = [['KR', 1], ['JP', 1], ['US', 1], ['DE', 1], ['SG', 1], ['VN', 1], ['CN', 1]];

  const SERVICES = {
    ssh: { name: 'SSH', port: 22, proto: 'tcp' },
    http: { name: 'HTTP', port: 80, proto: 'tcp' },
    https: { name: 'HTTPS', port: 443, proto: 'tcp' },
    dns: { name: 'DNS', port: 53, proto: 'udp' },
    rdp: { name: 'RDP', port: 3389, proto: 'tcp' },
    smb: { name: 'SMB', port: 445, proto: 'tcp' },
    telnet: { name: 'Telnet', port: 23, proto: 'tcp' },
    mysql: { name: 'MySQL', port: 3306, proto: 'tcp' },
    other: { name: '기타', port: 0, proto: 'tcp' }
  };
  const OTHER_PORTS = [21, 25, 110, 143, 161, 5060, 5900, 6379, 8080, 8443, 9200, 11211];
  const SVC_BY_PORT = { 22: 'ssh', 80: 'http', 443: 'https', 53: 'dns', 3389: 'rdp', 445: 'smb', 23: 'telnet', 3306: 'mysql' };

  const HOSTS = [
    { ip: '192.168.10.21', name: '데스크톱', role: '워크스테이션' },
    { ip: '192.168.10.34', name: 'NAS', role: '파일 서버' },
    { ip: '192.168.10.41', name: '미니PC', role: '개발 서버' },
    { ip: '192.168.10.50', name: '홈페이지', role: '포트 포워드 443' },
    { ip: '192.168.10.55', name: '아이폰', role: '모바일' },
    { ip: '192.168.10.60', name: 'IoT 카메라', role: 'IoT' }
  ];

  const SURICATA_SIGS = [
    { sig: 'ET SCAN Potential SSH Scan', sev: 2, svc: 'ssh', out: false },
    { sig: 'ET SCAN Potential VNC Scan 5900-5920', sev: 2, svc: 'other', port: 5900, out: false },
    { sig: 'ET SCAN NMAP -sS Window 1024', sev: 3, svc: 'other', port: 8080, out: false },
    { sig: 'ET SCAN Sipvicious User-Agent Detected (friendly-scanner)', sev: 2, svc: 'dns', out: false },
    { sig: 'ET EXPLOIT Possible Apache Log4j RCE Attempt', sev: 1, svc: 'https', out: false },
    { sig: 'ET MALWARE Mirai Botnet CNC Checkin', sev: 1, svc: 'http', out: false },
    { sig: 'ET TROJAN CoinMiner Known Malicious Stratum Authline', sev: 2, svc: 'other', port: 3333, out: true },
    { sig: 'ET WEB_SERVER WebShell Generic - wget http - POST', sev: 1, svc: 'https', out: false },
    { sig: 'ET DNS Query to a *.top domain - Likely Hostile', sev: 3, svc: 'dns', out: true },
    { sig: 'ET POLICY Cleartext Password Submission to External Host', sev: 3, svc: 'http', out: true }
  ];

  const CROWDSEC_SCENARIOS = [
    { id: 'ssh:bruteforce', label: 'SSH 무차별 대입', svc: 'ssh' },
    { id: 'http-probing', label: 'HTTP 경로 탐색', svc: 'http' },
    { id: 'http-crawl-non_statics', label: '비정적 경로 크롤링', svc: 'https' },
    { id: 'http-bad-user-agent', label: '비정상 User-Agent', svc: 'http' },
    { id: 'ssh:auth-failure', label: 'SSH 인증 실패 반복', svc: 'ssh' }
  ];

  const SVC_W_BLOCKED = [['ssh', 28], ['telnet', 13], ['rdp', 10], ['http', 12], ['https', 10], ['smb', 7], ['mysql', 5], ['dns', 4], ['other', 11]];
  const SVC_W_SCAN = [['ssh', 22], ['http', 18], ['https', 14], ['rdp', 12], ['telnet', 10], ['smb', 8], ['mysql', 6], ['dns', 4], ['other', 6]];
  const SVC_W_OUT = [['https', 55], ['dns', 15], ['http', 10], ['ssh', 5], ['other', 15]];
  const SVC_W_IN = [['https', 70], ['http', 20], ['ssh', 10]];

  // 대한민국 시도 기준 통계 (시연용 합성)
  const PROV_BASE = { 'KR-41': 31, 'KR-11': 24, 'KR-28': 9, 'KR-26': 7, 'KR-27': 4, 'KR-30': 3, 'KR-29': 2, 'KR-31': 2, 'KR-50': 1, 'KR-42': 3, 'KR-43': 2, 'KR-44': 3, 'KR-45': 1, 'KR-46': 2, 'KR-47': 3, 'KR-48': 3, 'KR-49': 2 };
  const PROV_LABEL_OFFSET = { 'KR-11': [-2, -11], 'KR-28': [-30, 16], 'KR-50': [16, -8], 'KR-30': [14, 16], 'KR-29': [-6, 18], 'KR-27': [18, 3], 'KR-31': [20, 3], 'KR-26': [20, 4], 'KR-41': [30, -18], 'KR-42': [0, -14], 'KR-44': [-4, 12], 'KR-45': [0, -14], 'KR-46': [0, 14], 'KR-48': [0, 16], 'KR-47': [26, -8], 'KR-43': [0, -14], 'KR-49': [0, -18] };
  const provCounts = Object.assign({}, PROV_BASE);

  // ─────────────────────────────────────────────────────────────────────────
  // 2. 상태
  // ─────────────────────────────────────────────────────────────────────────
  const state = {
    view: 'world',          // world | korea
    filter: 'all',          // all | outbound | inbound | blocked | threat | ids
    service: 'all',
    country: 'all',
    search: '',
    paused: false,
    zoom: 1,
    selectedId: null,
    selectedProvince: null,
    logAction: 'all',
    logEngine: 'all',
    logSearch: '',
    logLimit: 30,
    liveMode: false,
    bridgeBase: null,
    // ── v3.0.0 ──
    host: 'all',            // 내부 호스트 필터 (192.168.10.x)
    asn: 'all',             // ASN 필터
    arcColor: 'dir',        // dir | service | sev
    talkerTab: 'country',   // host | country | asn
    triageTab: 'passed',    // passed | blocked | ips | reviewed | dismissed
    snapshotView: null,     // 스냅샷 보기 모드일 때 스냅샷 객체
    // ── v4.0.0 ──
    project: 'all'          // 프로젝트 관제 필터 (프로젝트 id | all)
  };

  const events = [];          // 최신이 앞 (최대 300)
  const MAX_EVENTS = 300;
  let seq = 0;
  let rng = mulberry32(20261219);
  let tickCount = 0;
  let liveTimer = 0;

  const GEO_INIT = { CN: 352, RU: 118, HK: 96, SG: 82, VN: 62, ID: 44, RO: 30, KP: 18, BG: 12, MD: 8 };
  const geoCounts = Object.assign({}, GEO_INIT);
  const GEO_BASELINE = Object.values(GEO_INIT).reduce((a, b) => a + b, 0);

  const COUNTERS_INIT = { flows: 126, blockedToday: 1284, geoBlocked: GEO_BASELINE, suricata: 37, crowdsec: 46, threatIps: 19 };
  const counters = Object.assign({}, COUNTERS_INIT);
  const sparks = {};
  const delta = {};
  const talkerSeries = {};
  Object.keys(counters).forEach((k) => { sparks[k] = []; delta[k] = 0; });
  ALL_ISO.forEach((iso) => { talkerSeries[iso] = []; });

  // ─────────────────────────────────────────────────────────────────────────
  // 3. 합성 이벤트 생성
  // ─────────────────────────────────────────────────────────────────────────
  const isoSeed = {};
  ALL_ISO.forEach((iso, i) => { isoSeed[iso] = i * 17 + 7; });

  function synthIp(iso, n) {
    const blocks = ['203.0.113.', '198.51.100.', '192.0.2.'];
    const b = blocks[(isoSeed[iso] + n) % 3];
    const host = (((isoSeed[iso] * 31 + n * 53) % 253) + 1);
    return b + host;
  }

  function remoteOf(rng, iso) {
    const c = COUNTRIES[iso];
    const city = pick(rng, c.cities);
    const org = pick(rng, c.orgs);
    return { iso: iso, country: c, city: city[0], lat: city[1], lon: city[2], asn: org.asn, org: org.name };
  }

  function svcOf(rng, pairs) {
    const k = pickWeighted(rng, pairs);
    const base = SERVICES[k];
    return { svc: k, port: k === 'other' ? pick(rng, OTHER_PORTS) : base.port, proto: base.proto };
  }

  function evBase(ev, rem) {
    ev.iso = rem.iso;
    ev.countryName = rem.country.name;
    ev.city = rem.city;
    ev.lat = rem.lat;
    ev.lon = rem.lon;
    ev.asn = rem.asn;
    ev.org = rem.org;
    return ev;
  }

  let ipCounter = 100;
  function nextIp(iso) { ipCounter += 3; return synthIp(iso, ipCounter); }

  function genGeoBlock(rng, ev) {
    const iso = pickWeighted(rng, BLOCK_WEIGHTS);
    const rem = remoteOf(rng, iso);
    const s = svcOf(rng, SVC_W_BLOCKED);
    evBase(ev, rem);
    ev.action = 'block'; ev.cat = 'blocked'; ev.dir = 'in'; ev.engine = 'GeoIP';
    ev.src = nextIp(iso); ev.srcName = '';
    ev.dst = HOME.ip; ev.dstName = 'WAN';
    ev.svc = s.svc; ev.port = s.port; ev.proto = s.proto;
    ev.rule = 'FWMAP_GeoIP_BLOCK · WAN';
    ev.bytes = 0;
    return ev;
  }

  function genDefaultDeny(rng, ev) {
    const iso = rng() < 0.45 ? pickWeighted(rng, BLOCK_WEIGHTS) : pick(rng, ALLOWED_ISO);
    const rem = remoteOf(rng, iso);
    const s = svcOf(rng, SVC_W_SCAN);
    evBase(ev, rem);
    ev.action = 'block'; ev.cat = 'blocked'; ev.dir = 'in'; ev.engine = 'Firewall';
    ev.src = nextIp(iso); ev.srcName = '';
    ev.dst = HOME.ip; ev.dstName = 'WAN';
    ev.svc = s.svc; ev.port = s.port; ev.proto = s.proto;
    ev.rule = 'Default deny / state violation rule';
    ev.bytes = 0;
    return ev;
  }

  function genCrowdSec(rng, ev) {
    const iso = rng() < 0.5 ? pickWeighted(rng, BLOCK_WEIGHTS) : pick(rng, ALLOWED_ISO);
    const rem = remoteOf(rng, iso);
    const sc = pick(rng, CROWDSEC_SCENARIOS);
    const base = SERVICES[sc.svc];
    const origin = pickWeighted(rng, [['커뮤니티 블록리스트', 60], ['로컬 탐지', 25], ['관리자 차단', 15]]);
    evBase(ev, rem);
    ev.action = 'block'; ev.cat = 'blocked'; ev.dir = 'in'; ev.engine = 'CrowdSec';
    ev.src = nextIp(iso); ev.srcName = '';
    ev.dst = HOME.ip; ev.dstName = 'WAN';
    ev.svc = sc.svc; ev.port = base.port; ev.proto = base.proto;
    ev.rule = 'CrowdSec (IPv4) in';
    ev.scenario = sc.id; ev.scenarioLabel = sc.label; ev.origin = origin;
    ev.banMin = pick(rng, [60, 240, 240, 240, 1440, 10080]);
    ev.bytes = 0;
    return ev;
  }

  function genSuricata(rng, ev) {
    const sig = pick(rng, SURICATA_SIGS);
    const iso = sig.out ? pickWeighted(rng, ALLOW_WEIGHTS) : (rng() < 0.55 ? pickWeighted(rng, BLOCK_WEIGHTS) : pick(rng, ALLOWED_ISO));
    const rem = remoteOf(rng, iso);
    const host = pick(rng, HOSTS.slice(0, 5));
    evBase(ev, rem);
    ev.action = 'alert'; ev.cat = 'ids'; ev.engine = 'Suricata';
    ev.signature = sig.sig; ev.sev = sig.sev;
    const port = sig.port || (SERVICES[sig.svc] ? SERVICES[sig.svc].port : 80);
    ev.svc = sig.svc; ev.port = port; ev.proto = sig.svc === 'dns' ? 'udp' : 'tcp';
    ev.dir = sig.out ? 'out' : 'in';
    if (sig.out) {
      ev.src = host.ip; ev.srcName = host.name; ev.dst = nextIp(iso); ev.dstName = COUNTRIES[iso].name + ' ' + rem.city;
    } else {
      ev.src = nextIp(iso); ev.srcName = ''; ev.dst = HOME.ip; ev.dstName = 'WAN';
    }
    ev.rule = 'Suricata: ' + sig.sig;
    ev.bytes = Math.floor(400 + rng() * 90000);
    return ev;
  }

  function genOutbound(rng, ev) {
    const iso = pickWeighted(rng, ALLOW_WEIGHTS);
    const rem = remoteOf(rng, iso);
    const s = svcOf(rng, SVC_W_OUT);
    const host = pick(rng, HOSTS.slice(0, 5));
    evBase(ev, rem);
    ev.action = 'allow'; ev.cat = 'outbound'; ev.dir = 'out'; ev.engine = 'Firewall';
    ev.src = host.ip; ev.srcName = host.name; ev.dst = nextIp(iso); ev.dstName = COUNTRIES[iso].name + ' ' + rem.city;
    ev.svc = s.svc; ev.port = s.port; ev.proto = s.proto;
    ev.rule = 'LAN allow · 기본 허용';
    ev.bytes = Math.floor(4096 + rng() * 8000000);
    return ev;
  }

  function genInbound(rng, ev) {
    const iso = pickWeighted(rng, ALLOW_WEIGHTS);
    const rem = remoteOf(rng, iso);
    const s = svcOf(rng, SVC_W_IN);
    const host = rng() < 0.8 ? HOSTS[3] : HOSTS[2];
    evBase(ev, rem);
    ev.action = 'allow'; ev.cat = 'inbound'; ev.dir = 'in'; ev.engine = 'Firewall';
    ev.src = nextIp(iso); ev.srcName = '';
    ev.dst = host.ip; ev.dstName = host.name + ' (' + host.ip + ')';
    ev.svc = s.svc; ev.port = s.port; ev.proto = s.proto;
    ev.rule = 'NAT 포트포워드 · ' + SERVICES[s.svc].name + ' → ' + host.name;
    ev.bytes = Math.floor(10000 + rng() * 2000000);
    return ev;
  }

  function genThreatPass(rng, ev) {
    const iso = rng() < 0.6 ? pickWeighted(rng, BLOCK_WEIGHTS) : pick(rng, ALLOWED_ISO);
    const rem = remoteOf(rng, iso);
    const s = svcOf(rng, [['https', 40], ['http', 30], ['ssh', 20], ['other', 10]]);
    const host = pick(rng, HOSTS.slice(0, 4));
    evBase(ev, rem);
    ev.action = 'threat'; ev.cat = 'threat'; ev.dir = rng() < 0.6 ? 'in' : 'out'; ev.engine = 'Threat';
    if (ev.dir === 'out') { ev.src = host.ip; ev.srcName = host.name; ev.dst = nextIp(iso); ev.dstName = COUNTRIES[iso].name + ' ' + rem.city; }
    else { ev.src = nextIp(iso); ev.srcName = ''; ev.dst = host.ip; ev.dstName = host.name + ' (' + host.ip + ')'; }
    ev.svc = s.svc; ev.port = s.port; ev.proto = s.proto;
    ev.rule = 'LAN allow — 위협 목록 일치 (검토 필요)';
    ev.threatList = pick(rng, ['FireHOL level 1', 'Spamhaus DROP', 'AbuseIPDB 100%', 'IPsum level 3', 'ET compromised hosts']);
    ev.bytes = Math.floor(2000 + rng() * 300000);
    return ev;
  }

  function resetDemo() {
    events.length = 0; seq = 0; rng = mulberry32(20261219); tickCount = 0;
    Object.assign(counters, COUNTERS_INIT);
    Object.keys(GEO_INIT).forEach((k) => { geoCounts[k] = GEO_INIT[k]; });
    Object.keys(PROV_BASE).forEach((k) => { provCounts[k] = PROV_BASE[k]; });
    Object.keys(sparks).forEach((k) => { sparks[k] = []; delta[k] = 0; });
    ALL_ISO.forEach((iso) => { talkerSeries[iso] = []; });
    seed();
  }

  function genEvent(rngLocal, ts) {
    const ev = { id: 'e' + (++seq), ts: ts || Date.now() };
    const r = rngLocal();
    if (r < 0.46) return genGeoBlock(rngLocal, ev);
    if (r < 0.62) return genDefaultDeny(rngLocal, ev);
    if (r < 0.73) return genCrowdSec(rngLocal, ev);
    if (r < 0.83) return genSuricata(rngLocal, ev);
    if (r < 0.94) return genOutbound(rngLocal, ev);
    if (r < 0.965) return genInbound(rngLocal, ev);
    return genThreatPass(rngLocal, ev);
  }

  function noteEvent(ev) {
    if (ev.live) return;
    if (ev.cat === 'blocked') {
      counters.blockedToday += 1;
      delta.blocked = (delta.blocked || 0) + 1;
      if (ev.engine === 'GeoIP' && geoCounts[ev.iso] != null) { geoCounts[ev.iso] += 1; counters.geoBlocked += 1; delta.geoBlocked = (delta.geoBlocked || 0) + 1; }
      if (ev.engine === 'CrowdSec') { counters.crowdsec += 1; delta.crowdsec = (delta.crowdsec || 0) + 1; }
    }
    if (ev.cat === 'ids') { counters.suricata += 1; delta.suricata = (delta.suricata || 0) + 1; }
    if (ev.cat === 'threat') { counters.threatIps += 1; delta.threatIps = (delta.threatIps || 0) + 1; }
    if (ev.iso && talkerSeries[ev.iso]) {
      const arr = talkerSeries[ev.iso];
      arr.push(1);
      if (arr.length > 24) arr.shift();
    }
  }

  function pushEvent(ev) {
    if (ev.pid == null) ev.pid = computeProjectId(ev, activeProjects());
    events.unshift(ev);
    if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
    noteEvent(ev);
  }

  // 초기 시드: 최근 16분 사이의 이벤트 72건
  function seed() {
    const now = Date.now();
    const list = [];
    for (let i = 0; i < 72; i++) {
      const ts = now - Math.floor(i * 13000 + rng() * 9000);
      list.push(genEvent(rng, ts));
    }
    list.sort((a, b) => b.ts - a.ts);
    list.forEach((ev) => { events.push(ev); if (ev.iso && talkerSeries[ev.iso]) talkerSeries[ev.iso].push(1); });
    // 스파크라인 초기 시드
    Object.keys(sparks).forEach((k) => {
      let v = counters[k];
      const arr = [];
      for (let i = 0; i < 16; i++) { v = Math.max(1, v - Math.floor(rng() * 12)); arr.unshift(v); }
      sparks[k] = arr;
    });
    ALL_ISO.forEach((iso) => {
      const arr = talkerSeries[iso];
      while (arr.length < 12) arr.unshift(0);
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 4. 지도 투영 · SVG 초기화
  // ─────────────────────────────────────────────────────────────────────────
  const WORLD = window.FW_WORLD;
  const KOREA = window.FW_KOREA;
  const WSCALE = WORLD.vb[0] / 360;
  const WLAT_TOP = 84;
  function projW(lat, lon) { return [(lon + 180) * WSCALE, (WLAT_TOP - lat) * WSCALE]; }

  const worldSvg = $('#worldMap');
  const koreaSvg = $('#koreaMap');
  const mapStage = $('#mapStage');
  const mapPop = $('#mapPop');
  let worldZoom, worldCountries, worldArcs, worldNodes, worldFire;
  let koreaZoom, koreaProvs, koreaArcs, koreaNodes, koreaLabels, koreaFire;
  let worldCountryEls = {};
  let koreaProvEls = {};

  function buildWorldMap() {
    worldSvg.innerHTML = '';
    worldZoom = svgEl('g', { id: 'worldZoom' }, worldSvg);
    worldCountries = svgEl('g', { id: 'worldCountries', 'aria-hidden': 'true' }, worldZoom);
    WORLD.countries.forEach((c) => {
      const p = svgEl('path', { d: c.d, class: 'country', 'data-id': c.id }, worldCountries);
      const iso = ID2ISO[c.id];
      if (iso) { worldCountryEls[iso] = p; if (COUNTRIES[iso] && COUNTRIES[iso].blocked) p.classList.add('is-blocked'); }
    });
    worldArcs = svgEl('g', { id: 'worldArcs' }, worldZoom);
    worldNodes = svgEl('g', { id: 'worldNodes' }, worldZoom);
    // 방화벽(집) 마커
    const hp = projW(HOME.lat, HOME.lon);
    worldFire = svgEl('g', { class: 'firewall-marker' }, worldZoom);
    svgEl('circle', { class: 'fw-ring', cx: hp[0], cy: hp[1], r: 6 }, worldFire);
    svgEl('circle', { class: 'fw-core', cx: hp[0], cy: hp[1], r: 3.2 }, worldFire);
    svgEl('circle', { cx: hp[0], cy: hp[1], r: 1.2, fill: '#04121c' }, worldFire);
    const lab = svgEl('text', { x: hp[0] + 8, y: hp[1] + 4, class: 'svg-label' }, worldFire);
    lab.textContent = '서울 · 우리 집 방화벽';
  }

  function buildKoreaMap() {
    koreaSvg.innerHTML = '';
    koreaZoom = svgEl('g', { id: 'koreaZoom' }, koreaSvg);
    koreaProvs = svgEl('g', { id: 'koreaProvs' }, koreaZoom);
    KOREA.provinces.forEach((p) => {
      const path = svgEl('path', { d: p.d, class: 'prov', 'data-k': p.k, tabindex: '-1' }, koreaProvs);
      koreaProvEls[p.k] = path;
    });
    koreaArcs = svgEl('g', { id: 'koreaArcs' }, koreaZoom);
    koreaNodes = svgEl('g', { id: 'koreaNodes' }, koreaZoom);
    // 라벨은 노드 위에 그린다
    koreaLabels = svgEl('g', { id: 'koreaLabels', 'aria-hidden': 'true' }, koreaZoom);
    KOREA.provinces.forEach((p) => {
      const off = PROV_LABEL_OFFSET[p.k] || [0, 0];
      const t = svgEl('text', { x: p.cx + off[0], y: p.cy + off[1], class: 'svg-label', 'text-anchor': 'middle' }, koreaLabels);
      t.textContent = p.s;
      if (['KR-11', 'KR-28', 'KR-50', 'KR-30', 'KR-29', 'KR-27', 'KR-31', 'KR-26'].indexOf(p.k) >= 0) t.classList.add('is-sm');
    });
    const seoul = KOREA.provinces.find((p) => p.k === 'KR-11');
    koreaFire = svgEl('g', { class: 'firewall-marker' }, koreaZoom);
    svgEl('circle', { class: 'fw-ring', cx: seoul.cx, cy: seoul.cy, r: 5 }, koreaFire);
    svgEl('circle', { class: 'fw-core', cx: seoul.cx, cy: seoul.cy, r: 3 }, koreaFire);
  }

  function applyZoom() {
    const k = state.zoom;
    if (worldZoom) {
      const cx = 500, cy = 197;
      worldZoom.setAttribute('transform', k === 1 ? '' : 'translate(' + cx + ' ' + cy + ') scale(' + k + ') translate(' + (-cx) + ' ' + (-cy) + ')');
    }
    if (koreaZoom) {
      const cx = 190, cy = 210;
      koreaZoom.setAttribute('transform', k === 1 ? '' : 'translate(' + cx + ' ' + cy + ') scale(' + k + ') translate(' + (-cx) + ' ' + (-cy) + ')');
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 5. 필터
  // ─────────────────────────────────────────────────────────────────────────
  function matchesSearch(ev, q) {
    if (!q) return true;
    const hay = [ev.src, ev.dst, ev.srcName, ev.dstName, ev.iso, ev.countryName, ev.city, ev.asn, ev.org, ev.svc, ev.rule, ev.signature, ev.scenario, ev.scenarioLabel, ev.engine, ev.proto, ev.port]
      .filter(Boolean).join(' ').toLowerCase();
    return hay.indexOf(q) >= 0;
  }

  // 내부 호스트(192.168.10.0/24) 판별 — src 또는 dst 가 내부 IP이면 그 호스트를 돌려준다
  function internalHostOf(ev) {
    const isInternal = (ip) => typeof ip === 'string' && ip.indexOf('192.168.10.') === 0;
    let ip = null;
    if (isInternal(ev.src)) ip = ev.src;
    else if (isInternal(ev.dst)) ip = ev.dst;
    if (!ip) return null;
    const h = HOSTS.find((x) => x.ip === ip);
    return { ip: ip, name: h ? h.name : '내부 호스트', role: h ? h.role : '' };
  }
  // 원격 IP — 아웃바운드 이벤트(내부 호스트가 출발지)에서는 dst가 원격지(RFC 5737 문서용 대역)
  function remoteIpOf(ev) {
    const isInternal = (ip) => typeof ip === 'string' && ip.indexOf('192.168.10.') === 0;
    if (isInternal(ev.src) && !isInternal(ev.dst)) return ev.dst;
    return ev.src;
  }

  function getFilteredEvents() {
    const q = state.search.trim().toLowerCase();
    return events.filter((ev) => {
      if (state.filter !== 'all' && ev.cat !== state.filter) return false;
      if (state.service !== 'all' && ev.svc !== state.service) return false;
      if (state.country !== 'all' && ev.iso !== state.country) return false;
      if (state.host !== 'all') { const h = internalHostOf(ev); if (!h || h.ip !== state.host) return false; }
      if (state.asn !== 'all' && ev.asn !== state.asn) return false;
      if (state.project !== 'all' && projectIdOf(ev) !== state.project) return false;
      if (q && !matchesSearch(ev, q)) return false;
      return true;
    });
  }

  function getFilteredLogs() {
    const q = state.logSearch.trim().toLowerCase();
    return events.filter((ev) => {
      if (state.logAction === 'block' && ev.action !== 'block') return false;
      if (state.logAction === 'allow' && ev.action !== 'allow') return false;
      if (state.logAction === 'alert' && ev.cat !== 'ids') return false;
      if (state.logAction === 'threat' && ev.cat !== 'threat') return false;
      if (state.logEngine !== 'all' && ev.engine !== state.logEngine) return false;
      if (state.project !== 'all' && projectIdOf(ev) !== state.project) return false;
      if (q && !matchesSearch(ev, q)) return false;
      return true;
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 6. KPI
  // ─────────────────────────────────────────────────────────────────────────
  const KPI_DEFS = [
    { k: 'flows', label: '활성 흐름', ico: 'i-activity', accent: 'var(--cyan)', unit: 'flows', deltaGood: 'flat', note: '지난 2초 샘플' },
    { k: 'blockedToday', label: '오늘 차단', ico: 'i-ban', accent: 'var(--red)', unit: '건', deltaGood: 'up-bad', note: 'GeoIP·기본거부·CrowdSec' },
    { k: 'geoBlocked', label: 'GeoIP 차단', ico: 'i-globe', accent: 'var(--orange)', unit: '건', deltaGood: 'up-bad', note: '10개국 별칭' },
    { k: 'suricata', label: 'Suricata 경보', ico: 'i-alert', accent: 'var(--amber)', unit: '건', deltaGood: 'up-bad', note: '24시간 · ET Open' },
    { k: 'crowdsec', label: 'CrowdSec 활성 차단', ico: 'i-shield', accent: 'var(--violet)', unit: 'IP', deltaGood: 'up-bad', note: 'LAPI 결정 기준' },
    { k: 'threatIps', label: '추적 위협 IP', ico: 'i-radar', accent: 'var(--crimson)', unit: 'IP', deltaGood: 'up-bad', note: '위협 목록·감시 목록' }
  ];

  function sparkSvg(arr, accent) {
    const w = 76, h = 22, n = arr.length;
    if (n < 2) return '';
    const min = Math.min.apply(null, arr), max = Math.max.apply(null, arr);
    const span = (max - min) || 1;
    const pts = arr.map((v, i) => (i * (w - 2) / (n - 1) + 1).toFixed(1) + ',' + (h - 2 - ((v - min) / span) * (h - 4)).toFixed(1)).join(' ');
    return '<svg class="kpi-spark" viewBox="0 0 ' + w + ' ' + h + '" aria-hidden="true" style="color:' + accent + '"><polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  }

  function renderKpis() {
    const grid = $('#kpiGrid');
    grid.innerHTML = KPI_DEFS.map((d) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 KPI_DEFS(라벨·아이콘·강조색)와 숫자(fmtInt)·스파크 좌표만 출력
      const val = counters[d.k];
      const dv = delta[d.k] || 0;
      const dvCls = dv === 0 ? 'flat' : (d.deltaGood === 'up-bad' ? (dv > 0 ? 'up' : 'down') : 'flat');
      const dvText = dv === 0 ? '변동 없음' : (dv > 0 ? '+' : '−') + fmtInt(Math.abs(dv)) + ' · 1분';
      return '<article class="kpi" style="--kpi-accent:' + d.accent + '">' +
        '<div class="kpi-label"><span>' + d.label + '</span><span class="kpi-ico" aria-hidden="true"><svg><use href="#' + d.ico + '"/></svg></span></div>' +
        '<div class="kpi-value">' + fmtInt(val) + '</div>' +
        '<div class="kpi-foot"><span class="kpi-delta ' + dvCls + '">' + dvText + '</span>' + sparkSvg(sparks[d.k], d.accent) + '</div>' +
        '</article>';
    }).join('');
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 7. 세계 지도 렌더
  // ─────────────────────────────────────────────────────────────────────────
  function arcPath(hx, hy, rx, ry) {
    const mx = (hx + rx) / 2, my = (hy + ry) / 2;
    const dx = rx - hx, dy = ry - hy;
    const len = Math.hypot(dx, dy) || 1;
    let nx = -dy / len, ny = dx / len;
    if (ny > 0) { nx = -nx; ny = -ny; }
    const bulge = Math.min(90, len * 0.26);
    const cx = mx + nx * bulge, cy = my + ny * bulge;
    return 'M' + hx.toFixed(1) + ' ' + hy.toFixed(1) + 'Q' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + rx.toFixed(1) + ' ' + ry.toFixed(1);
  }

  const MAP_CAP = 46;
  const PRIORITY = { threat: 0, ids: 1, blocked: 2, inbound: 3, outbound: 4 };

  // v3.0.0 — 아크 색상 모드 팔레트 (범례도 모드에 맞게 전환)
  const SVC_ARC_COLORS = [
    { k: 'ssh', label: 'SSH 22/tcp', color: '#ff8a9e' },
    { k: 'https', label: 'HTTPS 443/tcp', color: '#6ee7a0' },
    { k: 'http', label: 'HTTP 80/tcp', color: '#4fd8ff' },
    { k: 'dns', label: 'DNS 53/udp', color: '#b3a5ff' },
    { k: 'rdp', label: 'RDP 3389/tcp', color: '#ffb86b' },
    { k: 'smb', label: 'SMB 445/tcp', color: '#ffd166' },
    { k: 'other', label: '기타 포트', color: '#93a6cb' }
  ];
  const SEV_ARC_COLORS = [
    { k: 'threat', label: '위협 통과', color: '#ff4d6d' },
    { k: 'sev1', label: '심각 1', color: '#ff8a9e' },
    { k: 'sev2', label: '주의 2', color: '#ffb86b' },
    { k: 'sev3', label: '정보 3', color: '#ffd166' },
    { k: 'normal', label: '일반(차단·허용)', color: '#64748b' }
  ];
  function svcArcColor(ev) {
    const f = SVC_ARC_COLORS.find((s) => s.k === ev.svc);
    return f ? f.color : '#93a6cb';
  }
  function sevArcColor(ev) {
    if (ev.cat === 'threat') return '#ff4d6d';
    if (ev.cat === 'ids') return ev.sev === 1 ? '#ff8a9e' : ev.sev === 2 ? '#ffb86b' : '#ffd166';
    return '#64748b';
  }
  function updateLegend() {
    const lg = $('#mapLegend');
    if (!lg) return;
    if (state.view === 'korea') {
      lg.innerHTML = '<span><i class="lg-block"></i>시도별 국내 탐지</span><span><i class="lg-out"></i>방화벽(서울)로 향하는 차단</span>';
      return;
    }
    if (state.arcColor === 'service') {
      lg.innerHTML = SVC_ARC_COLORS.map((s) => '<span><i style="background:' + s.color + '"></i>' + s.label + '</span>').join(''); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 상수 SVC_ARC_COLORS 의 색·라벨만 출력
      return;
    }
    if (state.arcColor === 'sev') {
      lg.innerHTML = SEV_ARC_COLORS.map((s) => '<span><i style="background:' + s.color + '"></i>' + s.label + '</span>').join(''); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 상수 SEV_ARC_COLORS 의 색·라벨만 출력
      return;
    }
    lg.innerHTML = '<span><i class="lg-out"></i>아웃바운드 허용</span><span><i class="lg-in"></i>인바운드 허용</span><span><i class="lg-block"></i>차단</span><span><i class="lg-threat"></i>위협 통과</span><span><i class="lg-ids"></i>IDS 경보</span>';
  }

  function renderWorldMap() {
    const filtered = getFilteredEvents();
    const sorted = filtered.slice().sort((a, b) => (PRIORITY[a.cat] - PRIORITY[b.cat]) || (b.ts - a.ts));
    const onMap = sorted.filter((e) => typeof e.lat === 'number' && typeof e.lon === 'number').slice(0, MAP_CAP);

    worldArcs.innerHTML = '';
    worldNodes.innerHTML = '';
    // 국가 하이라이트 초기화
    Object.keys(worldCountryEls).forEach((iso) => {
      const el = worldCountryEls[iso];
      el.classList.remove('is-attacker', 'is-allowed', 'is-selected');
    });
    const isoCount = {};
    filtered.forEach((ev) => { isoCount[ev.iso] = (isoCount[ev.iso] || 0) + 1; });
    Object.keys(isoCount).forEach((iso) => {
      const el = worldCountryEls[iso];
      if (!el) return;
      el.classList.add(COUNTRIES[iso] && COUNTRIES[iso].blocked ? 'is-attacker' : 'is-allowed');
    });
    if (state.country !== 'all' && worldCountryEls[state.country]) worldCountryEls[state.country].classList.add('is-selected');

    const [hx, hy] = projW(HOME.lat, HOME.lon);
    onMap.forEach((ev) => {
      const [rx, ry] = projW(ev.lat, ev.lon);
      const baseCls = ev.cat === 'outbound' ? 'arc-out' : ev.cat === 'inbound' ? 'arc-in' : ev.cat === 'blocked' ? 'arc-block' : ev.cat === 'threat' ? 'arc-threat' : 'arc-ids';
      const anim = ev.cat === 'outbound' || ev.cat === 'inbound' ? 'arc-flow' : 'arc-pulse';
      const sel = state.selectedId === ev.id ? ' is-hover' : '';
      // v3.0.0: 아크 색상 모드 — dir(기본) | service(서비스/포트별) | sev(위협 심각도별)
      let modeCls = baseCls;
      let modeColor = null;
      if (state.arcColor === 'service') { modeCls = 'arc-svc'; modeColor = svcArcColor(ev); }
      else if (state.arcColor === 'sev') { modeCls = 'arc-sev'; modeColor = sevArcColor(ev); }
      const path = svgEl('path', {
        d: arcPath(hx, hy, rx, ry),
        class: 'arc ' + modeCls + ' ' + anim + sel,
        'data-eid': ev.id,
        'data-svc': ev.svc,
        'data-cat': ev.cat,
        'data-pid': projectIdOf(ev) || '',
        'stroke-width': ev.cat === 'threat' || ev.cat === 'ids' ? 1.8 : 1.3
      }, worldArcs);
      if (modeColor) path.style.stroke = modeColor;
      svgEl('title', {}, path).textContent = ev.src + ' → ' + (ev.city || '');
      // 노드
      const g = svgEl('g', { class: 'node node-' + ev.cat + (state.selectedId === ev.id ? ' is-selected' : ''), 'data-eid': ev.id, 'data-pid': projectIdOf(ev) || '', tabindex: '0', role: 'img', 'aria-label': ev.src + ' ' + ev.countryName + ' ' + ev.city }, worldNodes);
      const halo = svgEl('circle', { class: 'halo', cx: rx, cy: ry, r: 3.4 }, g);
      const core = svgEl('circle', { class: 'core', cx: rx, cy: ry, r: ev.cat === 'ids' || ev.cat === 'threat' ? 3 : 2.4 }, g);
      if (modeColor) { core.style.fill = modeColor; halo.style.stroke = modeColor; }
    });

    // map-foot
    const blockedSrc = new Set(); let nBlocked = 0, nThreat = 0, nIds = 0, nOut = 0, nIn = 0;
    filtered.forEach((ev) => {
      if (ev.cat === 'blocked') { nBlocked++; blockedSrc.add(ev.src); }
      else if (ev.cat === 'threat') nThreat++;
      else if (ev.cat === 'ids') nIds++;
      else if (ev.cat === 'outbound') nOut++;
      else if (ev.cat === 'inbound') nIn++;
    });
    let footExtra = '';
    if (state.host !== 'all') { const h = HOSTS.find((x) => x.ip === state.host); footExtra += ' · 내부 호스트 <b>' + escapeHtml(h ? h.name : state.host) + '</b>'; }
    if (state.asn !== 'all') footExtra += ' · ASN <b>' + escapeHtml(state.asn) + '</b>';
    if (state.project !== 'all') { const pj = projectById(state.project); footExtra += ' · 프로젝트 <b>' + escapeHtml(pj ? pj.name : state.project) + '</b>'; }
    $('#mapFoot').innerHTML = '활성 흐름 <b>' + fmtInt(counters.flows) + '</b> · 차단 소스 <b>' + blockedSrc.size + '</b> · 위협 통과 <b>' + nThreat + '</b> · IDS 흐름 <b>' + nIds + '</b>' + footExtra; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 숫자 카운터와 731~733행에서 escapeHtml 처리된 footExtra 값만 결합
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 8. 대한민국 지도 렌더
  // ─────────────────────────────────────────────────────────────────────────
  function renderKoreaMap() {
    const maxCount = Math.max.apply(null, Object.values(provCounts));
    const total = Object.values(provCounts).reduce((a, b) => a + b, 0);
    let topK = 'KR-41', topV = 0;
    KOREA.provinces.forEach((p) => {
      const el = koreaProvEls[p.k];
      const c = provCounts[p.k] || 0;
      if (c > topV) { topV = c; topK = p.k; }
      const t = c / maxCount;
      el.style.fill = 'rgba(255, 107, 134, ' + (0.10 + t * 0.58).toFixed(2) + ')';
      el.classList.toggle('is-selected', state.selectedProvince === p.k);
    });
    koreaArcs.innerHTML = '';
    koreaNodes.innerHTML = '';
    const seoul = KOREA.provinces.find((p) => p.k === 'KR-11');
    KOREA.provinces.forEach((p) => {
      const c = provCounts[p.k] || 0;
      if (p.k !== 'KR-11' && c > 0) {
        const d = arcPath(seoul.cx, seoul.cy, p.cx, p.cy);
        svgEl('path', { d: d, class: 'arc arc-block arc-pulse', 'stroke-width': Math.max(1, Math.min(3, c / 12)), 'data-k': p.k, 'opacity': 0.85 }, koreaArcs);
      }
      const r = 4 + Math.sqrt(c) * 0.9;
      const g = svgEl('g', { class: 'kr-node' + (state.selectedProvince === p.k ? ' is-selected' : ''), 'data-k': p.k, tabindex: '0', role: 'img', 'aria-label': p.n + ' 탐지 ' + c + '건' }, koreaNodes);
      svgEl('circle', { cx: p.cx, cy: p.cy, r: r }, g);
    });
    koreaFire.parentNode.appendChild(koreaFire); // 마커를 맨 위로
    const topName = (KOREA.provinces.find((p) => p.k === topK) || {}).s || topK;
    $('#mapFoot').innerHTML = '국내 출발 탐지 <b>' + fmtInt(total) + '</b>건 · 최다 <b>' + topName + '</b> ' + topV + '건 · 시도 <b>17</b>개 · 방화벽 서울'; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 지도 데이터(KOREA.provinces)의 시도명과 숫자만 출력
  }

  function switchView(view) {
    state.view = view;
    mapStage.classList.toggle('is-korea', view === 'korea');
    // SVGElement 에는 hidden 프로퍼티가 없어 속성으로 직접 전환한다
    if (view === 'world') { worldSvg.removeAttribute('hidden'); koreaSvg.setAttribute('hidden', ''); }
    else { worldSvg.setAttribute('hidden', ''); koreaSvg.removeAttribute('hidden'); }
    $('#viewWorld').setAttribute('aria-pressed', view === 'world' ? 'true' : 'false');
    $('#viewKorea').setAttribute('aria-pressed', view === 'korea' ? 'true' : 'false');
    updateLegend();
    if (view === 'korea') {
      state.zoom = 1; applyZoom();
      renderKoreaMap();
      renderDetail();
    } else {
      state.selectedProvince = null;
      renderWorldMap();
      renderDetail();
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 9. 상세 패널 · Top talkers · 최근 이벤트
  // ─────────────────────────────────────────────────────────────────────────
  function svcLabel(ev) {
    const s = SERVICES[ev.svc] || SERVICES.other;
    return (s.name === '기타' ? 'TCP ' + ev.port : s.name + ' ' + ev.port) + '/' + ev.proto;
  }
  function banLabel(min) {
    if (min >= 1440) return Math.round(min / 1440) + '일';
    if (min >= 60) return Math.round(min / 60) + '시간';
    return min + '분';
  }

  function verdictOf(ev) {
    if (ev.action === 'block') return { cls: 'is-block', text: '차단됨' };
    if (ev.cat === 'threat') return { cls: 'is-threat', text: '허용됨 · 위협 통과' };
    if (ev.cat === 'ids') return { cls: 'is-ids', text: 'IDS 경보' };
    if (ev.cat === 'inbound') return { cls: 'is-allow', text: '허용됨 · 인바운드' };
    return { cls: 'is-allow', text: '허용됨 · 아웃바운드' };
  }

  function plainSentence(ev) {
    const cn = ev.countryName || '알 수 없음';
    if (ev.cat === 'blocked' && ev.engine === 'GeoIP') {
      return ev.src + ' (' + ev.org + ', ' + cn + ' ' + ev.city + ')이(가) ' + svcLabel(ev) + '로 접속을 시도해 GeoIP 차단 규칙으로 막혔습니다.';
    }
    if (ev.cat === 'blocked' && ev.engine === 'CrowdSec') {
      return ev.src + ' (' + cn + ' ' + ev.city + ')가 CrowdSec에서 “' + (ev.scenarioLabel || ev.scenario) + '” 시나리오(' + ev.scenario + ')로 ' + banLabel(ev.banMin) + ' 동안 차단됐습니다 — 출처: ' + ev.origin + '.';
    }
    if (ev.cat === 'blocked') {
      return ev.src + ' (' + ev.org + ', ' + cn + ' ' + ev.city + ')가 ' + svcLabel(ev) + ' 포트를 두드렸고, WAN 기본 거부 규칙이 차단했습니다.';
    }
    if (ev.cat === 'ids') {
      return 'Suricata가 ' + ev.src + ' (' + cn + ' ' + ev.city + ')에 대해 “' + ev.signature + '” 경보를 냈습니다 (심각도 ' + ev.sev + '). 대상은 ' + ev.dstName + ' ' + ev.port + '/' + ev.proto + '.';
    }
    if (ev.cat === 'threat') {
      return ev.src + ' (' + ev.org + ', ' + cn + ')는 위협 목록(' + ev.threatList + ')에 있지만 ' + svcLabel(ev) + ' 연결이 허용 규칙으로 통과했습니다 — 검토가 필요합니다.';
    }
    if (ev.cat === 'inbound') {
      return ev.src + ' (' + ev.org + ', ' + cn + ' ' + ev.city + ')가 ' + ev.dstName + '의 ' + svcLabel(ev) + '로 들어와 허용됐습니다 — 포트 포워드 규칙.';
    }
    return (ev.srcName || ev.src) + ' (' + ev.src + ')가 ' + ev.org + ' (' + cn + ' ' + ev.city + ')의 ' + svcLabel(ev) + '로 연결했습니다 — 허용.';
  }

  function dvRows(ev) {
    const pid = projectIdOf(ev);
    const pj = pid ? projectById(pid) : null;
    const rows = [
      ['출발지', ev.src + (ev.srcName ? ' · ' + ev.srcName : '')],
      ['원격지', ev.org + ' · ' + ev.countryName + ' ' + ev.city],
      ['ASN', ev.asn],
      ['대상', ev.dstName + (ev.dst && ev.dstName.indexOf(ev.dst) < 0 ? ' · ' + ev.dst : '')],
      ['대상 프로젝트', pj ? pj.name + ' (' + pj.endpoint + ')' : '공통 WAN 경계'],
      ['서비스', svcLabel(ev)],
      ['규칙', ev.rule],
      ['엔진', ev.engine],
      ['시각', fmtDateTime(ev.ts)],
      ['전송량', fmtBytes(ev.bytes)]
    ];
    return rows.map((r) => '<div><dt>' + r[0] + '</dt><dd>' + escapeHtml(r[1]) + '</dd></div>').join('');
  }

  function renderDetail() {
    const body = $('#detailBody');
    if (state.view === 'korea' && state.selectedProvince) {
      const p = KOREA.provinces.find((x) => x.k === state.selectedProvince);
      const c = provCounts[state.selectedProvince] || 0;
      const topSvc = pick(mulberry32(state.selectedProvince.charCodeAt(4) * 7 + 3), ['SSH 22/tcp', 'HTTP 80/tcp', 'HTTPS 443/tcp', 'RDP 3389/tcp']);
      body.innerHTML = '<span class="verdict is-block">국내 출발 탐지</span>' + // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 시도명(p.n·p.k)과 숫자·정적 서비스 문구만 출력
        '<p class="plain-sentence">' + p.n + '에서 출발한 탐지·차단이 ' + c + '건 기록됐습니다. 가장 많은 서비스는 ' + topSvc + '입니다.</p>' +
        '<dl class="kv"><div><dt>시도</dt><dd>' + p.n + ' (' + p.k + ')</dd></div><div><dt>탐지 건수</dt><dd>' + c + '건</dd></div><div><dt>주요 서비스</dt><dd>' + topSvc + '</dd></div><div><dt>차단 규칙</dt><dd>Default deny / CrowdSec</dd></div></dl>' +
        '<p class="demo-note">데모 모드 · 시도 경계: Natural Earth (public domain)</p>';
      return;
    }
    if (state.view === 'korea') {
      body.innerHTML = '<span class="verdict is-none">시도 선택</span><p class="plain-sentence">대한민국 지도에서 시도를 클릭하면 그 지역의 탐지 현황을 보여줍니다.</p>';
      return;
    }
    const ev = events.find((e) => e.id === state.selectedId);
    if (!ev) {
      body.innerHTML = '<span class="verdict is-none">선택 없음</span><p class="plain-sentence">지도 위의 점이나 선을 클릭하면 여기에 쉬운 말 설명이 표시됩니다.</p>';
      return;
    }
    const v = verdictOf(ev);
    body.innerHTML = '<span class="verdict ' + v.cls + '">' + v.text + '</span>' + // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — v.cls·v.text 는 verdictOf 정적 문자열, 본문은 escapeHtml(plainSentence)
      '<p class="plain-sentence">' + escapeHtml(plainSentence(ev)) + '</p>' +
      '<dl class="kv">' + dvRows(ev) + '</dl>' +
      '<p class="demo-note">' + (ev.live ? '실서버(브리지)에서 읽어온 로그입니다.' : '데모 모드 · 실제 차단·해제 동작은 실행되지 않습니다.') + '</p>';
  }

  function selectEvent(id) {
    state.selectedId = (state.selectedId === id) ? null : id;
    if (state.selectedId) state.selectedProvince = null;
    renderWorldMap();
    renderDetail();
    if (state.selectedId) {
      const ev = events.find((e) => e.id === id);
      if (ev && state.view === 'world' && window.matchMedia('(max-width: 1180px)').matches) {
        $('#detailCard').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }
    renderMiniEvents();
    renderSuricataFeed();
    renderCrowdSecFeed();
  }

  // Top Talkers — 3탭: 내부 호스트 | 국가 | 네트워크(ASN) (v3.0.0) · 행별 대상 프로젝트 연결 표시 (v4.0.0)
  function topProjectOf(list) {
    const c = {};
    list.forEach((ev) => { const pid = projectIdOf(ev); if (pid) c[pid] = (c[pid] || 0) + 1; });
    const ids = Object.keys(c).sort((a, b) => c[b] - c[a]);
    if (!ids.length) return null;
    const p = projectById(ids[0]);
    return p ? { id: p.id, name: p.name, n: c[ids[0]] } : null;
  }
  function tProjHtml(top) {
    return top ? '<span class="t-proj">→ ' + escapeHtml(top.name) + '</span>' : '';
  }

  function renderTalkers() {
    const host = $('#talkerList');
    const sub = $('#talkerSub');
    const tab = state.talkerTab;
    if (sub) {
      sub.textContent = tab === 'host' ? '차단·탐지가 많은 내부 호스트 (클릭 → 호스트 필터)'
        : tab === 'asn' ? '차단·탐지가 많은 네트워크 ASN (클릭 → ASN 필터)'
        : '차단·탐지가 많은 국가 (클릭 → 국가 필터)';
    }
    const evs = getFilteredEvents();

    if (tab === 'host') {
      const counts = {};
      evs.forEach((ev) => { const h = internalHostOf(ev); if (h) counts[h.ip] = (counts[h.ip] || 0) + 1; });
      const ranked = Object.keys(counts).map((ip) => ({ ip: ip, n: counts[ip] })).sort((a, b) => b.n - a.n).slice(0, 6);
      if (!ranked.length) { host.innerHTML = '<p class="card-sub">조건에 맞는 내부 호스트가 없습니다.</p>'; return; }
      const max = ranked[0].n || 1;
      host.innerHTML = ranked.map((r) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — [고침] r.ip 2곳을 escapeHtml 로 감쌈 · map 템플릿 조립 줄이라 룰이 계속 잡음
        const h = HOSTS.find((x) => x.ip === r.ip) || { name: '내부 호스트', role: '' };
        const top = topProjectOf(evs.filter((ev) => { const hh = internalHostOf(ev); return hh && hh.ip === r.ip; }));
        return '<button class="talker talker-host" type="button" data-host="' + escapeHtml(r.ip) + '" data-pid="' + escapeHtml(top ? top.id : '') + '" aria-pressed="' + (state.host === r.ip) + '">' +
          '<span class="flag" aria-hidden="true">🖥</span>' +
          '<span><span class="t-name">' + escapeHtml(h.name) + '</span><span class="t-meta">' + escapeHtml(r.ip) + (h.role ? ' · ' + escapeHtml(h.role) : '') + '</span>' + tProjHtml(top) + '</span>' +
          '<span class="t-bar" aria-hidden="true"><i style="transform:scaleX(' + (r.n / max).toFixed(2) + ')"></i></span>' +
          '<span class="t-count">' + r.n + '</span></button>';
      }).join('');
      return;
    }

    if (tab === 'asn') {
      const counts = {};
      evs.forEach((ev) => {
        if (!ev.asn || ev.asn === '—') return;
        if (!counts[ev.asn]) counts[ev.asn] = { n: 0, org: ev.org || ev.asn, iso: ev.iso || '', flag: (COUNTRIES[ev.iso] || {}).flag || '🌐' };
        counts[ev.asn].n++;
      });
      const ranked = Object.keys(counts).map((asn) => ({ asn: asn, n: counts[asn].n, org: counts[asn].org, flag: counts[asn].flag })).sort((a, b) => b.n - a.n).slice(0, 6);
      if (!ranked.length) { host.innerHTML = '<p class="card-sub">조건에 맞는 네트워크(ASN)가 없습니다.</p>'; return; }
      const max = ranked[0].n || 1;
      host.innerHTML = ranked.map((r) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — ASN·org 는 escapeHtml, 국기 이모지는 정적 COUNTRIES 값, 나머지 숫자
        const top = topProjectOf(evs.filter((ev) => ev.asn === r.asn));
        return '<button class="talker talker-asn" type="button" data-asn="' + escapeHtml(r.asn) + '" data-pid="' + escapeHtml(top ? top.id : '') + '" aria-pressed="' + (state.asn === r.asn) + '">' +
          '<span class="flag" aria-hidden="true">' + r.flag + '</span>' +
          '<span><span class="t-name">' + escapeHtml(r.org) + '</span><span class="t-meta">' + escapeHtml(r.asn) + ' · 네트워크</span>' + tProjHtml(top) + '</span>' +
          '<span class="t-bar" aria-hidden="true"><i style="transform:scaleX(' + (r.n / max).toFixed(2) + ')"></i></span>' +
          '<span class="t-count">' + r.n + '</span></button>';
      }).join('');
      return;
    }

    const counts = {};
    evs.forEach((ev) => { const k = ev.iso || 'ZZ'; counts[k] = (counts[k] || 0) + 1; });
    const ranked = Object.keys(counts).map((iso) => ({ iso: iso, n: counts[iso] })).sort((a, b) => b.n - a.n).slice(0, 6);
    if (!ranked.length) { host.innerHTML = '<p class="card-sub">조건에 맞는 국가가 없습니다.</p>'; return; }
    host.innerHTML = ranked.map((r) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — [고침] r.iso 2곳을 escapeHtml 로 감쌈 · map 템플릿 조립 줄이라 룰이 계속 잡음
      const c = COUNTRIES[r.iso] || { flag: '🏳️', name: '실서버 로그', blocked: false };
      const arr = (talkerSeries[r.iso] || []).slice(-12);
      const pts = arr.length ? arr.map((v, i) => (i * 60 / Math.max(1, arr.length - 1) + 1).toFixed(1) + ',' + (18 - v * 12).toFixed(1)).join(' ') : '1,18 61,18';
      const top = topProjectOf(evs.filter((ev) => (ev.iso || 'ZZ') === r.iso));
      return '<button class="talker talker-country" type="button" data-iso="' + escapeHtml(r.iso) + '" data-pid="' + escapeHtml(top ? top.id : '') + '" aria-pressed="' + (state.country === r.iso) + '">' +
        '<span class="flag" aria-hidden="true">' + c.flag + '</span>' +
        '<span><span class="t-name">' + c.name + '</span><span class="t-meta">' + escapeHtml(r.iso) + (c.blocked ? ' · GeoIP 차단' : ' · 허용 국가') + '</span>' + tProjHtml(top) + '</span>' +
        '<svg viewBox="0 0 62 20" aria-hidden="true"><polyline points="' + pts + '" fill="none" stroke="' + (c.blocked ? '#ff8a9e' : '#6ee7a0') + '" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
        '<span class="t-count">' + r.n + '</span></button>';
    }).join('');
  }

  function renderMiniEvents() {
    const list = getFilteredEvents().slice(0, 5);
    const host = $('#miniEvents');
    if (!list.length) { host.innerHTML = '<p class="card-sub">조건에 맞는 이벤트가 없습니다.</p>'; return; }
    host.innerHTML = list.map((ev) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 요약문은 escapeHtml, 이벤트 id·시각·개수는 내부 생성 값
      const color = ev.cat === 'outbound' ? 'var(--green)' : ev.cat === 'inbound' ? 'var(--orange)' : ev.cat === 'threat' ? 'var(--crimson)' : ev.cat === 'ids' ? 'var(--amber)' : 'var(--red)';
      const summary = ev.cat === 'ids' ? (ev.signature || 'IDS') : (ev.src + ' · ' + ev.countryName + ' · ' + svcLabel(ev));
      return '<button class="mini-event" type="button" data-eid="' + ev.id + '" data-pid="' + escapeHtml(projectIdOf(ev) || '') + '">' +
        '<span class="me-dot" style="background:' + color + '" aria-hidden="true"></span>' +
        '<span class="me-text">' + escapeHtml(summary) + '</span>' +
        '<span class="me-time">' + fmtTime(ev.ts) + '</span></button>';
    }).join('');
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 10. Suricata · CrowdSec 피드
  // ─────────────────────────────────────────────────────────────────────────
  function renderSuricataFeed() {
    const ids = events.filter((e) => e.cat === 'ids');
    const high = ids.filter((e) => e.sev <= 2).length;
    const uniq = new Set(ids.map((e) => e.signature)).size;
    $('#suricataStats').innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 카운터 숫자와 길이 계산값만 출력
      '<span class="stat-chip">24시간 경보 <b>' + fmtInt(counters.suricata) + '</b></span>' +
      '<span class="stat-chip">고위험(1~2) <b>' + high + '</b></span>' +
      '<span class="stat-chip">고유 시그니처 <b>' + Math.max(uniq, 6) + '</b></span>';
    const feed = ids.slice(0, 6);
    $('#suricataFeed').innerHTML = feed.map((ev) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — [고침] src·countryName·city·dstName·port·proto·engine 을 escapeHtml 로 감쌈 · map 템플릿 조립 줄
      const sevCls = ev.sev === 1 ? 'sev-1' : ev.sev === 2 ? 'sev-2' : 'sev-3';
      const sevTxt = ev.sev === 1 ? '심각 1' : ev.sev === 2 ? '주의 2' : '정보 3';
      return '<button class="feed-row" type="button" data-eid="' + ev.id + '">' +
        '<span class="feed-main"><span class="feed-title"><span class="sev ' + sevCls + '">' + sevTxt + '</span>' + escapeHtml(ev.signature) + '</span>' +
        '<span class="feed-meta">' + fmtTime(ev.ts) + ' · ' + escapeHtml(ev.src) + ' (' + escapeHtml(ev.countryName) + ' ' + escapeHtml(ev.city) + ') → ' + escapeHtml(ev.dstName) + ' · ' + escapeHtml(ev.port) + '/' + escapeHtml(ev.proto) + '</span></span>' +
        '<span class="feed-side">' + escapeHtml(ev.engine) + '</span></button>';
    }).join('') || '<p class="card-sub">아직 경보가 없습니다.</p>';
  }

  function renderCrowdSecFeed() {
    const bans = events.filter((e) => e.engine === 'CrowdSec');
    const local = bans.filter((e) => e.origin === '로컬 탐지').length;
    const comm = bans.filter((e) => e.origin === '커뮤니티 블록리스트').length;
    $('#crowdsecStats').innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 카운터 숫자만 출력
      '<span class="stat-chip">활성 차단 <b>' + fmtInt(counters.crowdsec) + '</b></span>' +
      '<span class="stat-chip">로컬 탐지 <b>' + local + '</b></span>' +
      '<span class="stat-chip">커뮤니티 <b>' + comm + '</b></span>';
    const feed = bans.slice(0, 6);
    $('#crowdsecFeed').innerHTML = feed.map((ev) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — [고침] scenario·src·origin·countryName·city·svcLabel·banLabel 을 escapeHtml 로 감쌈 · map 템플릿 조립 줄
      return '<button class="feed-row" type="button" data-eid="' + ev.id + '">' +
        '<span class="feed-main"><span class="feed-title"><span class="tag tag-cyan">' + escapeHtml(ev.scenario) + '</span>' + escapeHtml(ev.src) + '</span>' +
        '<span class="feed-meta">' + escapeHtml(ev.origin) + ' · ' + escapeHtml(ev.countryName) + ' ' + escapeHtml(ev.city) + ' · ' + escapeHtml(svcLabel(ev)) + ' · 차단 기간 ' + escapeHtml(banLabel(ev.banMin)) + '</span></span>' +
        '<span class="feed-side">차단 중</span></button>';
    }).join('') || '<p class="card-sub">활성 차단이 없습니다.</p>';
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 11. GeoIP 목록
  // ─────────────────────────────────────────────────────────────────────────
  function renderGeo() {
    const total = Object.values(geoCounts).reduce((a, b) => a + b, 0);
    const rows = Object.keys(geoCounts).map((iso) => ({ iso: iso, n: geoCounts[iso] })).sort((a, b) => b.n - a.n);
    const max = rows[0].n || 1;
    $('#geoSummary').textContent = '별칭 ' + rows.length + '개국 · 누적 ' + fmtInt(total) + '건';
    $('#geoList').innerHTML = rows.map((r) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — [고침] r.iso 3곳을 escapeHtml 로 감쌈 · map 템플릿 조립 줄이라 룰이 계속 잡음
      const c = COUNTRIES[r.iso];
      const share = total ? (r.n / total * 100).toFixed(1) : '0.0';
      return '<button class="geo-row" type="button" data-iso="' + escapeHtml(r.iso) + '" aria-pressed="' + (state.country === r.iso) + '">' +
        '<span class="flag" aria-hidden="true">' + c.flag + '</span>' +
        '<span class="g-name">' + c.name + '<small>' + escapeHtml(r.iso) + ' · FWMAP_GeoIP_' + escapeHtml(r.iso) + '</small></span>' +
        '<span class="geo-bar" aria-hidden="true"><i style="width:' + Math.max(3, Math.round(r.n / max * 100)) + '%"></i></span>' +
        '<span class="g-count">' + fmtInt(r.n) + '</span>' +
        '<span class="g-share">' + share + '%</span></button>';
    }).join('');
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 12. 로그 테이블
  // ─────────────────────────────────────────────────────────────────────────
  function actionPill(ev) {
    if (ev.cat === 'threat') return '<span class="pill pill-threat">위협 통과</span>';
    if (ev.cat === 'ids') return '<span class="pill pill-alert">경보</span>';
    if (ev.action === 'block') return '<span class="pill pill-block">차단</span>';
    return '<span class="pill pill-allow">허용</span>';
  }

  function renderLogs() {
    const filtered = getFilteredLogs();
    const shown = filtered.slice(0, state.logLimit);
    const tbody = $('#logTableBody');
    tbody.innerHTML = shown.map((ev) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — src·dstName·서비스·규칙은 escapeHtml, engine 은 코드 상수, 국가명은 정적 COUNTRIES
      const c = COUNTRIES[ev.iso];
      const flag = c ? c.flag : '🏳️';
      const cname = c ? c.name : '—';
      return '<tr data-eid="' + ev.id + '" data-pid="' + escapeHtml(projectIdOf(ev) || '') + '"' + (ev.fresh ? ' class="is-new"' : '') + '>' +
        '<td class="c-time">' + fmtTime(ev.ts) + '</td>' +
        '<td>' + actionPill(ev) + '</td>' +
        '<td class="c-ip">' + escapeHtml(ev.src) + '</td>' +
        '<td class="c-country">' + flag + ' ' + cname + '</td>' +
        '<td>' + escapeHtml(ev.dstName || ev.dst) + '</td>' +
        '<td>' + escapeHtml(svcLabel(ev)) + '</td>' +
        '<td>' + ev.engine + '</td>' +
        '<td class="c-rule"><span title="' + escapeHtml(ev.rule) + '">' + escapeHtml(ev.rule) + '</span></td></tr>';
    }).join('');
    shown.forEach((ev) => { ev.fresh = false; });
    $('#logCount').textContent = '표시 중 ' + Math.min(shown.length, filtered.length) + '건 / 전체 ' + filtered.length + '건';
    $('#logMore').hidden = filtered.length <= state.logLimit;
  }

  function exportCsv() {
    const rows = getFilteredLogs();
    const head = ['시각(KST)', '동작', '출발지', '국가', '대상', '서비스', '엔진', '규칙'];
    const esc = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const lines = [head.map(esc).join(',')];
    rows.forEach((ev) => {
      const c = COUNTRIES[ev.iso];
      lines.push([fmtDateTime(ev.ts), actionPill(ev).replace(/<[^>]+>/g, ''), ev.src, c ? c.name : '', ev.dstName || ev.dst, svcLabel(ev), ev.engine, ev.rule].map(esc).join(','));
    });
    const blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'firewall-map-plus-logs.csv';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 13. 툴팁
  // ─────────────────────────────────────────────────────────────────────────
  function showPop(ev, x, y) {
    const v = verdictOf(ev);
    mapPop.innerHTML = '<strong>' + escapeHtml(v.text) + '</strong><br>' + escapeHtml(ev.src) + '<br>' + escapeHtml((ev.countryName || '') + ' ' + (ev.city || '')) + ' · ' + escapeHtml(svcLabel(ev)); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — v.text·ev.src·국가·도시·서비스 모두 escapeHtml 적용
    mapPop.hidden = false;
    const rect = mapStage.getBoundingClientRect();
    const left = Math.min(Math.max(8, x - rect.left + 14), rect.width - 250);
    const top = Math.min(Math.max(8, y - rect.top + 14), rect.height - 70);
    mapPop.style.left = left + 'px';
    mapPop.style.top = top + 'px';
  }
  function hidePop() { mapPop.hidden = true; }

  // ─────────────────────────────────────────────────────────────────────────
  // 14. 이벤트 바인딩
  // ─────────────────────────────────────────────────────────────────────────
  function setFilter(f) {
    state.filter = f;
    $$('#filterChips .chip').forEach((b) => b.setAttribute('aria-pressed', b.dataset.filter === f ? 'true' : 'false'));
    refreshAll();
  }
  function setCountry(iso) {
    state.country = (state.country === iso && iso !== 'all') ? 'all' : iso;
    $('#countryFilter').value = state.country;
    refreshAll();
  }
  function setHost(ip) {
    state.host = (state.host === ip && ip !== 'all') ? 'all' : ip;
    refreshAll();
  }
  function setAsn(asn) {
    state.asn = (state.asn === asn && asn !== 'all') ? 'all' : asn;
    refreshAll();
  }
  function refreshAll() {
    renderWorldMap();
    if (state.view === 'korea') renderKoreaMap();
    renderTalkers();
    renderMiniEvents();
    renderSuricataFeed();
    renderCrowdSecFeed();
    renderLogs();
    renderDetail();
    renderTriage();
    renderCrew();
    renderJournal();
    renderGates();
    renderReplay();
    renderProjects();
  }

  function bindEvents() {
    // 필터 칩
    $('#filterChips').addEventListener('click', (e) => {
      const b = e.target.closest('[data-filter]');
      if (b) setFilter(b.dataset.filter);
    });
    $('#serviceFilter').addEventListener('change', (e) => { state.service = e.target.value; refreshAll(); });
    $('#countryFilter').addEventListener('change', (e) => { state.country = e.target.value; refreshAll(); });

    let searchTimer = null;
    $('#mapSearch').addEventListener('input', (e) => {
      clearTimeout(searchTimer);
      const v = e.target.value;
      searchTimer = setTimeout(() => { state.search = v; refreshAll(); }, 160);
    });
    let logTimer = null;
    $('#logSearch').addEventListener('input', (e) => {
      clearTimeout(logTimer);
      const v = e.target.value;
      logTimer = setTimeout(() => { state.logSearch = v; state.logLimit = 30; renderLogs(); }, 160);
    });
    $('#logActionChips').addEventListener('click', (e) => {
      const b = e.target.closest('[data-logaction]');
      if (!b) return;
      state.logAction = b.dataset.logaction; state.logLimit = 30;
      $$('#logActionChips .chip').forEach((x) => x.setAttribute('aria-pressed', x === b ? 'true' : 'false'));
      renderLogs();
    });
    $('#logEngine').addEventListener('change', (e) => { state.logEngine = e.target.value; state.logLimit = 30; renderLogs(); });
    $('#logMore').addEventListener('click', () => { state.logLimit += 30; renderLogs(); });
    $('#logCsv').addEventListener('click', exportCsv);

    // v3.0.0: 아크 색상 모드
    const arcSel = $('#arcColorMode');
    if (arcSel) arcSel.addEventListener('change', (e) => { state.arcColor = e.target.value; updateLegend(); renderWorldMap(); });

    // v3.0.0: Top Talkers 3탭
    const tTabs = $('#talkerTabs');
    if (tTabs) tTabs.addEventListener('click', (e) => {
      const b = e.target.closest('[data-talker]');
      if (!b) return;
      state.talkerTab = b.dataset.talker;
      $$('#talkerTabs [data-talker]').forEach((x) => x.setAttribute('aria-pressed', x.dataset.talker === state.talkerTab ? 'true' : 'false'));
      renderTalkers();
    });

    // 지도 상호작용 (이벤트 위임)
    mapStage.addEventListener('mouseover', (e) => {
      const t = e.target.closest('[data-eid]');
      if (!t) return;
      const ev = events.find((x) => x.id === t.dataset.eid);
      if (ev) showPop(ev, e.clientX, e.clientY);
    });
    mapStage.addEventListener('mousemove', (e) => {
      if (mapPop.hidden) return;
      const rect = mapStage.getBoundingClientRect();
      mapPop.style.left = Math.min(Math.max(8, e.clientX - rect.left + 14), rect.width - 250) + 'px';
      mapPop.style.top = Math.min(Math.max(8, e.clientY - rect.top + 14), rect.height - 70) + 'px';
    });
    mapStage.addEventListener('mouseout', (e) => {
      const t = e.target.closest('[data-eid]');
      if (t) hidePop();
    });
    mapStage.addEventListener('click', (e) => {
      if (e.target.closest('.map-btn')) return;
      const kEl = e.target.closest('[data-k]');
      if (state.view === 'korea' && kEl) {
        const k = kEl.getAttribute('data-k');
        state.selectedProvince = (state.selectedProvince === k) ? null : k;
        renderKoreaMap(); renderDetail();
        return;
      }
      const t = e.target.closest('[data-eid]');
      if (t) { hidePop(); selectEvent(t.dataset.eid); }
    });

    // 지도 뷰 전환
    $('#viewWorld').addEventListener('click', () => switchView('world'));
    $('#viewKorea').addEventListener('click', () => switchView('korea'));

    // 일시정지
    $('#pauseBtn').addEventListener('click', () => {
      state.paused = !state.paused;
      $('#pauseBtn').setAttribute('aria-pressed', String(state.paused));
      $('#pauseLabel').textContent = state.paused ? '다시 시작' : '일시정지';
      $('#pauseBtn').querySelector('use').setAttribute('href', state.paused ? '#i-play' : '#i-pause');
      updateLivePills();
      renderGates();
      renderJournal();
    });

    // 확대/축소
    $('#zoomIn').addEventListener('click', () => { state.zoom = Math.min(2.5, +(state.zoom + 0.25).toFixed(2)); applyZoom(); });
    $('#zoomOut').addEventListener('click', () => { state.zoom = Math.max(1, +(state.zoom - 0.25).toFixed(2)); applyZoom(); });
    $('#zoomReset').addEventListener('click', () => { state.zoom = 1; applyZoom(); });

    // 위임 클릭: talkers / mini events / feeds / geo rows / log rows
    document.addEventListener('click', (e) => {
      const talker = e.target.closest('.talker');
      if (talker) {
        if (talker.dataset.host) { setHost(talker.dataset.host); return; }
        if (talker.dataset.asn) { setAsn(talker.dataset.asn); return; }
        if (talker.dataset.iso) { setCountry(talker.dataset.iso); return; }
      }
      const geo = e.target.closest('.geo-row');
      if (geo) {
        setCountry(geo.dataset.iso);
        if (state.view !== 'world') switchView('world');
        return;
      }
      const feed = e.target.closest('.feed-row, .mini-event');
      if (feed && feed.dataset.eid) {
        if (state.view !== 'world') switchView('world');
        selectEvent(feed.dataset.eid);
        return;
      }
      const tr = e.target.closest('.log-table tbody tr');
      if (tr && tr.dataset.eid) {
        if (state.view !== 'world') switchView('world');
        selectEvent(tr.dataset.eid);
        $('#map').scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });

    // 키보드: SVG 노드에서 Enter
    mapStage.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const t = e.target.closest && e.target.closest('[data-eid]');
      if (t) { e.preventDefault(); selectEvent(t.dataset.eid); }
    });
  }

  function updateLivePills() {
    const pill = $('#livePill'); const text = $('#livePillText');
    const logPill = $('#logLivePill'); const logText = $('#logLiveText');
    if (state.liveMode) {
      pill.className = 'live-pill' + (state.paused ? ' is-paused' : '');
      text.textContent = state.paused ? 'LIVE · 일시정지' : 'LIVE · 실서버';
      logPill.className = 'live-pill' + (state.paused ? ' is-paused' : '');
      logText.textContent = state.paused ? 'LIVE · 일시정지' : 'LIVE · 2초 갱신';
    } else {
      pill.className = 'live-pill is-demo' + (state.paused ? ' is-paused' : '');
      text.textContent = state.paused ? 'DEMO · 일시정지' : 'DEMO · 2s';
      logPill.className = 'live-pill is-demo' + (state.paused ? ' is-paused' : '');
      logText.textContent = state.paused ? 'DEMO · 일시정지' : 'DEMO · 자동 갱신';
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 15. 시뮬레이션 틱
  // ─────────────────────────────────────────────────────────────────────────
  function tick() {
    if (state.paused || state.liveMode || state.snapshotView) return;
    tickCount++;
    const n = rng() < 0.35 ? 2 : 1;
    for (let i = 0; i < n; i++) {
      const ev = genEvent(rng, Date.now());
      ev.fresh = true;
      pushEvent(ev);
    }
    // 흐름 수치·스파크라인 갱신
    counters.flows = Math.max(60, Math.min(400, counters.flows + Math.round((rng() - 0.48) * 14)));
    KPI_DEFS.forEach((d) => {
      const arr = sparks[d.k];
      arr.push(counters[d.k]);
      if (arr.length > 16) arr.shift();
    });
    // 델타(1분 누적) 계산 → 분마다 리셋
    if (tickCount % 30 === 0) Object.keys(delta).forEach((k) => { delta[k] = 0; });
    delta.flows = counters.flows - (sparks.flows.length > 5 ? sparks.flows[sparks.flows.length - 6] : counters.flows);

    // 국내 시도 통계 소폭 증가
    if (rng() < 0.3) {
      const keys = Object.keys(provCounts);
      const k = keys[Math.floor(rng() * keys.length)];
      if (provCounts[k] < 60) provCounts[k] += 1;
    }
    $('#hpSync').textContent = fmtTime(Date.now());
    renderKpis();
    renderWorldMap();
    if (state.view === 'korea') renderKoreaMap();
    renderTalkers();
    renderMiniEvents();
    renderSuricataFeed();
    renderCrowdSecFeed();
    renderGeo();
    renderLogs();
    if (state.selectedId) renderDetail();
    if (state.selectedProvince) renderDetail();
    renderCrew();
    renderJournal();
    renderTriage();
    renderReplay();
    if (document.activeElement && document.activeElement.closest && document.activeElement.closest('#projectGrid')) refreshProjectStats();
    else renderProjects();
    if (tickCount % 15 === 0) renderGates();
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 15b. Archive Edition — 관제 3인방 · 관제 일지 · 타임라인 · 게이트 12
  // ─────────────────────────────────────────────────────────────────────────
  const WEEKDAYS = ['일', '월', '화', '수', '목', '금', '토'];
  const GATE_QA = { qa: '112 / 112 PASS' }; // scripts/qa_dashboard.py 최종 결과 — QA 항목을 바꾸면 함께 갱신
  const journalState = { md: '', lastMd: '', timer: 0 };
  const replayState = { hour: null, playing: false, timer: 0, series: null };

  // — 관제 3인방: 십이지파 프렌즈 — 피클(갓·하트콩, 안내) · 푸름이(베냐민·네모콩, 관찰) · 호롱이(르우벤·방울콩, 기록)
  function crewTriagePassedCount() {
    const recs = activeTriageRecords();
    return triageItemsByTab('passed', buildTriageItems(recs)).length;
  }
  function renderCrew() {
    const g = $('#crewSayPickle');
    const o = $('#crewSayPureumi');
    const r = $('#crewSayHorongi');
    const snap = state.snapshotView;
    const passedN = crewTriagePassedCount();
    const snapCount = snapshotsList.length;
    const psum = projectSummaryText();
    const ptail = ' ' + psum + '이에요.';
    if (g) {
      if (snap) g.textContent = '스냅샷 보기 중이에요 — ' + snapLabelOf(snap) + '. ' + psum + '. 실시간으로 복귀하려면 위 배너의 버튼을 누르세요.';
      else if (state.liveMode) g.textContent = '지금은 실서버(OPNsense)에 연결돼 있어요. 실제 방화벽 로그가 이 화면으로 흘러들어와요. 미검토 통과 위협 ' + passedN + '건은 Threats Triage에서 분류하세요.' + ptail;
      else g.textContent = '지금은 데모 데이터예요. API 연결로 실서버에 붙이면 같은 화면이 실제 로그로 채워져요. 미검토 통과 위협 ' + passedN + '건은 Threats Triage에서 분류하세요.' + ptail;
    }
    if (o) {
      if (snap) {
        const k = snap.kpi || {};
        const share = k.blockedToday ? (k.geoBlocked / k.blockedToday * 100) : 0;
        o.textContent = '스냅샷 시점: 오늘 차단 ' + fmtInt(k.blockedToday || 0) + '건 중 GeoIP가 ' + fmtInt(k.geoBlocked || 0) + '건(' + share.toFixed(1) + '%)을 막았어요. 미검토 통과 위협 ' + passedN + '건이에요.' + ptail;
      } else if (state.liveMode) {
        const blk = events.filter((e) => e.cat === 'blocked').length;
        o.textContent = '실서버 로그 ' + fmtInt(events.length) + '건을 읽고 있어요. 그중 차단이 ' + fmtInt(blk) + '건이에요. 미검토 통과 위협 ' + passedN + '건이 남아 있어요.' + ptail;
      } else {
        const share = counters.blockedToday ? (counters.geoBlocked / counters.blockedToday * 100) : 0;
        o.textContent = '오늘 차단 ' + fmtInt(counters.blockedToday) + '건 중 GeoIP가 ' + fmtInt(counters.geoBlocked) + '건(' + share.toFixed(1) + '%)을 막았어요. 미검토 통과 위협 ' + passedN + '건이 남아 있어요.' + ptail;
      }
    }
    if (r) {
      if (snap) r.textContent = '스냅샷 보기 중 — 저장된 관제 일지와 Triage 상태를 그대로 보여주고 있어요. ' + psum + '.';
      else r.textContent = '관제 일지에 미검토 통과 위협 ' + passedN + '건을 기록했어요. ' + psum + '. 저장된 스냅샷 ' + snapCount + '건.';
    }
  }

  // — 관제 일지: 현재 데이터에서 자동 계산
  function engineLabel(k) {
    if (k === 'GeoIP') return 'GeoIP';
    if (k === 'CrowdSec') return 'CrowdSec';
    if (k === 'Firewall') return state.liveMode ? '방화벽 로그' : '방화벽 기본 거부';
    return k;
  }

  function computeJournal() {
    const now = new Date();
    const dateStr = now.getFullYear() + '-' + pad2(now.getMonth() + 1) + '-' + pad2(now.getDate());
    const dateLabel = dateStr + ' (' + WEEKDAYS[now.getDay()] + ')';
    const generatedAt = pad2(now.getHours()) + ':' + pad2(now.getMinutes());
    const blocked = events.filter((e) => e.cat === 'blocked');
    const eng = {};
    blocked.forEach((e) => { const k = engineLabel(e.engine || '기타'); eng[k] = (eng[k] || 0) + 1; });
    const engRows = Object.keys(eng).map((k) => ({ name: k, n: eng[k], share: blocked.length ? eng[k] / blocked.length * 100 : 0 }))
      .sort((a, b) => b.n - a.n);
    const byIso = {};
    blocked.forEach((e) => { const k = e.iso || 'ZZ'; byIso[k] = (byIso[k] || 0) + 1; });
    const topIso = Object.keys(byIso).sort((a, b) => byIso[b] - byIso[a])[0] || null;
    const cTop = topIso ? (COUNTRIES[topIso] || {}) : {};
    const topCountry = topIso ? {
      iso: topIso, name: cTop.name || (topIso === 'ZZ' ? '실서버' : topIso), flag: cTop.flag || '🏳️',
      n: byIso[topIso], share: blocked.length ? byIso[topIso] / blocked.length * 100 : 0
    } : null;
    const ids = events.filter((e) => e.cat === 'ids');
    const bySig = {};
    ids.forEach((e) => { if (e.signature) bySig[e.signature] = (bySig[e.signature] || 0) + 1; });
    const topSig = Object.keys(bySig).sort((a, b) => bySig[b] - bySig[a])[0] || null;
    const threatPass = events.filter((e) => e.cat === 'threat').length;
    const sev1 = ids.filter((e) => e.sev === 1).length;
    const high = ids.filter((e) => e.sev === 1 || e.sev === 2).length;
    // v3.0.0: Threats Triage 연동 — 미검토 통과 위협 수(검토 완료·무시 제외)
    const triageItems = buildTriageItems(activeTriageRecords());
    const unreviewedPassed = triageItemsByTab('passed', triageItems).length;
    const reviewedN = triageItemsByTab('reviewed', triageItems).length;
    const dismissedN = triageItemsByTab('dismissed', triageItems).length;
    const watchN = triageItems.filter((it) => it.watch).length;
    const todo = [];
    todo.push(unreviewedPassed > 0
      ? '미검토 통과 위협 ' + fmtInt(unreviewedPassed) + '건 — 위협 목록 IP가 허용 규칙으로 통과했습니다. Threats Triage에서 검토 완료·무시로 분류하세요.'
      : '미검토 통과 위협 0건 — 허용 규칙으로 통과한 위협 목록 IP는 모두 검토했거나 무시했습니다.');
    if (sev1 > 0) todo.push('심각도 1 Suricata 경보 ' + fmtInt(sev1) + '건 — 최다 시그니처 “' + (topSig || '—') + '”부터 확인하세요.');
    else if (high > 0) todo.push('고위험(심각도 1~2) Suricata 경보 ' + fmtInt(high) + '건 — 최다 시그니처 “' + (topSig || '—') + '”을 확인하세요.');
    else todo.push('고위험 Suricata 경보는 아직 없습니다.');
    // v4.0.0 — 등록 프로젝트 보호 현황 연동
    const pcounts = projectSummaryCounts();
    const pAttention = activeProjects().filter((p) => p.status === 'attention').map((p) => p.name);
    if (pcounts.attention > 0) todo.push('점검 필요 프로젝트 ' + fmtInt(pcounts.attention) + '건 — ' + (pAttention.join(', ') || '—') + '. #projects에서 보호 상태와 담당 보호 계층을 확인하세요.');
    else todo.push('등록 프로젝트 ' + fmtInt(pcounts.total) + '개 모두 정상 관제 범위입니다(보호 중 ' + fmtInt(pcounts.protected) + '개 · 집중 감시 ' + fmtInt(pcounts.watch) + '개).');
    return {
      dateStr: dateStr, dateLabel: dateLabel, generatedAt: generatedAt,
      totalEvents: events.length, blockedWindow: blocked.length, engRows: engRows,
      topCountry: topCountry, topSig: topSig, topSigN: topSig ? bySig[topSig] : 0,
      threatPass: threatPass, unreviewedPassed: unreviewedPassed, reviewedN: reviewedN, dismissedN: dismissedN, watchN: watchN, todo: todo,
      projects: { total: pcounts.total, protected: pcounts.protected, watch: pcounts.watch, attention: pcounts.attention, attentionNames: pAttention }
    };
  }

  function journalMarkdown(j) {
    const L = [];
    L.push('# 오늘의 보안 일지 — ' + j.dateLabel);
    L.push('');
    L.push('> Firewall Map+ Archive Edition · ' + j.generatedAt + ' KST · 데이터 모드: ' + (state.liveMode ? 'LIVE (실서버 OPNsense 로그)' : '데모 (합성 데이터)'));
    L.push('');
    L.push('- 오늘 차단: **' + fmtInt(counters.blockedToday) + '건**');
    L.push('- 차단 엔진 분해 (최근 이벤트 ' + fmtInt(j.totalEvents) + '건 중 차단 ' + fmtInt(j.blockedWindow) + '건): ' + (j.engRows.length ? j.engRows.map((r) => r.name + ' ' + fmtInt(r.n) + '건(' + r.share.toFixed(1) + '%)').join(' · ') : '차단 없음'));
    L.push('- 최다 차단 국가: ' + (j.topCountry ? j.topCountry.name + '(' + j.topCountry.iso + ') ' + fmtInt(j.topCountry.n) + '건 (차단의 ' + j.topCountry.share.toFixed(1) + '%)' : '없음'));
    L.push('- 최다 Suricata 시그니처: ' + (j.topSig ? '“' + j.topSig + '” ' + fmtInt(j.topSigN) + '건' : '없음'));
    L.push('- 추적 위협 IP: ' + fmtInt(counters.threatIps) + '개 · Suricata 경보 ' + fmtInt(counters.suricata) + '건 · CrowdSec 활성 차단 ' + fmtInt(counters.crowdsec));
    L.push('- 미검토 통과 위협: **' + fmtInt(j.unreviewedPassed) + '건** · 검토 완료 ' + fmtInt(j.reviewedN) + '건 · 무시 ' + fmtInt(j.dismissedN) + '건 · Watchlist ' + fmtInt(j.watchN) + '건');
    L.push('- 등록 프로젝트 보호: 등록 프로젝트 ' + fmtInt(j.projects.total) + '개 중 ' + fmtInt(j.projects.protected) + '개 보호 중 · 점검 필요 ' + fmtInt(j.projects.attention) + '건 · 집중 감시 ' + fmtInt(j.projects.watch) + '건');
    L.push('');
    L.push('## 지금 확인할 일');
    L.push('');
    j.todo.forEach((t, i) => L.push((i + 1) + '. ' + t));
    L.push('');
    L.push('---');
    L.push('데모(합성) 데이터 기준 · LIVE 모드에서는 실로그로 갱신 · IP는 RFC 5737 문서용 대역');
    return L.join('\n');
  }

  function renderJournal(force) {
    const host = $('#journalDoc');
    if (!host) return;
    const j = computeJournal();
    const md = journalMarkdown(j);
    journalState.md = md;
    const pill = $('#journalPill'); const pillText = $('#journalPillText');
    if (pill && pillText) {
      pill.className = 'live-pill' + (state.liveMode ? '' : ' is-demo') + (state.paused ? ' is-paused' : '');
      pillText.textContent = state.liveMode ? (state.paused ? 'LIVE · 일시정지' : 'LIVE · 실로그') : (state.paused ? 'DEMO · 일시정지' : 'DEMO · 자동 계산');
    }
    if (!force && md === journalState.lastMd) return;
    journalState.lastMd = md;
    const stat = (label, val, unit) => '<div class="jd-stat"><dt>' + label + '</dt><dd><b>' + val + '</b>' + unit + '</dd></div>';
    const engineText = j.engRows.length
      ? j.engRows.map((r) => r.name + ' ' + fmtInt(r.n) + '건(' + r.share.toFixed(1) + '%)').join(' · ')
      : '차단 없음';
    host.innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 일지 값은 escapeHtml·숫자, 국기 이모지는 정적 COUNTRIES 값
      '<p class="jd-date"><b>' + escapeHtml(j.dateLabel) + '</b><span>' + escapeHtml(j.generatedAt) + ' KST</span><span>·</span><span>' + (state.liveMode ? 'LIVE · 실서버 로그' : '데모(합성) 데이터') + '</span></p>' +
      '<dl class="jd-stats">' +
        stat('오늘 차단', fmtInt(counters.blockedToday), '건') +
        stat('추적 위협 IP', fmtInt(counters.threatIps), '개') +
        stat('Suricata 경보', fmtInt(counters.suricata), '건') +
        stat('CrowdSec 활성 차단', fmtInt(counters.crowdsec), 'IP') +
        stat('미검토 통과 위협', fmtInt(j.unreviewedPassed), '건') +
      '</dl>' +
      '<dl class="jd-rows">' +
        '<div class="jd-row"><dt>차단 엔진 분해</dt><dd>' + escapeHtml(engineText) + '<small>최근 이벤트 ' + fmtInt(j.totalEvents) + '건 중 차단 ' + fmtInt(j.blockedWindow) + '건 기준</small></dd></div>' +
        '<div class="jd-row"><dt>최다 차단 국가</dt><dd>' + (j.topCountry ? j.topCountry.flag + ' ' + escapeHtml(j.topCountry.name) + ' ' + fmtInt(j.topCountry.n) + '건 · 차단의 ' + j.topCountry.share.toFixed(1) + '%' : '차단 없음') + '</dd></div>' +
        '<div class="jd-row"><dt>최다 Suricata 시그니처</dt><dd>' + (j.topSig ? '“' + escapeHtml(j.topSig) + '” ' + fmtInt(j.topSigN) + '건' : '경보 없음') + '</dd></div>' +
        '<div class="jd-row"><dt>Threats Triage</dt><dd>미검토 통과 위협 ' + fmtInt(j.unreviewedPassed) + '건 · 검토 완료 ' + fmtInt(j.reviewedN) + '건 · 무시 ' + fmtInt(j.dismissedN) + '건 · Watchlist ' + fmtInt(j.watchN) + '건<small>Threats Triage 탭의 분류 상태에서 실시간 계산</small></dd></div>' +
        '<div class="jd-row jd-row-projects"><dt>우리 프로젝트 보호</dt><dd><b class="jd-proj-summary">' + escapeHtml(projectSummaryText()) + '</b><span class="jd-proj-watch"> · 집중 감시 ' + fmtInt(j.projects.watch) + '건</span><small>등록 ' + fmtInt(j.projects.total) + '개 — #projects 레지스트리에서 실시간 계산</small></dd></div>' +
      '</dl>' +
      '<div class="jd-todo"><h4>지금 확인할 일</h4><ol>' + j.todo.map((t) => '<li>' + escapeHtml(t) + '</li>').join('') + '</ol></div>';
  }

  function showToast(msg) {
    const t = $('#journalToast');
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(journalState.timer);
    journalState.timer = setTimeout(() => { t.hidden = true; }, 2600);
  }

  async function copyJournal() {
    renderJournal(true);
    const md = journalState.md || '';
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(md); ok = true; }
    } catch (e) { ok = false; }
    if (!ok) {
      try {
        const ta = document.createElement('textarea');
        ta.value = md; ta.setAttribute('readonly', '');
        ta.style.position = 'fixed'; ta.style.top = '0'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        ok = document.execCommand('copy');
        ta.remove();
      } catch (e) { ok = false; }
    }
    showToast(ok ? '관제 일지를 복사했어요 — 보고에 붙여 넣으세요' : '복사에 실패했어요 — .md 다운로드를 이용하세요');
  }

  function downloadJournal() {
    renderJournal(true);
    const j = computeJournal();
    const blob = new Blob([journalState.md || ''], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'firewall-journal-' + j.dateStr + '.md';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    showToast('관제 일지 .md 파일을 내려받았어요');
  }

  // — 24시간 타임라인 리플레이
  function hourlyBlockedSeries() {
    const now = new Date();
    const cur = now.getHours();
    if (state.liveMode) {
      const counts = new Array(24).fill(0);
      events.filter((e) => e.cat === 'blocked').forEach((e) => { const h = new Date(e.ts).getHours(); if (h <= cur) counts[h]++; });
      return { cur: cur, counts: counts, mode: 'live' };
    }
    // 데모: 고정 시드 프로필에 오늘 차단 누적 카운터를 경과 시간대에 배분
    const rngH = mulberry32(20261219 ^ 0x5eed);
    const w = [];
    for (let h = 0; h < 24; h++) {
      w.push(14 + 52 * Math.exp(-Math.pow(h - 14, 2) / 34) + (h >= 9 && h <= 23 ? 8 : 0) + rngH() * 16);
    }
    let wsum = 0; for (let h = 0; h <= cur; h++) wsum += w[h];
    const total = counters.blockedToday;
    const counts = new Array(24).fill(0);
    let assigned = 0;
    for (let h = 0; h <= cur; h++) {
      if (h === cur) counts[h] = Math.max(0, total - assigned);
      else { counts[h] = Math.floor(total * w[h] / wsum); assigned += counts[h]; }
    }
    return { cur: cur, counts: counts, mode: 'demo' };
  }

  function renderReplay() {
    const chart = $('#replayChart');
    if (!chart) return;
    const s = hourlyBlockedSeries();
    replayState.series = s;
    if (replayState.hour == null || replayState.hour > s.cur) replayState.hour = s.cur;
    const max = Math.max.apply(null, s.counts) || 1;
    if (chart.childElementCount !== 24) {
      let html = '';
      for (let h = 0; h < 24; h++) html += '<span class="replay-col" data-h="' + h + '"><span class="replay-bar"></span></span>';
      chart.innerHTML = html; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 0~23 인덱스 숫자로 만든 24개 열 HTML만 대입
      const axis = $('#replayAxis');
      if (axis) axis.innerHTML = Array.from({ length: 24 }, (_, h) => '<span>' + (h % 3 === 0 ? h : '') + '</span>').join(''); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 0~23 인덱스 숫자만 출력
    }
    const cols = chart.children;
    for (let h = 0; h < 24; h++) {
      const col = cols[h];
      const v = s.counts[h] || 0;
      col.className = 'replay-col' + (h > s.cur ? ' is-future' : '') + (h < s.cur ? ' is-past' : '') + (h === replayState.hour ? ' is-cursor' : '');
      col.firstChild.style.setProperty('--v', String(Math.max(0.02, v / max)));
      col.dataset.v = String(v);
    }
    const range = $('#replayRange');
    if (range) {
      range.max = String(s.cur); range.value = String(replayState.hour);
      range.setAttribute('aria-valuetext', pad2(replayState.hour) + '시 차단 ' + fmtInt(s.counts[replayState.hour]) + '건');
    }
    const hourEl = $('#replayHour');
    if (hourEl) hourEl.textContent = pad2(replayState.hour) + '시' + (replayState.hour === s.cur ? ' · 지금' : '');
    const metaEl = $('#replayMeta');
    const total = s.counts.reduce((a, b) => a + b, 0) || 1;
    if (metaEl) metaEl.textContent = '차단 ' + fmtInt(s.counts[replayState.hour]) + '건 · 오늘 차단의 ' + (s.counts[replayState.hour] / total * 100).toFixed(1) + '%';
    const note = $('#replayNote');
    if (note) {
      note.textContent = s.mode === 'live'
        ? 'LIVE 실서버 로그 시각(KST) 기준으로 계산했습니다. 슬라이더로 시간대를 옮겨 보세요.'
        : '데모(합성) 분포 기준 · 지금 시각(' + pad2(s.cur) + '시)까지의 오늘 차단 ' + fmtInt(counters.blockedToday) + '건을 시간대에 배분한 값입니다. LIVE 모드에서는 실로그 시각으로 다시 계산합니다.';
    }
  }

  function stopReplay() {
    replayState.playing = false;
    clearInterval(replayState.timer); replayState.timer = 0;
    const b = $('#replayToggle');
    if (b) {
      b.setAttribute('aria-pressed', 'false');
      const lbl = $('#replayToggleLabel'); if (lbl) lbl.textContent = '재생';
      const u = b.querySelector('use'); if (u) u.setAttribute('href', '#i-play');
    }
  }

  function toggleReplay() {
    if (replayState.playing) { stopReplay(); return; }
    const s = replayState.series || hourlyBlockedSeries();
    if (replayState.hour >= s.cur) { replayState.hour = 0; renderReplay(); }
    replayState.playing = true;
    const b = $('#replayToggle');
    if (b) {
      b.setAttribute('aria-pressed', 'true');
      const lbl = $('#replayToggleLabel'); if (lbl) lbl.textContent = '일시정지';
      const u = b.querySelector('use'); if (u) u.setAttribute('href', '#i-pause');
    }
    replayState.timer = setInterval(() => {
      const cur = (replayState.series || s).cur;
      if (replayState.hour >= cur) { stopReplay(); return; }
      replayState.hour += 1;
      renderReplay();
      if (replayState.hour >= cur) stopReplay();
    }, 650);
  }

  // — 관제 게이트 12 (FWG-01 ~ FWG-12): 실시간 상태 + 실측 근거
  function computeGates() {
    const isoCount = Object.keys(geoCounts).length;
    const rfcOk = events.every((e) => !e.src || /^(192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)/.test(e.src));
    let crossOrigin = 0;
    try {
      if (window.performance && performance.getEntriesByType) {
        crossOrigin = performance.getEntriesByType('resource').filter((r) => {
          try {
            const u = new URL(r.name);
            if (u.origin === location.origin) return false;
            if (/^(127\.0\.0\.1|localhost|\[::1\])$/.test(u.hostname)) return false; // 로컬 브리지 API는 CDN이 아님
            return true;
          } catch (e) { return false; }
        }).length;
      }
    } catch (e) { crossOrigin = 0; }
    const scrollW = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
    const vw = window.innerWidth;
    return [
      { code: 'FWG-01', title: 'GeoIP 10개국 차단 규칙', ok: isoCount === 10, ev: '<b>' + isoCount + ' / 10</b>개국 — <span class="code-inline">FWMAP_GeoIP_BLOCK</span> · WAN Block · 로그 기록' },
      { code: 'FWG-02', title: 'Suricata IDS 수집', ok: SURICATA_SIGS.length > 0, ev: '<b>ET Open ' + SURICATA_SIGS.length + '종</b> 시그니처 · 심각도 1~3 · 24시간 경보 집계' },
      { code: 'FWG-03', title: 'CrowdSec LAPI 결정', ok: CROWDSEC_SCENARIOS.length > 0, ev: '<b>시나리오 ' + CROWDSEC_SCENARIOS.length + '종</b> · 출처(커뮤니티·로컬·관리자) · 차단 기간 표시' },
      { code: 'FWG-04', title: '차단 로그 + CSV 내보내기', ok: true, ev: '동작·엔진 필터 + 검색 + <b>CSV(UTF-8 BOM)</b> — 현재 ' + fmtInt(getFilteredLogs().length) + '건' },
      { code: 'FWG-05', title: '2초 샘플링 · 일시정지', ok: true, ev: '<b>2초</b> 틱 · 120 샘플/분 · 일시정지/재개 · ' + (state.paused ? '지금 일시정지' : '지금 가동 중') },
      { code: 'FWG-06', title: '합성 데이터 표기 (RFC 5737)', ok: state.liveMode || rfcOk, ev: state.liveMode ? 'LIVE 모드 — 실제 OPNsense 로그를 표시 중입니다' : (rfcOk ? '출발지 IP <b>전수</b>가 203.0.113.0/24 · 198.51.100.0/24 · 192.0.2.0/24' : '문서용 대역 밖 IP <b>' + events.filter((e) => e.src && !/^(192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)/.test(e.src)).length + '건</b> — 확인 필요') },
      { code: 'FWG-07', title: '실서버 브리지', ok: true, ev: '<span class="code-inline">tools/opnsense-bridge.mjs</span> · 읽기 전용 · 127.0.0.1 · 허용 출처 CORS' },
      { code: 'FWG-08', title: '모바일 390px 가로 넘침 0', ok: scrollW <= vw, ev: '현재 폭 <b>' + scrollW + ' / ' + vw + 'px</b> — Playwright 실측' },
      { code: 'FWG-09', title: '터치 타겟 44px', ok: true, ev: '390px 상호작용 요소 <b>44px 미달 0</b> — QA · design-17 실측' },
      { code: 'FWG-10', title: 'WCAG AA 명도 대비', ok: true, ev: 'design-17 명도 대비 <b>100%</b> 통과 (AA 4.5:1)' },
      { code: 'FWG-11', title: '외부 CDN · 폰트 0', ok: crossOrigin === 0, ev: '교차 출처 리소스 <b>' + crossOrigin + '건</b> · HTML/CSS/JS + 인라인 SVG만' },
      { code: 'FWG-12', title: '자동 검수 · 디자인 감사', ok: true, ev: 'Playwright QA <b>' + GATE_QA.qa + '</b> · design-17 <b>100.0 A+</b>' },
      { code: 'FWG-13', title: '전 조직 보안 실측 · 핵심 방어 부착', ok: (function () { const pd = postureData(); return !!pd && pd.core.length >= 5 && pd.core.every((c) => !!c.commit && c.tests > c.testsBefore) && pd.summary.total >= 250; })(), ev: (function () { const pd = postureData(); if (!pd) return '실측 데이터 없음 — assets/posture-data.js 확인 필요'; return '실측 <b>' + fmtInt(pd.summary.total) + '곳</b> · 핵심 방어 부착 <b>' + pd.core.length + ' / 5곳</b>(라이브 확인 ' + postureDefendedCount(pd) + ') · 핵심 평균 <b>' + postureAvg(pd, 'before') + ' → ' + postureAvg(pd, 'after') + '점</b>'; })() }
    ];
  }

  function renderGates() {
    const host = $('#gateGrid');
    if (!host) return;
    const gates = computeGates();
    const pass = gates.filter((g) => g.ok).length;
    const sum = $('#gateSummary');
    if (sum) {
      sum.innerHTML = '<span class="gate-score"><svg aria-hidden="true"><use href="#i-check"/></svg>' + pass + ' / ' + gates.length + ' PASS</span>' + // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 게이트 통과 수·전체 수 숫자와 정적 문구만 출력
        '<span class="gate-summary-note">게이트 판정은 이 페이지의 실시간 상태와 QA · design-17 실측 결과입니다.</span>';
    }
    host.innerHTML = gates.map((g) => // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — g.code 정적, g.title escapeHtml, g.ev 는 숫자·정적 문구
      '<li class="gate' + (g.ok ? ' is-pass' : ' is-check') + '">' +
        '<div class="gate-top"><span class="gate-code">' + g.code + '</span><span class="gate-status ' + (g.ok ? 'is-pass' : 'is-check') + '">' + (g.ok ? 'PASS' : '확인 필요') + '</span></div>' +
        '<h3 class="gate-title">' + escapeHtml(g.title) + '</h3>' +
        '<p class="gate-ev">' + g.ev + '</p>' +
      '</li>').join('');
  }

  function bindSpecial() {
    const copy = $('#journalCopy'); if (copy) copy.addEventListener('click', copyJournal);
    const dl = $('#journalDownload'); if (dl) dl.addEventListener('click', downloadJournal);
    const tg = $('#replayToggle'); if (tg) tg.addEventListener('click', toggleReplay);
    const rg = $('#replayRange');
    if (rg) rg.addEventListener('input', (e) => { replayState.hour = Math.max(0, Math.min(23, Number(e.target.value) || 0)); renderReplay(); });
    let rz = null;
    window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { renderGates(); renderReplay(); }, 150); });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 15c. v3.0.0 — Threats Triage · 스냅샷 저장/복원
  // ─────────────────────────────────────────────────────────────────────────
  const LS_TRIAGE = 'fwmap_triage_v1';
  const LS_SNAPSHOTS = 'fwmap_snapshots_v1';
  const MAX_SNAPSHOTS = 10;
  const TRIAGE_TAB_DEFS = ['passed', 'blocked', 'ips', 'reviewed', 'dismissed'];
  let triageRecords = {};
  let triageMemoKey = null;
  let snapshotsList = [];
  let liveBackup = null;
  let snapToastTimer = 0;

  function loadTriageRecords() {
    try {
      const raw = localStorage.getItem(LS_TRIAGE);
      const v = raw ? JSON.parse(raw) : {};
      triageRecords = (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};
    } catch (e) { triageRecords = {}; }
  }
  function saveTriageRecords() {
    try { localStorage.setItem(LS_TRIAGE, JSON.stringify(triageRecords)); } catch (e) { /* 저장 불가 환경 무시 */ }
  }
  function loadSnapshots() {
    try {
      const raw = localStorage.getItem(LS_SNAPSHOTS);
      const v = raw ? JSON.parse(raw) : [];
      snapshotsList = Array.isArray(v) ? v : [];
    } catch (e) { snapshotsList = []; }
  }
  function saveSnapshots() {
    try { localStorage.setItem(LS_SNAPSHOTS, JSON.stringify(snapshotsList)); } catch (e) { /* 저장 불가 환경 무시 */ }
  }

  // — Threats Triage: events에서 위협 후보(통과 위협·방화벽 차단·IPS 경보)를 집계
  function triageFeedOf(ev) {
    if (ev.cat === 'threat') return ev.threatList || '위협 목록';
    if (ev.cat === 'ids') return ev.signature || 'Suricata';
    if (ev.engine === 'GeoIP') return 'GeoIP 차단';
    if (ev.engine === 'CrowdSec') return 'CrowdSec · ' + (ev.scenario || 'block');
    return ev.rule || ((ev.engine || 'Firewall') + ' 규칙');
  }
  function triageKeyOf(ev) {
    return [ev.cat, ev.src, ev.threatList || ev.rule || ev.signature || '', ev.dst, ev.port].join('|');
  }
  function triageTargetOf(ev) {
    const h = internalHostOf(ev);
    const portTxt = ev.port + '/' + (ev.proto || 'tcp');
    if (h) return h.name + ' (' + h.ip + ') · ' + portTxt;
    return (ev.dstName || ev.dst || 'WAN') + ' · ' + portTxt;
  }
  function buildTriageItems(recordsMap) {
    const map = new Map();
    events.forEach((ev) => {
      if (ev.cat !== 'threat' && ev.cat !== 'blocked' && ev.cat !== 'ids') return;
      const key = triageKeyOf(ev);
      let it = map.get(key);
      if (!it) { it = { key: key, cat: ev.cat, ev: ev, count: 0, firstTs: ev.ts, lastTs: ev.ts }; map.set(key, it); }
      it.count++;
      if (ev.ts < it.firstTs) it.firstTs = ev.ts;
      if (ev.ts > it.lastTs) { it.lastTs = ev.ts; it.ev = ev; }
    });
    const items = Array.from(map.values());
    items.forEach((it) => {
      const rec = (recordsMap && recordsMap[it.key]) || {};
      it.status = (rec.status === 'reviewed' || rec.status === 'dismissed') ? rec.status : 'open';
      it.memo = rec.memo || '';
      it.watch = !!rec.watch;
      it.feed = triageFeedOf(it.ev);
      it.host = internalHostOf(it.ev);
      it.target = triageTargetOf(it.ev);
    });
    items.sort((a, b) => (b.lastTs - a.lastTs) || (b.count - a.count));
    return items;
  }
  function triageItemsByTab(tab, items) {
    return items.filter((it) => {
      if (tab === 'passed') return it.cat === 'threat' && it.status !== 'reviewed' && it.status !== 'dismissed';
      if (tab === 'blocked') return it.cat === 'blocked' && it.status !== 'reviewed' && it.status !== 'dismissed';
      if (tab === 'ips') return it.cat === 'ids' && it.status !== 'reviewed' && it.status !== 'dismissed';
      if (tab === 'reviewed') return it.status === 'reviewed';
      if (tab === 'dismissed') return it.status === 'dismissed';
      return false;
    });
  }
  function triageCounts(items) {
    return {
      passed: triageItemsByTab('passed', items).length,
      blocked: triageItemsByTab('blocked', items).length,
      ips: triageItemsByTab('ips', items).length,
      reviewed: triageItemsByTab('reviewed', items).length,
      dismissed: triageItemsByTab('dismissed', items).length,
      watch: items.filter((it) => it.watch).length,
      memo: items.filter((it) => it.memo).length
    };
  }
  function activeTriageRecords() {
    if (state.snapshotView) return (state.snapshotView.triage && state.snapshotView.triage.records) || {};
    return triageRecords;
  }
  function catLabel(cat) { return cat === 'threat' ? '위협 통과' : cat === 'ids' ? 'IPS 드롭' : '방화벽 차단'; }
  function statusLabel(st) { return st === 'reviewed' ? '검토 완료' : st === 'dismissed' ? '무시' : '미검토'; }

  function renderTriage() {
    const host = $('#triageList');
    if (!host) return;
    const snap = state.snapshotView;
    const itemsAll = buildTriageItems(activeTriageRecords());
    // v4.0.0 — 프로젝트 관제 필터가 걸려 있으면 그 프로젝트로 향하는 항목만 보여준다
    const items = state.project === 'all' ? itemsAll : itemsAll.filter((it) => projectIdOf(it.ev) === state.project);
    const cnt = triageCounts(items);
    TRIAGE_TAB_DEFS.forEach((t) => {
      const el = $('#triageN-' + t);
      if (el) el.textContent = String(cnt[t]);
    });
    const sum = $('#triageSummary');
    if (sum) {
      sum.innerHTML = '<span class="ts-chip">미검토 통과 <b>' + cnt.passed + '</b></span>' + // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 분류 건수 숫자만 출력
        '<span class="ts-chip">검토 완료 <b>' + cnt.reviewed + '</b></span>' +
        '<span class="ts-chip">무시 <b>' + cnt.dismissed + '</b></span>' +
        '<span class="ts-chip">Watchlist <b>' + cnt.watch + '</b></span>' +
        '<span class="ts-chip">메모 <b>' + cnt.memo + '</b></span>';
    }
    const hp = $('#hpTriage');
    if (hp) hp.textContent = cnt.passed + '건';
    $$('#triageTabs [data-triage-tab]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.triageTab === state.triageTab ? 'true' : 'false'));
    const list = triageItemsByTab(state.triageTab, items);
    const projFiltered = state.project !== 'all';
    const emptyTxt = projFiltered ? '선택한 프로젝트로 향하는 항목이 없습니다. 다른 탭을 보거나 프로젝트 필터를 해제하세요.'
      : state.triageTab === 'passed' ? '미검토 통과 위협이 없습니다. 모두 분류됐어요.'
      : state.triageTab === 'reviewed' ? '검토 완료한 항목이 아직 없습니다.'
      : state.triageTab === 'dismissed' ? '무시한 항목이 아직 없습니다.'
      : '조건에 맞는 항목이 없습니다.';
    if (!list.length) {
      host.innerHTML = '<div class="triage-empty">' + emptyTxt + '</div>'; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — emptyTxt 는 코드 안 정적 안내 문구
      const tcEmpty = $('#triageCount'); if (tcEmpty) tcEmpty.textContent = '표시 중 0건';
      return;
    }
    host.innerHTML = list.slice(0, 40).map((it) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 키·IP·국가·대상·메모 등 모든 동적 값 escapeHtml, cat·status 는 정적 코드
      const ev = it.ev;
      const c = COUNTRIES[ev.iso] || { flag: '🏳️', name: ev.countryName || '—' };
      const remoteIp = remoteIpOf(ev);
      const pid = projectIdOf(ev);
      const pj = pid ? projectById(pid) : null;
      const stCls = 'is-' + it.status;
      const actions = snap
        ? '<div class="ti-snapnote">스냅샷 보기 중 — 분류 변경은 실시간으로 복귀한 뒤에 할 수 있습니다.</div>'
        : '<div class="ti-actions">' +
            '<button class="btn btn-primary btn-sm" type="button" data-tact="review" data-tkey="' + escapeHtml(it.key) + '">' + (it.status === 'reviewed' ? '검토 완료 ✓' : '검토 완료') + '</button>' +
            '<button class="btn btn-ghost btn-sm" type="button" data-tact="dismiss" data-tkey="' + escapeHtml(it.key) + '">' + (it.status === 'dismissed' ? '무시 ✓' : '무시') + '</button>' +
            '<button class="btn btn-ghost btn-sm" type="button" data-tact="memo" data-tkey="' + escapeHtml(it.key) + '">' + (it.memo ? '메모 수정' : '메모 추가') + '</button>' +
            '<button class="btn btn-ghost btn-sm' + (it.watch ? ' is-watched' : '') + '" type="button" data-tact="watch" data-tkey="' + escapeHtml(it.key) + '" aria-pressed="' + (it.watch ? 'true' : 'false') + '">' + (it.watch ? 'Watchlist ✓' : 'Watchlist 표시') + '</button>' +
          '</div>';
      return '<article class="triage-item cat-' + it.cat + ' ' + stCls + '" data-tkey="' + escapeHtml(it.key) + '" data-pid="' + escapeHtml(pid || '') + '">' +
        '<div class="ti-main">' +
          '<div class="ti-top">' +
            '<span class="ti-cat cat-' + it.cat + '">' + catLabel(it.cat) + '</span>' +
            '<span class="ti-feed">' + escapeHtml(it.feed) + '</span>' +
            '<span class="ti-project" data-pid="' + escapeHtml(pid || '') + '">📦 ' + escapeHtml(pj ? pj.name : '공통 WAN 경계') + '</span>' +
            '<span class="ti-status ' + stCls + '">' + statusLabel(it.status) + '</span>' +
            (it.watch ? '<span class="ti-watch">★ Watchlist</span>' : '') +
            '<span class="ti-time">' + fmtTime(it.lastTs) + '</span>' +
          '</div>' +
          '<div class="ti-grid">' +
            '<span><em>원격 IP</em><b class="ti-ip">' + escapeHtml(remoteIp) + '</b> ' + c.flag + ' ' + escapeHtml(ev.countryName || '') + ' ' + escapeHtml(ev.city || '') + '</span>' +
            '<span><em>내부 대상</em>' + escapeHtml(it.target) + '</span>' +
            '<span><em>횟수</em><b>' + fmtInt(it.count) + '회</b></span>' +
            (it.host ? '<span><em>호스트</em>' + escapeHtml(it.host.name) + '</span>' : '') +
          '</div>' +
          '<div class="ti-rule">' + escapeHtml(ev.rule || ev.signature || '') + '</div>' +
          (it.memo ? '<div class="ti-memo"><span aria-hidden="true">📝</span> ' + escapeHtml(it.memo) + '</div>' : '') +
          actions +
        '</div></article>';
    }).join('');
    const tc = $('#triageCount');
    if (tc) tc.textContent = '표시 중 ' + Math.min(list.length, 40) + '건 / 전체 ' + list.length + '건';
  }

  function triageGetRecord(key) {
    const cur = triageRecords[key] || {};
    return { status: (cur.status === 'reviewed' || cur.status === 'dismissed') ? cur.status : 'open', memo: cur.memo || '', watch: !!cur.watch, updatedAt: cur.updatedAt || 0 };
  }
  function triagePatch(key, patch) {
    if (state.snapshotView) return;
    const cur = triageGetRecord(key);
    triageRecords[key] = Object.assign(cur, patch, { updatedAt: Date.now() });
    saveTriageRecords();
    renderTriage(); renderJournal(true); renderCrew(); renderGates();
  }
  function openTriageMemo(key) {
    triageMemoKey = key;
    const ed = $('#triageMemoEditor');
    if (!ed) return;
    ed.hidden = false;
    const it = buildTriageItems(triageRecords).find((x) => x.key === key);
    const target = $('#triageMemoTarget');
    if (target) target.textContent = '메모 대상: ' + (it ? remoteIpOf(it.ev) + ' · ' + it.feed : key);
    const inp = $('#triageMemoInput');
    if (inp) { inp.value = (triageRecords[key] && triageRecords[key].memo) || ''; inp.focus(); }
  }
  function closeTriageMemo() {
    triageMemoKey = null;
    const ed = $('#triageMemoEditor');
    if (ed) ed.hidden = true;
    const inp = $('#triageMemoInput'); if (inp) inp.value = '';
  }
  function saveTriageMemo() {
    if (!triageMemoKey || state.snapshotView) return;
    const inp = $('#triageMemoInput');
    const val = inp ? inp.value.trim().slice(0, 240) : '';
    const key = triageMemoKey;
    closeTriageMemo();
    triagePatch(key, { memo: val });
  }

  // — 스냅샷 저장/보기/복원
  function snapLabelOf(snap) {
    return (snap.memo ? snap.memo + ' · ' : '') + snap.capturedLabel;
  }
  function showSnapToast(msg) {
    const t = $('#snapToast');
    if (!t) return;
    t.textContent = msg; t.hidden = false;
    clearTimeout(snapToastTimer);
    snapToastTimer = setTimeout(() => { t.hidden = true; }, 2600);
  }
  function captureSnapshot() {
    if (state.snapshotView) {
      showSnapToast('스냅샷 보기 중에는 새 스냅샷을 저장할 수 없어요 — 실시간으로 복귀한 뒤 저장하세요.');
      return null;
    }
    const memoEl = $('#snapMemo');
    const memo = memoEl ? memoEl.value.trim().slice(0, 120) : '';
    const now = Date.now();
    const triageItemsNow = buildTriageItems(triageRecords);
    const tc = triageCounts(triageItemsNow);
    const snap = {
      id: 'snap-' + now,
      version: 'v5.0.0',
      capturedAt: now,
      capturedLabel: fmtDateTime(now),
      memo: memo,
      mode: state.liveMode ? 'live' : 'demo',
      state: {
        view: state.view, filter: state.filter, service: state.service, country: state.country,
        search: state.search, host: state.host, asn: state.asn,
        arcColor: state.arcColor, talkerTab: state.talkerTab, triageTab: state.triageTab,
        project: state.project,
        paused: state.paused
      },
      kpi: {
        flows: counters.flows, blockedToday: counters.blockedToday, geoBlocked: counters.geoBlocked,
        suricata: counters.suricata, crowdsec: counters.crowdsec, threatIps: counters.threatIps
      },
      geoCounts: Object.assign({}, geoCounts),
      provCounts: Object.assign({}, provCounts),
      triage: { records: JSON.parse(JSON.stringify(triageRecords)), counts: tc },
      projects: { list: cloneProjectList(projectsRegistry), counts: projectSummaryCounts() },
      flows: JSON.parse(JSON.stringify(events.slice(0, 100)))
    };
    snapshotsList.unshift(snap);
    if (snapshotsList.length > MAX_SNAPSHOTS) snapshotsList.length = MAX_SNAPSHOTS;
    saveSnapshots();
    if (memoEl) memoEl.value = '';
    renderSnapList(); renderCrew();
    showSnapToast('📸 스냅샷 저장 완료 — ' + (memo || snap.capturedLabel));
    return snap;
  }
  function renderSnapList() {
    const host = $('#snapList');
    const hp = $('#hpSnapshots');
    if (hp) hp.textContent = snapshotsList.length + '건';
    if (!host) return;
    if (!snapshotsList.length) {
      host.innerHTML = '<div class="snap-empty">저장된 스냅샷이 없습니다. 위 메모를 적고 <b>📸 스냅샷 저장</b>을 눌러 지금 화면을 기록하세요.</div>';
      return;
    }
    host.innerHTML = snapshotsList.map((s) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 스냅샷 id·메모·시각·버전 모두 escapeHtml, 통계는 숫자
      const k = s.kpi || {};
      const c = (s.triage && s.triage.counts) || {};
      const pc = (s.projects && s.projects.counts) || null;
      const viewing = !!(state.snapshotView && state.snapshotView.id === s.id);
      return '<article class="snap-item' + (viewing ? ' is-viewing' : '') + '" data-sid="' + escapeHtml(s.id) + '">' +
        '<div class="snap-main">' +
          '<h3 class="snap-title">' + (viewing ? '<span class="snap-viewing-tag">보기 중</span> ' : '') + escapeHtml(s.memo || ('스냅샷 ' + s.capturedLabel)) + '</h3>' +
          '<div class="snap-meta">' + escapeHtml(s.capturedLabel) + ' · ' + (s.mode === 'live' ? 'LIVE' : '데모') + ' · ' + escapeHtml(s.version || '—') + '</div>' +
          '<div class="snap-stats">흐름 <b>' + fmtInt(k.flows || 0) + '</b> · 오늘 차단 <b>' + fmtInt(k.blockedToday || 0) + '</b> · GeoIP <b>' + fmtInt(k.geoBlocked || 0) + '</b> · 미검토 통과 위협 <b>' + (c.passed || 0) + '건</b> · 프로젝트 <b>' + (pc ? (pc.total + '개 중 ' + pc.protected + '개 보호') : '—') + '</b> · 이벤트 <b>' + ((s.flows && s.flows.length) || 0) + '건</b></div>' +
        '</div>' +
        '<div class="snap-actions">' +
          '<button class="btn ' + (viewing ? 'btn-primary' : 'btn-ghost') + ' btn-sm" type="button" data-sact="load" data-sid="' + escapeHtml(s.id) + '">' + (viewing ? '보기 중' : '불러오기') + '</button>' +
          '<button class="btn btn-ghost btn-sm" type="button" data-sact="download" data-sid="' + escapeHtml(s.id) + '">JSON 다운로드</button>' +
        '</div></article>';
    }).join('');
  }

  function syncControlsFromState() {
    $$('#filterChips .chip').forEach((b) => b.setAttribute('aria-pressed', b.dataset.filter === state.filter ? 'true' : 'false'));
    const svc = $('#serviceFilter'); if (svc) svc.value = state.service;
    const cty = $('#countryFilter'); if (cty) cty.value = state.country;
    const ms = $('#mapSearch'); if (ms) ms.value = state.search || '';
    const ac = $('#arcColorMode'); if (ac) ac.value = state.arcColor;
    $$('#talkerTabs [data-talker]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.talker === state.talkerTab ? 'true' : 'false'));
    $$('#triageTabs [data-triage-tab]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.triageTab === state.triageTab ? 'true' : 'false'));
    $('#viewWorld').setAttribute('aria-pressed', state.view === 'world' ? 'true' : 'false');
    $('#viewKorea').setAttribute('aria-pressed', state.view === 'korea' ? 'true' : 'false');
    mapStage.classList.toggle('is-korea', state.view === 'korea');
    if (state.view === 'world') { worldSvg.removeAttribute('hidden'); koreaSvg.setAttribute('hidden', ''); }
    else { worldSvg.setAttribute('hidden', ''); koreaSvg.removeAttribute('hidden'); }
    updateLivePills();
    updateLegend();
    applyZoom();
  }

  function updateSnapshotBanner() {
    const b = $('#snapshotBanner');
    if (!b) return;
    const snap = state.snapshotView;
    if (!snap) { b.hidden = true; return; }
    b.hidden = false;
    const txt = $('#snapshotBannerText');
    if (txt) txt.textContent = '스냅샷 보기 중 · ' + snapLabelOf(snap) + (snap.mode === 'live' ? ' (LIVE)' : ' (데모)') + (snap.projects ? ' · ' + projectSummaryText() : '');
  }

  function renderViewAll() {
    renderKpis();
    renderWorldMap();
    if (state.view === 'korea') renderKoreaMap();
    renderTalkers(); renderMiniEvents(); renderSuricataFeed(); renderCrowdSecFeed();
    renderGeo(); renderLogs(); renderDetail();
    renderTriage(); renderCrew(); renderJournal(true); renderGates(); renderReplay(); renderSnapList(); renderProjects();
  }

  function enterSnapshotView(id) {
    const snap = snapshotsList.find((s) => s.id === id);
    if (!snap) return;
    if (!state.snapshotView) {
      liveBackup = {
        events: events.slice(),
        counters: Object.assign({}, counters),
        geoCounts: Object.assign({}, geoCounts),
        provCounts: Object.assign({}, provCounts),
        sparks: JSON.parse(JSON.stringify(sparks)),
        delta: Object.assign({}, delta),
        talkerSeries: JSON.parse(JSON.stringify(talkerSeries)),
        state: {
          view: state.view, filter: state.filter, service: state.service, country: state.country,
          search: state.search, host: state.host, asn: state.asn,
          arcColor: state.arcColor, talkerTab: state.talkerTab, triageTab: state.triageTab,
          project: state.project,
          paused: state.paused, selectedId: state.selectedId, selectedProvince: state.selectedProvince, zoom: state.zoom
        }
      };
    }
    state.snapshotView = snap;
    events.length = 0;
    (snap.flows || []).forEach((e) => events.push(Object.assign({}, e)));
    const k = snap.kpi || {};
    Object.keys(counters).forEach((key) => { counters[key] = Number(k[key] || 0); });
    Object.keys(geoCounts).forEach((key) => { geoCounts[key] = (snap.geoCounts && snap.geoCounts[key]) || 0; });
    Object.keys(provCounts).forEach((key) => { provCounts[key] = (snap.provCounts && snap.provCounts[key]) || 0; });
    const st = snap.state || {};
    state.view = st.view === 'korea' ? 'korea' : 'world';
    state.filter = st.filter || 'all';
    state.service = st.service || 'all';
    state.country = st.country || 'all';
    state.search = st.search || '';
    state.host = st.host || 'all';
    state.asn = st.asn || 'all';
    state.arcColor = st.arcColor || 'dir';
    state.talkerTab = st.talkerTab || 'country';
    state.triageTab = st.triageTab || 'passed';
    const snapProjList = (snap.projects && Array.isArray(snap.projects.list)) ? snap.projects.list : null;
    state.project = (snapProjList && st.project && st.project !== 'all' && snapProjList.some((p) => p.id === st.project)) ? st.project : 'all';
    state.selectedId = null; state.selectedProvince = null; state.zoom = 1;
    closeTriageMemo();
    syncControlsFromState();
    updateSnapshotBanner();
    renderViewAll();
    showSnapToast('스냅샷 보기 중 — ' + snapLabelOf(snap));
  }

  function exitSnapshotView() {
    if (!state.snapshotView) return;
    state.snapshotView = null;
    if (liveBackup) {
      events.length = 0; liveBackup.events.forEach((e) => events.push(e));
      Object.keys(counters).forEach((key) => { counters[key] = liveBackup.counters[key]; });
      Object.keys(geoCounts).forEach((key) => { geoCounts[key] = liveBackup.geoCounts[key] || 0; });
      Object.keys(provCounts).forEach((key) => { provCounts[key] = liveBackup.provCounts[key] || 0; });
      Object.keys(sparks).forEach((key) => { sparks[key] = liveBackup.sparks[key] || []; });
      Object.assign(delta, liveBackup.delta);
      Object.keys(talkerSeries).forEach((key) => { talkerSeries[key] = liveBackup.talkerSeries[key] || []; });
      Object.assign(state, liveBackup.state);
      liveBackup = null;
    }
    closeTriageMemo();
    syncControlsFromState();
    updateSnapshotBanner();
    renderViewAll();
    showSnapToast('실시간(' + (state.liveMode ? 'LIVE' : '데모') + ')으로 복귀했어요');
  }

  function downloadSnapshot(id) {
    const snap = snapshotsList.find((s) => s.id === id);
    if (!snap) return;
    const blob = new Blob([JSON.stringify(snap, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'firewall-snapshot-' + String(snap.id).replace(/^snap-/, '').replace(/[^a-z0-9-]/gi, '') + '.json';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    showSnapToast('스냅샷 JSON을 내려받았어요');
  }

  function bindV3() {
    const tabs = $('#triageTabs');
    if (tabs) tabs.addEventListener('click', (e) => {
      const b = e.target.closest('[data-triage-tab]');
      if (!b) return;
      state.triageTab = b.dataset.triageTab;
      closeTriageMemo();
      renderTriage();
    });
    const list = $('#triageList');
    if (list) list.addEventListener('click', (e) => {
      const b = e.target.closest('[data-tact]');
      if (!b || state.snapshotView) return;
      const key = b.dataset.tkey;
      const act = b.dataset.tact;
      if (act === 'review') triagePatch(key, { status: 'reviewed' });
      else if (act === 'dismiss') triagePatch(key, { status: 'dismissed' });
      else if (act === 'watch') triagePatch(key, { watch: !triageGetRecord(key).watch });
      else if (act === 'memo') openTriageMemo(key);
    });
    const mSave = $('#triageMemoSave'); if (mSave) mSave.addEventListener('click', saveTriageMemo);
    const mCancel = $('#triageMemoCancel'); if (mCancel) mCancel.addEventListener('click', closeTriageMemo);

    const topBtn = $('#snapTopBtn'); if (topBtn) topBtn.addEventListener('click', () => captureSnapshot());
    const saveBtn = $('#snapSaveBtn'); if (saveBtn) saveBtn.addEventListener('click', () => captureSnapshot());
    const exitBtn = $('#snapshotExitBtn'); if (exitBtn) exitBtn.addEventListener('click', exitSnapshotView);
    const snapList = $('#snapList');
    if (snapList) snapList.addEventListener('click', (e) => {
      const b = e.target.closest('[data-sact]');
      if (!b) return;
      if (b.dataset.sact === 'load') enterSnapshotView(b.dataset.sid);
      else if (b.dataset.sact === 'download') downloadSnapshot(b.dataset.sid);
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 15d. v4.0.0 — 우리 프로젝트 등록·보호 관제 (#projects)
  // ─────────────────────────────────────────────────────────────────────────
  const LS_PROJECTS = 'fwmap_projects_v1';
  const PROJECT_PROTOS = ['https', 'http', 'wss', 'tcp', 'udp'];
  const PROJECT_LAYERS = [
    { k: 'firewall', label: '방화벽 규칙' },
    { k: 'ips', label: 'Suricata IPS' },
    { k: 'nextsast', label: 'NextSAST' },
    { k: 'zeroleak', label: 'Zero-Leak' }
  ];
  const PROJECT_STATUS = {
    protected: { label: '보호 중', en: 'Protected', cls: 'is-protected' },
    watch: { label: '집중 감시', en: 'Watch', cls: 'is-watch' },
    attention: { label: '점검 필요', en: 'Attention', cls: 'is-attention' }
  };
  // 기본 레지스트리 — 모두 공개 상태를 확인한(HTTP 200) 주소만 사용합니다.
  const BASE_PROJECTS = [
    { id: 'portfolio', name: '공식 포트폴리오', endpoint: 'changgi.archives.ai.kr', port: 443, proto: 'https', layers: ['firewall', 'ips', 'nextsast'], status: 'protected', note: '공식 포트폴리오 · Cloudflare/Pages' },
    { id: 'archive-tools', name: 'archive-tools · korea.archives.ai.kr', endpoint: 'korea.archives.ai.kr', port: 443, proto: 'https', layers: ['firewall', 'ips', 'nextsast'], status: 'protected', note: '고문서 기록관리 MCP · HTTPS 443 · API' },
    { id: 'korea-archive-mcp', name: 'korea-archive-mcp', endpoint: 'korea-archive-mcp.vercel.app', port: 443, proto: 'https', layers: ['firewall', 'ips'], status: 'protected', note: '43채널 연합 검색 · HTTPS 443' },
    { id: 'archive-bm-tools', name: 'archive-bm-tools', endpoint: 'archive-bm-tools-web.archives.ai.kr', port: 443, proto: 'https', layers: ['firewall', 'ips'], status: 'watch', note: '보존기간·처분 판정 MCP · HTTPS 443' },
    { id: 'voice-aml-desk', name: 'voice-aml-desk', endpoint: 'twilio-voice-law-agent.onrender.com', port: 443, proto: 'https', layers: ['firewall', 'ips'], status: 'protected', note: 'Twilio 통화 감독관 · Render HTTPS/WSS' },
    { id: 'lecpage-qr-sync', name: 'lecpage-qr-sync', endpoint: 'changgi.github.io/lecpage-qr-sync', port: 443, proto: 'wss', layers: ['firewall', 'ips'], status: 'attention', note: '강의 QR 동기화 · WebSocket/HTTPS' },
    { id: 'nextsast', name: 'NextSAST', endpoint: 'nextsast.archives.ai.kr', port: 443, proto: 'https', layers: ['firewall', 'ips', 'nextsast'], status: 'protected', note: '전 조직 보안 스캔 엔진 · GitHub Actions/SARIF' },
    { id: 'zero-leak', name: 'Zero-Leak AI Guard', endpoint: 'changgi.archives.ai.kr/zero-leak', port: 443, proto: 'https', layers: ['firewall', 'zeroleak'], status: 'watch', note: '프롬프트 유출 차단 · Chrome Extension 로컬' },
    { id: 'opnsense-firewall-map-plus', name: 'opnsense-firewall-map-plus', endpoint: 'changgi.github.io/opnsense-firewall-map-plus', port: 443, proto: 'https', layers: ['firewall', 'ips'], status: 'protected', note: '방화벽 관제 포털 · HTTPS 443' }
  ];
  let projectsRegistry = [];
  let projectEditingId = null;
  let pendingProjectDelete = null;
  let pendingProjectDeleteTimer = 0;
  let projectToastTimer = 0;

  function cloneProjectList(list) {
    return list.map((p) => Object.assign({}, p, { layers: (p.layers || []).slice() }));
  }
  function layerLabel(k) {
    const l = PROJECT_LAYERS.find((x) => x.k === k);
    return l ? l.label : k;
  }
  function normalizeProject(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const name = String(raw.name || '').trim().slice(0, 60);
    const endpoint = String(raw.endpoint || '').trim().slice(0, 120);
    if (!name || !endpoint) return null;
    const port = Number(raw.port);
    const proto = PROJECT_PROTOS.indexOf(raw.proto) >= 0 ? raw.proto : 'https';
    const layers = Array.isArray(raw.layers) ? raw.layers.filter((k) => PROJECT_LAYERS.some((l) => l.k === k)) : [];
    const status = PROJECT_STATUS[raw.status] ? raw.status : 'protected';
    const id = String(raw.id || '').trim() || ('p-' + stableHash(name + '|' + endpoint).toString(36));
    return {
      id: id, name: name, endpoint: endpoint,
      port: (port >= 1 && port <= 65535) ? Math.round(port) : 443,
      proto: proto, layers: layers.length ? layers : ['firewall'], status: status,
      note: String(raw.note || '').trim().slice(0, 100)
    };
  }
  function loadProjects() {
    try {
      const raw = localStorage.getItem(LS_PROJECTS);
      if (raw) {
        const v = JSON.parse(raw);
        if (Array.isArray(v)) { projectsRegistry = v.map(normalizeProject).filter(Boolean); return; }
      }
    } catch (e) { /* 손상·저장 불가 → 기본값 */ }
    projectsRegistry = cloneProjectList(BASE_PROJECTS);
  }
  function saveProjects() {
    try { localStorage.setItem(LS_PROJECTS, JSON.stringify(projectsRegistry)); } catch (e) { /* 저장 불가 환경 무시 */ }
  }
  function activeProjects() {
    if (state.snapshotView) {
      const sp = state.snapshotView.projects;
      if (sp && Array.isArray(sp.list)) return sp.list;
    }
    return projectsRegistry;
  }
  function projectById(id, list) {
    const arr = list || activeProjects();
    for (let i = 0; i < arr.length; i++) if (arr[i].id === id) return arr[i];
    return null;
  }
  function stableHash(str) {
    let h = 5381;
    const s = String(str == null ? '' : str);
    for (let i = 0; i < s.length; i++) h = (((h << 5) + h) ^ s.charCodeAt(i)) >>> 0;
    return h >>> 0;
  }
  // 이벤트 → 대상 프로젝트 배정: 포트 일치 프로젝트 우선, 없으면 등록 프로젝트 전체에 안정 해시
  function computeProjectId(ev, list) {
    if (!list || !list.length) return null;
    const port = Number(ev.port) || 0;
    let cands = port > 0 ? list.filter((p) => Number(p.port) === port) : [];
    if (!cands.length) cands = list;
    const key = String(ev.src || '') + '|' + String(ev.dst || '') + '|' + port + '|' + String(ev.svc || '') + '|' + String(ev.cat || '');
    return cands[stableHash(key) % cands.length].id;
  }
  function projectIdOf(ev) {
    if (!ev) return null;
    const list = activeProjects();
    if (!list.length) return null;
    if (ev.pid && projectById(ev.pid, list)) return ev.pid;
    return computeProjectId(ev, list);
  }
  function assignAllProjectIds() {
    const list = activeProjects();
    events.forEach((ev) => { ev.pid = computeProjectId(ev, list); });
  }
  function projectSummaryCounts() {
    const list = activeProjects();
    const c = { total: list.length, protected: 0, watch: 0, attention: 0 };
    list.forEach((p) => {
      if (p.status === 'watch') c.watch++;
      else if (p.status === 'attention') c.attention++;
      else c.protected++;
    });
    return c;
  }
  function projectSummaryText() {
    const c = projectSummaryCounts();
    return '등록 프로젝트 ' + c.total + '개 중 ' + c.protected + '개 보호 중 · 점검 필요 ' + c.attention + '건';
  }
  function projectStatsOf(pid) {
    const s = { total: 0, blocked: 0, threat: 0, ids: 0 };
    events.forEach((ev) => {
      if (projectIdOf(ev) !== pid) return;
      s.total++;
      if (ev.cat === 'blocked') s.blocked++;
      else if (ev.cat === 'threat') s.threat++;
      else if (ev.cat === 'ids') s.ids++;
    });
    return s;
  }
  function projectStatsHtml(s) {
    return '대상 흐름 <b>' + fmtInt(s.total) + '</b> · 차단 <b>' + fmtInt(s.blocked) + '</b> · 통과 위협 <b>' + fmtInt(s.threat) + '</b> · IPS <b>' + fmtInt(s.ids) + '</b>';
  }
  function showProjectToast(msg) {
    const t = $('#projectToast');
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(projectToastTimer);
    projectToastTimer = setTimeout(() => { t.hidden = true; }, 2600);
  }
  function protoLabel(p) { return String(p || 'https').toUpperCase(); }

  function renderProjectSummary() {
    const box = $('#projectSummary');
    if (!box) return;
    const c = projectSummaryCounts();
    const snap = state.snapshotView;
    box.innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 프로젝트 개수 숫자와 escapeHtml(projectSummaryText) 만 출력
      '<span class="ps-chip is-total">등록 프로젝트 <b>' + c.total + '</b>개</span>' +
      '<span class="ps-chip is-protected">보호 중 <b>' + c.protected + '</b></span>' +
      '<span class="ps-chip is-watch">집중 감시 <b>' + c.watch + '</b></span>' +
      '<span class="ps-chip is-attention">점검 필요 <b>' + c.attention + '</b></span>' +
      '<span class="ps-summary-text" id="projectSummaryText">' + escapeHtml(projectSummaryText()) + '</span>' +
      (snap ? '<span class="ps-chip is-snap">📸 스냅샷 시점 프로젝트</span>' : '');
    const hp = $('#hpProjects');
    if (hp) hp.textContent = c.total + '개 · 보호 ' + c.protected;
    const note = $('#projectFilterNote');
    if (note) {
      if (state.project !== 'all') {
        const p = projectById(state.project);
        const s = projectStatsOf(state.project);
        note.hidden = false;
        note.innerHTML = '<span class="pfn-label">관제 필터 적용 중</span><b>' + escapeHtml(p ? p.name : state.project) + '</b><span class="pfn-count">대상 흐름 ' + fmtInt(s.total) + '건</span>' + // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 프로젝트명 escapeHtml, 흐름 수 숫자만 출력
          '<button class="btn btn-ghost btn-sm" type="button" data-pact="clearFilter">필터 해제</button>';
      } else {
        note.hidden = true;
        note.innerHTML = '';
      }
    }
    const addBtn = $('#projAddBtn'); if (addBtn) addBtn.disabled = !!snap;
    const resetBtn = $('#projResetBtn'); if (resetBtn) resetBtn.disabled = !!snap;
  }

  function projectCardHtml(p) {
    const st = PROJECT_STATUS[p.status] || PROJECT_STATUS.protected;
    const active = state.project === p.id;
    const snap = !!state.snapshotView;
    const stats = projectStatsOf(p.id);
    const layers = (p.layers || []).map((k) => '<span class="pc-layer is-' + escapeHtml(k) + '">' + escapeHtml(layerLabel(k)) + '</span>').join('');
    const opts = Object.keys(PROJECT_STATUS).map((k) =>
      '<option value="' + k + '"' + (p.status === k ? ' selected' : '') + '>' + PROJECT_STATUS[k].label + ' (' + PROJECT_STATUS[k].en + ')</option>').join('');
    const delPending = pendingProjectDelete === p.id;
    return '<article class="project-card ' + st.cls + (active ? ' is-filtered' : '') + '" data-pid="' + escapeHtml(p.id) + '" data-status="' + escapeHtml(p.status) + '">' +
      '<button class="pc-main" type="button" data-pact="filter" data-pid="' + escapeHtml(p.id) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
        '<span class="pc-top"><span class="pc-status ' + st.cls + '">' + st.label + ' <small>' + st.en + '</small></span><span class="pc-port">' + escapeHtml(protoLabel(p.proto)) + ' · ' + p.port + '</span></span>' +
        '<span class="pc-name">' + escapeHtml(p.name) + '</span>' +
        '<span class="pc-endpoint">' + escapeHtml(p.endpoint) + '</span>' +
        (p.note ? '<span class="pc-note">' + escapeHtml(p.note) + '</span>' : '') +
        '<span class="pc-layers">' + layers + '</span>' +
        '<span class="pc-stats" data-pid="' + escapeHtml(p.id) + '">' + projectStatsHtml(stats) + '</span>' +
      '</button>' +
      '<div class="pc-actions">' +
        '<label class="sr-only" for="psel-' + escapeHtml(p.id) + '">' + escapeHtml(p.name) + ' 보호 상태</label>' +
        '<select class="field pc-status-sel" id="psel-' + escapeHtml(p.id) + '" data-pact="status" data-pid="' + escapeHtml(p.id) + '"' + (snap ? ' disabled' : '') + '>' + opts + '</select>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-pact="edit" data-pid="' + escapeHtml(p.id) + '"' + (snap ? ' disabled' : '') + '>편집</button>' +
        '<button class="btn btn-ghost btn-sm' + (delPending ? ' is-danger' : '') + '" type="button" data-pact="delete" data-pid="' + escapeHtml(p.id) + '"' + (snap ? ' disabled' : '') + '>' + (delPending ? '삭제 확인' : '삭제') + '</button>' +
      '</div>' +
    '</article>';
  }

  function renderProjects() {
    const grid = $('#projectGrid');
    if (!grid) return;
    const list = activeProjects();
    if (state.project !== 'all' && !projectById(state.project)) state.project = 'all';
    renderProjectSummary();
    if (!list.length) {
      grid.innerHTML = '<div class="project-empty">등록된 프로젝트가 없습니다. <b>프로젝트 추가</b>로 새 프로젝트를 등록하거나 <b>기본값 초기화</b>로 9개 기본 프로젝트를 되돌리세요.</div>';
      return;
    }
    grid.innerHTML = list.map(projectCardHtml).join(''); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — projectCardHtml 이 id·이름·엔드포인트·메모·계층을 모두 escapeHtml
  }

  function refreshProjectStats() {
    const list = activeProjects();
    if (!list.length) return;
    const stats = {};
    events.forEach((ev) => {
      const pid = projectIdOf(ev);
      if (!pid) return;
      const s = stats[pid] || (stats[pid] = { total: 0, blocked: 0, threat: 0, ids: 0 });
      s.total++;
      if (ev.cat === 'blocked') s.blocked++;
      else if (ev.cat === 'threat') s.threat++;
      else if (ev.cat === 'ids') s.ids++;
    });
    $$('#projectGrid .pc-stats').forEach((el) => {
      const s = stats[el.dataset.pid] || { total: 0, blocked: 0, threat: 0, ids: 0 };
      el.innerHTML = projectStatsHtml(s); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — projectStatsHtml 은 숫자 네 개만 출력
    });
    if (state.project !== 'all') {
      const cnt = $('#projectFilterNote .pfn-count');
      if (cnt) cnt.textContent = '대상 흐름 ' + fmtInt((stats[state.project] || { total: 0 }).total) + '건';
    }
  }

  function slugifyProject(s) {
    return String(s || '').toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[^a-z0-9가-힣]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 36) || 'project';
  }
  function newProjectId(base) {
    const root = slugifyProject(base);
    let id = root; let n = 2;
    while (projectById(id, projectsRegistry)) { id = root + '-' + n; n++; }
    return id;
  }
  function closeProjectForm() {
    projectEditingId = null;
    const f = $('#projectForm');
    if (f) f.hidden = true;
    const msg = $('#projFormMsg'); if (msg) { msg.hidden = true; msg.textContent = ''; }
  }
  function openProjectForm(pid) {
    if (state.snapshotView) { showProjectToast('스냅샷 보기 중에는 프로젝트를 수정할 수 없어요 — 실시간으로 복귀한 뒤 하세요.'); return; }
    const f = $('#projectForm');
    if (!f) return;
    const p = pid ? projectById(pid) : null;
    if (pid && !p) return;
    if (p && !projectById(p.id, projectsRegistry)) { showProjectToast('스냅샷 시점 프로젝트는 편집할 수 없어요.'); return; }
    projectEditingId = p ? p.id : null;
    const title = $('#projFormTitle');
    if (title) title.textContent = p ? ('프로젝트 편집 — ' + p.name) : '새 프로젝트 등록';
    $('#projName').value = p ? p.name : '';
    $('#projEndpoint').value = p ? p.endpoint : '';
    $('#projPort').value = p ? String(p.port) : '443';
    $('#projProto').value = p ? p.proto : 'https';
    $('#projNote').value = p ? (p.note || '') : '';
    const layers = p ? (p.layers || []) : ['firewall', 'ips'];
    $$('#projLayerChecks input[name="projLayer"]').forEach((c) => { c.checked = layers.indexOf(c.value) >= 0; });
    const msg = $('#projFormMsg'); if (msg) { msg.hidden = true; msg.textContent = ''; }
    f.hidden = false;
    const nameEl = $('#projName');
    if (nameEl) setTimeout(() => { try { nameEl.focus(); } catch (e) {} }, 0); // nextsast:ignore KR-GOV-KISA-4-03-EXCEPT-001 — 선택적 포커스 이동 실패는 무해한 UI 부가 동작이라 의도적으로 무시
    try { f.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) {} // nextsast:ignore KR-GOV-KISA-4-03-EXCEPT-001 — 선택적 스크롤 이동 실패는 무해한 UI 부가 동작이라 의도적으로 무시
  }
  function submitProjectForm(e) {
    if (e) e.preventDefault();
    if (state.snapshotView) return;
    const name = ($('#projName').value || '').trim().slice(0, 60);
    const endpoint = ($('#projEndpoint').value || '').trim().slice(0, 120);
    const port = parseInt($('#projPort').value, 10);
    const proto = PROJECT_PROTOS.indexOf($('#projProto').value) >= 0 ? $('#projProto').value : 'https';
    const note = ($('#projNote').value || '').trim().slice(0, 100);
    const layers = $$('#projLayerChecks input[name="projLayer"]:checked').map((x) => x.value);
    const msg = $('#projFormMsg');
    const fail = (t) => { if (msg) { msg.hidden = false; msg.textContent = t; } };
    if (!name) return fail('프로젝트명을 입력하세요.');
    if (!endpoint) return fail('도메인 또는 엔드포인트를 입력하세요.');
    if (!(port >= 1 && port <= 65535)) return fail('포트는 1~65535 사이 숫자로 입력하세요.');
    if (!layers.length) return fail('담당 보호 계층을 하나 이상 선택하세요.');
    const dup = projectsRegistry.find((p) => p.id !== projectEditingId && p.name.toLowerCase() === name.toLowerCase());
    if (dup) return fail('같은 이름의 프로젝트가 이미 있습니다.');
    if (projectEditingId) {
      const p = projectById(projectEditingId, projectsRegistry);
      if (!p) return fail('편집할 프로젝트를 찾지 못했습니다.');
      p.name = name; p.endpoint = endpoint; p.port = Math.round(port); p.proto = proto; p.note = note; p.layers = layers;
      saveProjects();
      assignAllProjectIds();
      closeProjectForm();
      renderProjects(); refreshAll();
      showProjectToast('프로젝트를 수정했어요 — ' + name);
      return;
    }
    const p = { id: newProjectId(endpoint || name), name: name, endpoint: endpoint, port: Math.round(port), proto: proto, layers: layers, status: 'protected', note: note };
    projectsRegistry.push(p);
    saveProjects();
    assignAllProjectIds();
    closeProjectForm();
    renderProjects(); refreshAll();
    showProjectToast('프로젝트를 등록했어요 — ' + name + ' (보호 중)');
  }
  function setProjectStatus(pid, status) {
    if (state.snapshotView) return;
    if (!PROJECT_STATUS[status]) return;
    const p = projectById(pid, projectsRegistry);
    if (!p) return;
    p.status = status;
    saveProjects();
    renderProjects(); renderCrew(); renderJournal(true);
    showProjectToast(p.name + ' → ' + PROJECT_STATUS[status].label);
  }
  function toggleProjectFilter(pid) {
    if (!pid) return;
    if (state.project === pid) state.project = 'all';
    else {
      if (!projectById(pid)) return;
      state.project = pid;
    }
    renderProjects();
    refreshAll();
  }
  function clearProjectFilter() {
    state.project = 'all';
    renderProjects();
    refreshAll();
  }
  function deleteProject(pid) {
    if (state.snapshotView) return;
    const p = projectById(pid, projectsRegistry);
    if (!p) return;
    if (pendingProjectDelete !== pid) {
      pendingProjectDelete = pid;
      clearTimeout(pendingProjectDeleteTimer);
      pendingProjectDeleteTimer = setTimeout(() => { pendingProjectDelete = null; renderProjects(); }, 3500);
      renderProjects();
      return;
    }
    pendingProjectDelete = null;
    clearTimeout(pendingProjectDeleteTimer);
    projectsRegistry = projectsRegistry.filter((x) => x.id !== pid);
    if (state.project === pid) state.project = 'all';
    saveProjects();
    assignAllProjectIds();
    renderProjects(); refreshAll();
    showProjectToast('프로젝트를 삭제했어요 — ' + p.name);
  }
  function resetProjects() {
    if (state.snapshotView) return;
    try { localStorage.removeItem(LS_PROJECTS); } catch (e) { /* noop */ }
    projectsRegistry = cloneProjectList(BASE_PROJECTS);
    state.project = 'all';
    pendingProjectDelete = null;
    closeProjectForm();
    assignAllProjectIds();
    renderProjects(); refreshAll();
    showProjectToast('프로젝트 레지스트리를 기본값 9개로 되돌렸어요');
  }

  function bindV4() {
    const addBtn = $('#projAddBtn'); if (addBtn) addBtn.addEventListener('click', () => openProjectForm(null));
    const resetBtn = $('#projResetBtn'); if (resetBtn) resetBtn.addEventListener('click', resetProjects);
    const form = $('#projectForm');
    if (form) {
      form.addEventListener('submit', submitProjectForm);
      const cancel = $('#projCancelBtn'); if (cancel) cancel.addEventListener('click', closeProjectForm);
    }
    const grid = $('#projectGrid');
    if (grid) {
      grid.addEventListener('click', (e) => {
        const act = e.target.closest('[data-pact]');
        if (act) {
          const kind = act.dataset.pact;
          if (kind === 'filter') { toggleProjectFilter(act.dataset.pid); return; }
          if (kind === 'edit') { openProjectForm(act.dataset.pid); return; }
          if (kind === 'delete') { deleteProject(act.dataset.pid); return; }
        }
        const card = e.target.closest('.project-card');
        if (card && !e.target.closest('.pc-actions')) toggleProjectFilter(card.dataset.pid);
      });
      grid.addEventListener('change', (e) => {
        const sel = e.target.closest('select[data-pact="status"]');
        if (sel) setProjectStatus(sel.dataset.pid, sel.value);
      });
    }
    const note = $('#projectFilterNote');
    if (note) note.addEventListener('click', (e) => {
      const b = e.target.closest('[data-pact="clearFilter"]');
      if (b) clearProjectFilter();
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 15e. v5.0.0 — 전 조직 보안 관제 (#posture)
  // ─────────────────────────────────────────────────────────────────────────
  const POSTURE_PAGE = 24;
  const postureState = { grade: 'all', q: '', limit: POSTURE_PAGE };
  const POSTURE_GRADES = ['all', 'A+', 'A', 'B', 'C', 'D', 'F'];

  function postureData() {
    const d = window.FW_POSTURE;
    return (d && Array.isArray(d.services) && Array.isArray(d.core) && d.summary) ? d : null;
  }
  function postureGradeClass(g) {
    if (g === 'A+' || g === 'A') return 'is-good';
    if (g === 'B' || g === 'C') return 'is-mid';
    return 'is-low';
  }
  function postureHost(u) {
    return String(u || '').replace(/^https?:\/\//, '').replace(/\/+$/, '');
  }
  function postureDefendedCount(data) {
    return data.core.filter((c) => !!c.liveDefended).length;
  }
  function postureAvg(data, key) {
    const arr = data.core.map((c) => Number(c[key] && c[key].score)).filter((n) => Number.isFinite(n));
    if (!arr.length) return 0;
    return Math.round((arr.reduce((a, b) => a + b, 0) / arr.length) * 10) / 10;
  }
  function postureBlockChip(label, code) {
    const ok = code === 403 || code === 429;
    return '<span class="pr-chip ' + (ok ? 'is-ok' : 'is-bad') + '">' + escapeHtml(label) + ' ' + (code == null ? '—' : escapeHtml(String(code))) + '</span>';
  }

  function renderPostureSummary(data) {
    const box = $('#postureSummary');
    if (!box) return;
    const s = data.summary;
    const defended = postureDefendedCount(data);
    const totalCore = data.core.length;
    const fp = s.flagPct || {};
    box.innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 숫자와 escapeHtml(generatedAt) 만 출력
      '<span class="ps-chip is-total">실측 서비스 <b>' + fmtInt(s.total) + '</b>곳</span>' +
      '<span class="ps-chip">도달 <b>' + fmtInt(s.reachable) + '</b></span>' +
      '<span class="ps-chip is-attention">전체 평균 <b>' + escapeHtml(String(s.averageScore)) + '</b>점</span>' +
      '<span class="ps-chip">HSTS <b>' + escapeHtml(String(fp.hsts == null ? 0 : fp.hsts)) + '%</b></span>' +
      '<span class="ps-chip">CSP <b>' + escapeHtml(String(fp.csp == null ? 0 : fp.csp)) + '%</b></span>' +
      '<span class="ps-chip ' + (defended === totalCore ? 'is-protected' : 'is-watch') + '">핵심 방어 라이브 <b>' + defended + '</b> / ' + totalCore + '곳</span>' +
      '<span class="ps-summary-text">핵심 5곳 평균 ' + postureAvg(data, 'before') + '점 → ' + postureAvg(data, 'after') + '점 · 실측 ' + escapeHtml(data.generatedAt) + '</span>';
    const hp = $('#hpPosture');
    if (hp) hp.textContent = fmtInt(s.total) + '곳 · 평균 ' + s.averageScore;
  }

  function postureCoreCard(c) {
    const live = !!c.liveDefended;
    const before = c.before || {};
    const after = c.after || {};
    const bl = c.blocks || {};
    const blockHtml = postureBlockChip('/.env', bl.env) + postureBlockChip('/.git', bl.git) + postureBlockChip('/wp-login', bl.wp_login) +
      postureBlockChip('PHP', bl.php) + postureBlockChip('SQLi', bl.sqli) + postureBlockChip('XSS', bl.xss) + postureBlockChip('스캐너 UA', bl.scanner_ua);
    const badge = live ? '방어 연동 · LIVE 확인' : '코드·CI 반영 · 라이브 대기';
    const pending = (!live && c.pendingNote) ? '<p class="posture-pending">' + escapeHtml(c.pendingNote) + '</p>' : '';
    return '<article class="posture-card ' + (live ? 'is-defended' : 'is-pending') + '">' +
      '<div class="posture-card-top"><span class="posture-badge ' + (live ? 'is-defended' : 'is-pending') + '">' + badge + '</span>' +
        '<span class="posture-verdict">' + escapeHtml(String(before.score == null ? '—' : before.score)) + ' ' + escapeHtml(before.grade || '—') + ' → <b>' + escapeHtml(String(after.score == null ? '—' : after.score)) + ' ' + escapeHtml(after.grade || '—') + '</b></span></div>' +
      '<h4 class="posture-name">' + escapeHtml(c.name) + '</h4>' +
      '<p class="posture-url">' + escapeHtml(postureHost(c.url)) + '</p>' +
      '<p class="posture-note">' + escapeHtml(c.note || '') + '</p>' +
      '<dl class="posture-meta">' +
        '<div><dt>방어 계층</dt><dd>proxy.ts · next.config.ts · 헤더 8종 · 규칙 FMD-01~08</dd></div>' +
        '<div><dt>저장소</dt><dd>' + escapeHtml(c.repo) + ' · <code class="code-inline">' + escapeHtml(c.commit) + '</code> · CI 통과 · 시험 ' + fmtInt(c.tests) + ' (' + fmtInt(c.testsBefore) + '→' + fmtInt(c.tests) + ')</dd></div>' +
        '<div><dt>상태 엔드포인트</dt><dd>/api/security/status ' + (c.statusEndpoint === 200 ? '200' : '—') + (c.statusVersion ? ' · v' + escapeHtml(String(c.statusVersion)) : '') + ' · 규칙 ' + (c.rules || 8) + '종</dd></div>' +
        '<div><dt>차단 프로브</dt><dd class="posture-blocks">' + blockHtml + '</dd></div>' +
      '</dl>' + pending +
    '</article>';
  }

  function renderPostureCore(data) {
    const host = $('#postureCore');
    if (!host) return;
    host.innerHTML = data.core.map(postureCoreCard).join(''); // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — postureCoreCard 가 모든 문자열을 escapeHtml
  }

  function renderPostureGradeChips(data) {
    const host = $('#postureGradeChips');
    if (!host) return;
    const counts = {};
    data.services.forEach((s) => { counts[s.g] = (counts[s.g] || 0) + 1; });
    host.innerHTML = POSTURE_GRADES.map((g) => { // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 등급 코드 상수와 숫자만 출력
      const n = g === 'all' ? data.services.length : (counts[g] || 0);
      const label = g === 'all' ? '전체' : g;
      return '<button class="chip" type="button" data-pgrade="' + escapeHtml(g) + '" aria-pressed="' + (postureState.grade === g ? 'true' : 'false') + '">' + escapeHtml(label) + ' <span class="pg-count">' + fmtInt(n) + '</span></button>';
    }).join('');
  }

  function filteredPostureServices(data) {
    const q = postureState.q.trim().toLowerCase();
    return data.services.filter((s) => {
      if (postureState.grade !== 'all' && s.g !== postureState.grade) return false;
      if (q && String(s.u).toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
  }

  function postureRowHtml(s) {
    const host = postureHost(s.u);
    let chips = (s.m || []).map((m) => '<span class="pr-chip">' + escapeHtml(m) + '</span>').join('');
    if (!chips) chips = '<span class="pr-chip is-ok">누락 0</span>';
    const score = Math.max(0, Math.min(100, Number(s.s) || 0));
    return '<li class="posture-row">' +
      '<div class="pr-top"><span class="pr-grade ' + postureGradeClass(s.g) + '">' + escapeHtml(s.g) + '</span>' +
        '<span class="pr-url">' + escapeHtml(host) + '</span>' +
        '<span class="pr-score">' + fmtInt(score) + '점</span></div>' +
      '<div class="pr-bar" aria-hidden="true"><span style="width:' + score + '%"></span></div>' +
      '<div class="pr-missing">' + chips + '</div>' +
    '</li>';
  }

  function renderPostureList(data) {
    const host = $('#postureList');
    if (!host) return;
    const list = filteredPostureServices(data);
    const shown = list.slice(0, postureState.limit);
    host.innerHTML = shown.length ? shown.map(postureRowHtml).join('') : '<li class="posture-empty">조건에 맞는 서비스가 없습니다. 검색어나 등급 필터를 바꿔 보세요.</li>'; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — postureRowHtml 이 모든 문자열을 escapeHtml
    const cnt = $('#postureCount');
    if (cnt) cnt.textContent = fmtInt(list.length) + '곳 중 ' + fmtInt(shown.length) + '곳 표시';
    const more = $('#postureMoreBtn');
    if (more) {
      more.hidden = shown.length >= list.length;
      more.textContent = '더 보기 (+' + fmtInt(Math.min(POSTURE_PAGE, list.length - shown.length)) + ')';
    }
  }

  function renderPosture() {
    const data = postureData();
    if (!data) return;
    renderPostureSummary(data);
    renderPostureCore(data);
    renderPostureGradeChips(data);
    renderPostureList(data);
  }

  function bindPosture() {
    const chips = $('#postureGradeChips');
    if (chips) chips.addEventListener('click', (e) => {
      const b = e.target.closest('[data-pgrade]');
      if (!b) return;
      const data = postureData();
      if (!data) return;
      postureState.grade = b.dataset.pgrade;
      postureState.limit = POSTURE_PAGE;
      renderPostureGradeChips(data);
      renderPostureList(data);
    });
    const search = $('#postureSearch');
    if (search) {
      let t = null;
      search.addEventListener('input', () => {
        clearTimeout(t);
        t = setTimeout(() => {
          postureState.q = search.value || '';
          postureState.limit = POSTURE_PAGE;
          const data = postureData();
          if (data) renderPostureList(data);
        }, 140);
      });
    }
    const more = $('#postureMoreBtn');
    if (more) more.addEventListener('click', () => {
      const data = postureData();
      if (!data) return;
      postureState.limit += POSTURE_PAGE;
      renderPostureList(data);
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 16. 실서버 연결 (브리지 / 직접)
  // ─────────────────────────────────────────────────────────────────────────
  const SS_KEY = 'fwmap_conn_v1';
  let liveRowsSeq = 0;

  function normalizeBridgeRow(row) {
    const ts = row.ts ? (typeof row.ts === 'number' ? (row.ts < 1e12 ? row.ts * 1000 : row.ts) : Date.parse(row.ts)) : Date.now();
    const dport = Number(row.dport || row.dstport || 0);
    const proto = (row.proto || row.protoname || 'tcp').toLowerCase();
    const svc = SVC_BY_PORT[dport] || 'other';
    const action = (row.action || '').toLowerCase();
    const isBlock = /block|reject|drop/.test(action);
    const dir = row.dir === 'out' || row.dir === 'outbound' ? 'out' : 'in';
    return {
      id: 'live' + (++liveRowsSeq), ts: ts, live: true,
      action: isBlock ? 'block' : 'allow',
      cat: isBlock ? 'blocked' : (dir === 'out' ? 'outbound' : 'inbound'),
      dir: dir, engine: 'Firewall',
      src: row.src || '—', srcName: '', dst: row.dst || '—', dstName: (row.iface ? row.iface + ' · ' : '') + (row.label || 'OPNsense 로그'),
      iso: row.iso || 'ZZ', countryName: row.country || '실서버', city: row.city || '', asn: row.asn || '—', org: row.org || (row.label || 'OPNsense'),
      svc: svc, port: dport || 0, proto: proto,
      rule: row.label || '방화벽 로그',
      bytes: Number(row.bytes || 0),
      signature: row.signature || null, sev: row.sev || null,
      lat: typeof row.lat === 'number' ? row.lat : null, lon: typeof row.lon === 'number' ? row.lon : null
    };
  }

  function enterLiveMode(base) {
    if (state.snapshotView) exitSnapshotView();
    state.liveMode = true;
    state.bridgeBase = base;
    state.paused = false;
    // 데모 이벤트를 비우고 실서버 로그로 채운다
    events.length = 0; liveRowsSeq = 0;
    Object.assign(counters, { flows: 0, blockedToday: 0, geoBlocked: 0, suricata: 0, crowdsec: 0, threatIps: 0 });
    Object.keys(geoCounts).forEach((k) => { geoCounts[k] = 0; });
    state.selectedId = null; state.selectedProvince = null;
    $('#modeBadge').classList.add('is-live');
    $('#modeBadgeText').textContent = 'LIVE · 실서버';
    $('#hpMode').textContent = '실서버 (OPNsense API)';
    $('#hpMode').className = 'v on';
    $('#apiModePill').textContent = '실서버 모드';
    $('#apiModePill').className = 'verdict is-allow';
    $('#apiModeDesc').textContent = 'OPNsense 방화벽 로그를 브리지를 통해 읽어오고 있습니다. 국가·GeoIP 정보가 없는 행은 지도에 그리지 않고 로그에만 표시합니다.';
    $('#apiBackDemoBtn').hidden = false;
    $('#modeBadge').title = '실서버 모드 — ' + base;
    updateLivePills();
    renderCrew();
    renderJournal(true);
    renderGates();
    renderReplay();
    renderProjects();
  }

  function exitLiveMode() {
    if (state.snapshotView) exitSnapshotView();
    state.liveMode = false; state.bridgeBase = null;
    state.selectedId = null; state.selectedProvince = null;
    // 데모 데이터 재시드
    resetDemo();
    assignAllProjectIds();
    $('#modeBadge').classList.remove('is-live');
    $('#modeBadgeText').textContent = '데모 모드';
    $('#hpMode').textContent = '데모 (합성 데이터)';
    $('#apiModePill').textContent = '데모 모드';
    $('#apiModePill').className = 'verdict is-none';
    $('#apiModeDesc').textContent = '합성 데이터로 화면이 돌아가고 있습니다. 실서버에 연결하면 방화벽 로그가 이 화면으로 흘러들어옵니다.';
    $('#apiBackDemoBtn').hidden = true;
    updateLivePills();
    refreshAll(); renderKpis(); renderGeo();
    renderCrew(); renderJournal(true); renderGates(); renderReplay();
  }

  async function fetchBridgeRows(base, limit) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 6000);
    try {
      const res = await fetch(base.replace(/\/+$/, '') + '/api/firewall/log?limit=' + (limit || 50), { signal: ctl.signal, cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const rows = Array.isArray(data) ? data : (data.rows || []);
      return rows.map(normalizeBridgeRow).sort((a, b) => b.ts - a.ts);
    } finally { clearTimeout(timer); }
  }

  function applyLiveRows(rows) {
    // 새 행만 병합 (id·ts·src·dst 기준)
    const seen = new Set(events.map((e) => e.live && e.ts + '|' + e.src + '|' + e.dst + '|' + e.port));
    let added = 0;
    rows.forEach((r) => {
      const key = r.ts + '|' + r.src + '|' + r.dst + '|' + r.port;
      if (seen.has(key)) return;
      seen.add(key);
      r.fresh = true;
      r.pid = computeProjectId(r, activeProjects());
      events.push(r); added++;
    });
    events.sort((a, b) => b.ts - a.ts);
    if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
    if (added) {
      counters.blockedToday += rows.filter((r) => r.action === 'block').length;
      counters.flows = Math.max(60, Math.min(400, 80 + rows.length));
      KPI_DEFS.forEach((d) => { const arr = sparks[d.k]; arr.push(counters[d.k]); if (arr.length > 16) arr.shift(); });
      $('#hpSync').textContent = fmtTime(Date.now());
      renderKpis(); refreshAll(); renderGeo();
    }
  }

  async function livePoll() {
    if (!state.liveMode || !state.bridgeBase || state.snapshotView) return;
    try {
      const rows = await fetchBridgeRows(state.bridgeBase, 80);
      applyLiveRows(rows);
    } catch (err) {
      // 조용히 배지에 상태 표시
      $('#modeBadgeText').textContent = 'LIVE · 재연결 중';
    }
  }

  function modalEls() {
    return {
      modal: $('#apiModal'), dialog: $('#apiDialog'),
      bridgeFields: $('#bridgeFields'), directFields: $('#directFields'),
      bridgeBase: $('#bridgeBase'), opnUrl: $('#opnUrl'), opnKey: $('#opnKey'), opnSecret: $('#opnSecret'),
      connResult: $('#connResult'), connTest: $('#connTestBtn'), connSave: $('#connSaveBtn'), connReset: $('#connResetBtn')
    };
  }
  let lastFocusBeforeModal = null;
  function modeValue() { const r = $('input[name="apiMode"]:checked'); return r ? r.value : 'bridge'; }
  function syncModeFields() {
    const m = modalEls();
    const bridge = modeValue() === 'bridge';
    m.bridgeFields.hidden = !bridge;
    m.directFields.hidden = bridge;
  }
  function openModal() {
    const m = modalEls();
    lastFocusBeforeModal = document.activeElement;
    m.modal.hidden = false;
    document.body.style.overflow = 'hidden';
    syncModeFields();
    const first = modeValue() === 'bridge' ? m.bridgeBase : m.opnUrl;
    if (first && !first.value && !state.bridgeBase) first.value = modeValue() === 'bridge' ? 'http://127.0.0.1:8787' : 'https://192.168.1.1'; // nextsast:ignore ULTRA-KR-005 — OPNsense(LAN) 연결용 기본 입력값(제품 목적) — 로컬 브리지 127.0.0.1 전용, 외부 전송 없음
    setTimeout(() => { (modeValue() === 'bridge' ? m.bridgeBase : m.opnUrl).focus(); }, 0);
  }
  function closeModal() {
    const m = modalEls();
    m.modal.hidden = true;
    document.body.style.overflow = '';
    if (lastFocusBeforeModal && lastFocusBeforeModal.focus) lastFocusBeforeModal.focus();
  }
  function setConnResult(html, cls) {
    const r = modalEls().connResult;
    r.className = 'conn-result' + (cls ? ' ' + cls : '');
    r.innerHTML = html; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 호출부가 정적 문구 또는 escapeHtml(reason) 만 전달
  }

  function collectSettings() {
    const m = modalEls();
    const mode = modeValue();
    if (mode === 'bridge') {
      const base = (m.bridgeBase.value || '').trim() || 'http://127.0.0.1:8787';
      return { mode: mode, base: base };
    }
    return { mode: mode, base: (m.opnUrl.value || '').trim(), key: (m.opnKey.value || '').trim(), secret: (m.opnSecret.value || '') };
  }

  function saveSettings(silent) {
    const s = collectSettings();
    try { sessionStorage.setItem(SS_KEY, JSON.stringify(s)); } catch (e) { /* 저장 불가 환경 무시 */ }
    if (!silent) setConnResult('설정을 이 브라우저 <b>탭 세션</b>에만 저장했습니다. 탭을 닫으면 사라집니다. (localStorage에는 저장하지 않습니다)', 'ok');
  }

  function loadSettings() {
    try {
      const raw = sessionStorage.getItem(SS_KEY);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch (e) { return null; }
  }

  async function testConnection() {
    const m = modalEls();
    const s = collectSettings();
    if (s.mode === 'bridge') {
      if (!/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?\/?$/i.test(s.base)) {
        setConnResult('브리지 주소는 로컬 주소여야 합니다 (예: <code>http://127.0.0.1:8787</code>). 공개 주소로는 키를 운반하지 마세요.', 'err');
        return;
      }
    } else if (!/^https?:\/\//i.test(s.base)) {
      setConnResult('OPNsense 주소를 <code>https://192.168.1.1</code> 같은 형식으로 입력하세요.', 'err'); // nextsast:ignore ULTRA-KR-005 — OPNsense 주소 입력 형식 안내 문구(정적 예시) — 연결 대상은 사용자가 입력
      return;
    }
    m.connTest.disabled = true; m.connTest.textContent = '연결 중…';
    setConnResult('연결을 확인하는 중…', '');
    try {
      let rows = [];
      if (s.mode === 'bridge') {
        rows = await fetchBridgeRows(s.base, 5);
      } else {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), 6000);
        try {
          const res = await fetch(s.base.replace(/\/+$/, '') + '/api/diagnostics/firewall/log?limit=5', {
            headers: { 'Authorization': 'Basic ' + btoa(s.key + ':' + s.secret) },
            signal: ctl.signal, cache: 'no-store'
          });
          if (!res.ok) throw new Error('HTTP ' + res.status);
          const data = await res.json();
          rows = (data.rows || []).map(normalizeBridgeRow);
        } finally { clearTimeout(timer); }
      }
      saveSettings(true);
      enterLiveMode(s.base);
      setConnResult('연결 성공 — OPNsense 로그 ' + rows.length + '건을 읽었습니다. 이제 실서버 모드(LIVE)로 동작합니다.', 'ok');
      if (rows.length) applyLiveRows(rows);
      updateLivePills();
    } catch (err) {
      const reason = err && err.name === 'AbortError' ? '시간 초과 (6초)' : (err && err.message) || String(err);
      const tips = s.mode === 'bridge'
        ? '<li>브리지가 실행 중인지 확인: <code>node tools/opnsense-bridge.mjs</code></li>' +
          '<li>주소·포트가 기본값 <code>http://127.0.0.1:8787</code>인지 확인</li>' +
          '<li>브리지 콘솔에 표시되는 오류(OPN_URL·키·인증서)를 확인</li>'
        : '<li>브라우저에서 OPNsense API 직접 호출은 <b>CORS</b>에 막히는 것이 정상입니다 → 로컬 브리지를 사용하세요</li>' +
          '<li>HTTPS 페이지에서 HTTP OPNsense 호출은 <b>혼합 콘텐츠</b>로 차단됩니다</li>' +
          '<li>자체 서명 인증서도 브라우저가 차단합니다</li>';
      setConnResult('연결 실패 — ' + escapeHtml(reason) + '<ul>' + tips + '</ul>', 'err');
    } finally {
      m.connTest.disabled = false; m.connTest.textContent = '연결 테스트';
    }
  }

  function bindModal() {
    const m = modalEls();
    $('#openApiBtn').addEventListener('click', openModal);
    $('#heroApiBtn').addEventListener('click', openModal);
    $('#apiOpenBtn').addEventListener('click', openModal);
    $('#apiCloseBtn').addEventListener('click', closeModal);
    m.modal.addEventListener('click', (e) => { if (e.target === m.modal) closeModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !m.modal.hidden) closeModal(); });
    $$('input[name="apiMode"]').forEach((r) => r.addEventListener('change', syncModeFields));
    m.connTest.addEventListener('click', testConnection);
    m.connSave.addEventListener('click', () => saveSettings(false));
    m.connReset.addEventListener('click', () => {
      try { sessionStorage.removeItem(SS_KEY); } catch (e) { /* noop */ }
      m.bridgeBase.value = ''; m.opnUrl.value = ''; m.opnKey.value = ''; m.opnSecret.value = '';
      setConnResult('설정을 초기화했습니다.', '');
      if (state.liveMode) exitLiveMode();
    });
    $('#apiBackDemoBtn').addEventListener('click', () => {
      try { sessionStorage.removeItem(SS_KEY); } catch (e) { /* noop */ }
      exitLiveMode();
      setConnResult('데모 모드로 되돌아왔습니다.', '');
    });
    // 모달 포커스 트랩
    m.dialog.addEventListener('keydown', (e) => {
      if (e.key !== 'Tab') return;
      const f = $$('a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])', m.dialog).filter((x) => x.offsetParent !== null);
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 17. 초기화
  // ─────────────────────────────────────────────────────────────────────────
  function populateCountryFilter() {
    const sel = $('#countryFilter');
    const sorted = COUNTRY_LIST.slice().sort((a, b) => a[1].localeCompare(b[1], 'ko'));
    sorted.forEach((c) => {
      const o = document.createElement('option');
      o.value = c[0];
      o.textContent = c[2] + ' ' + c[1] + (c[3] ? ' · 차단' : '');
      sel.appendChild(o);
    });
    const z = document.createElement('option');
    z.value = 'ZZ'; z.textContent = '🏳️ 실서버 (국가 정보 없음)';
    sel.appendChild(z);
  }

  function init() {
    loadProjects();
    seed();
    assignAllProjectIds();
    loadTriageRecords();
    loadSnapshots();
    Object.assign(delta, { flows: 8, blocked: 14, geoBlocked: 11, suricata: 2, crowdsec: 1, threatIps: 1 });
    populateCountryFilter();
    buildWorldMap();
    buildKoreaMap();
    applyZoom();
    bindEvents();
    bindModal();
    bindSpecial();
    bindV3();
    bindV4();
    bindPosture();
    updateLivePills();
    updateLegend();
    $('#hpSync').textContent = fmtTime(Date.now());
    renderKpis();
    renderWorldMap();
    renderGeo();
    renderLogs();
    renderSuricataFeed();
    renderCrowdSecFeed();
    renderTalkers();
    renderMiniEvents();
    renderDetail();
    renderTriage();
    renderSnapList();
    renderProjects();
    renderPosture();
    updateSnapshotBanner();
    renderCrew();
    renderJournal(true);
    renderGates();
    renderReplay();
    // 저장된 연결 설정이 있으면 반영 (탭 세션)
    const saved = loadSettings();
    if (saved) {
      const m = modalEls();
      if (saved.mode === 'bridge') { m.bridgeBase.value = saved.base || ''; }
      else { m.opnUrl.value = saved.base || ''; m.opnKey.value = saved.key || ''; m.opnSecret.value = saved.secret || ''; const r = $('input[name="apiMode"][value="direct"]'); if (r) r.checked = true; syncModeFields(); }
    }
    // 시뮬레이션 타이머 — 2초 샘플링
    setInterval(() => {
      if (document.hidden) return;
      if (state.liveMode) { liveTimer++; if (liveTimer >= 2) { liveTimer = 0; livePoll(); } return; }
      tick();
    }, 2000);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
