# Firewall Map+ Archive Edition — OPNsense 보안 관제 대시보드

OPNsense 방화벽의 **실시간 위협 지도(Firewall Map+)**, GeoIP 국가 차단 현황, Suricata IDS · CrowdSec 탐지, 실시간 차단 로그를 한 화면에서 보는 **정적 웹 대시보드**입니다.
외부 CDN·외부 폰트·프레임워크 **0** — HTML/CSS/JS와 인라인 SVG 지도만으로 동작합니다.

**Archive Edition (v5.0.0) — 기록으로 남기는 방화벽, 전 조직 보안 관제 특별판**: **전 조직 보안 관제** (라이브 서비스 258곳 HTTP 보안 헤더 실측 · 핵심 수익화 서비스 5곳 방어 미들웨어 연동 · `assets/posture-data.js`) · **우리 프로젝트 등록·보호 관제** (공개 프로젝트 9개 기본 레지스트리 · 추가/편집/삭제 · 보호 상태 Protected/Watch/Attention · 프로젝트별 위협 필터 · `localStorage(fwmap_projects_v1)`) · 관제 3인방(십이지파 프렌즈 — 피클(갓·하트콩)·푸름이(베냐민·네모콩)·호롱이(르우벤·방울콩)) · 오늘의 보안 일지(복사 · .md 다운로드) · **Threats Triage(통과한 위협 먼저)** · **스냅샷 저장/복원(v5.0.0 스키마 — 등록 프로젝트 포함)** · **아크 색상 모드** · **Top Talkers 3탭** · 관제 게이트 13(FWG-01~FWG-13) · 24시간 타임라인 리플레이 · 우리 보안 스택.

- 라이브: https://changgi.github.io/opnsense-firewall-map-plus/
- 영감을 준 프로젝트: [claudioguareschi/opnsense-dashboard-plus](https://github.com/claudioguareschi/opnsense-dashboard-plus) (BSD-2-Clause) — 독립 구현이며 원본 코드를 포함하지 않습니다.
- 구축 런북(같은 저장소): [`docs/OPNsense_구축_런북.md`](docs/OPNsense_구축_런북.md) · [`docs/OPNsense_구축_런북.pdf`](docs/OPNsense_구축_런북.pdf)

![데스크톱 — 세계 위협 지도](docs/screenshots/desktop-1920-top.png)
![대한민국 시도별 위협 지도](docs/screenshots/desktop-1920-korea.png)
![전 조직 보안 관제 (v5.0.0)](docs/screenshots/desktop-1920-posture.png)

## 기능

| 영역 | 내용 |
|---|---|
| **전 조직 보안 관제 (v5.0.0)** | `deliverables/project-registry/registry.json`에 등록된 라이브 URL **258곳**을 실서버 HTTP로 직접 실측 — HTTPS·HSTS·CSP·X-Frame-Options·X-Content-Type-Options·Referrer-Policy·Permissions-Policy·Server/X-Powered-By 비노출(가중치 합 100점). 요약 칩(실측 258 · 도달 257 · 전체 평균 26.5 · HSTS 7.4% · CSP 0% · 핵심 방어 라이브 2/5), **핵심 5곳**(DramaFast · clubfast · MusicFast · BookFast · ShipFast AI) 방어 미들웨어 연동 카드(전→후 점수 · 커밋 · CI · 시험 수 · 차단 프로브 `/.env`·`/wp-login`·SQLi·XSS·스캐너 UA · `/api/security/status`), 전체 목록 등급 필터(A+~F) · 호스트 검색 · 더 보기 |
| **우리 프로젝트 등록·보호 관제 (v4.0.0)** | 공개 확인된 실제 프로젝트 **9개 기본 레지스트리** — 공식 포트폴리오(`changgi.archives.ai.kr`) · `archive-tools`(`korea.archives.ai.kr`) · `korea-archive-mcp` · `archive-bm-tools` · `voice-aml-desk`(Render) · `lecpage-qr-sync` · `NextSAST` · `Zero-Leak AI Guard` · `opnsense-firewall-map-plus`. 카드: 보호 상태(**보호 중 Protected / 집중 감시 Watch / 점검 필요 Attention**) · 포트/프로토콜 · 담당 보호 계층(방화벽 규칙 · Suricata IPS · NextSAST · Zero-Leak) · 프로젝트별 대상 흐름 수. **추가 · 편집 · 삭제(2단계 확인) · 보호 상태 전환 · 기본값 초기화** → `localStorage(fwmap_projects_v1)` 저장, 새로고침 후 유지. 카드를 누르면 그 프로젝트로 향하는 **위협 지도 · Threats Triage · 로그 · Top Talkers**만 필터링 |
| **Firewall Map+** | 세계 지도(176개국) 위에 방화벽(서울)에서 오가는 연결을 아크로 표시. 초록=아웃바운드 허용, 주황=인바운드 허용, 빨강=차단, 크림슨=위협 통과, 앰버=IDS 경보. 2초 샘플링 시뮬레이션, 일시정지, 확대/축소 |
| **대한민국 지도** | 17개 시도 경계(자연지리)를 탐지 건수로 히트맵 표시, 시도 클릭 → 상세 |
| **쉬운 말 상세** | 점·선 클릭 → 판정 배지 + 한 문장 설명 + 출발지·ASN·서비스·규칙·엔진·전송량 표 |
| **Top Talkers** | 3탭 — 내부 호스트(192.168.10.x) · 국가(스파크라인) · 네트워크(ASN), 행 클릭 → 해당 조건으로 지도 필터. 각 행에 **대상 프로젝트 연결 표시**(→ 프로젝트명) |
| **GeoIP 차단 현황** | `FWMAP_GeoIP_BLOCK` 10개국(중국·홍콩·싱가포르·러시아·북한·베트남·인도네시아·루마니아·불가리아·몰도바) 차단 수·비중 막대, 클릭 → 필터 |
| **Suricata / CrowdSec** | 최근 IDS 경보(심각도·시그니처·출발지)와 활성 CrowdSec 차단(시나리오·출처·기간) 피드 |
| **실시간 차단 로그** | 필터 칩(차단·허용·경보·위협 통과) + 엔진 선택 + 검색 + 더 보기 + **CSV 내보내기**(UTF-8 BOM) |
| **필터·검색** | 트래픽 종류 칩, 서비스, 국가, 자유 검색(IP·국가·도시·ASN·서비스·규칙) |
| **OPNsense 실서버 API 연결** | 데모 모드 ↔ **LIVE(실서버)** 모드. 로컬 브리지(`tools/opnsense-bridge.mjs`)로 OPNsense 방화벽 로그를 읽어옵니다 |
| **접근성** | 키보드 포커스, 스킵 링크, `prefers-reduced-motion`, 44px 터치 타겟, WCAG AA 명도 대비, 모바일 390px 대응 |
| **관제 3인방 (Archive Edition)** | 십이지파 프렌즈 3종을 인라인 SVG로 — 피클(갓·하트콩 · 안내) · 푸름이(베냐민·네모콩 · 관찰: 실제 수치 계산) · 호롱이(르우벤·방울콩 · 기록) + 지파 근거절(창세기 49장). 말풍선이 미검토 통과 위협 수·스냅샷 상태 반영 |
| **오늘의 보안 일지 (Archive Edition)** | 현재 데이터로 자동 생성 — 날짜 · 오늘 차단 · 엔진별 분해 · 최다 차단 국가·비중 · 최다 Suricata 시그니처 · 추적 위협 IP · **미검토 통과 위협** · Threats Triage 행 · 지금 확인할 일. **복사**(클립보드+토스트) · **.md 다운로드**(Blob) |
| **Threats Triage (v3.0.0 · v4.0.0 프로젝트 연결)** | 통과한 위협(Passed / Reached Host, 기본) · 방화벽 차단 · IPS 드롭(Suricata) · 검토 완료 · 무시 5탭. 항목마다 피드/룰명 · **대상 프로젝트 배지(📦)** · 원격 IP(RFC 5737) · 내부 대상 호스트·포트 · 횟수 · 상태 배지 + **검토 완료 / 무시 / 메모 추가 / Watchlist 표시** → `localStorage` 저장, 새로고침 후 유지. 프로젝트 필터 중에는 그 프로젝트 항목만 표시 |
| **스냅샷 저장·복원 (v3.0.0 · v5.0.0 스키마)** | 📸 스냅샷 저장(상단 툴바 + 섹션, 메모 입력) → 흐름·KPI·필터·Triage 상태·**등록 프로젝트 목록/상태**를 `v5.0.0` JSON으로 `localStorage` 최대 10건. 불러오기(스냅샷 보기 모드 — 상단 배너 + 실시간 복귀 버튼, 스냅샷 시점 프로젝트 레지스트리 복원·읽기 전용) · JSON 다운로드 |
| **아크 색상 모드 (v3.0.0)** | 지도 툴바 선택 — 인바운드/아웃바운드(기본) · 서비스/포트별 · 위협 심각도별 + 범례 전환 |
| **관제 게이트 13 (Archive Edition)** | FWG-01~FWG-13 — GeoIP 10개국 · Suricata · CrowdSec · 로그+CSV · 2초 샘플링 · RFC 5737 표기 · 브리지 · 390px 넘침 0 · 44px 터치 · WCAG AA · 외부 CDN 0 · QA/design-17 · **전 조직 보안 실측 258곳 · 핵심 방어 부착 5/5** — PASS와 근거 |
| **24시간 타임라인 리플레이 (Archive Edition)** | 시간대별 차단 건수 막대 24칸 + 재생/일시정지 + 시간대 슬라이더 |
| **우리 보안 스택 (Archive Edition)** | 같은 팀 도구 카드 3종 — NextSAST · Zero-Leak AI Guard · archive-tools (공개 링크 확인분) |

## 데모 모드 vs 실서버(LIVE) 모드

### 데모 모드 (기본)
- 모든 IP는 **RFC 5737 문서용 주소 대역**(`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), ASN·기관명은 **합성 이름**입니다.
- 2초마다 새 이벤트가 생성되고 KPI·지도·로그·피드가 함께 갱신됩니다.
- 실제 차단·해제 동작은 없습니다. (화면 안내에도 표시)

### 실서버 모드 (LIVE)
브라우저(HTTPS 페이지)에서 OPNsense API(사설 IP·자체 서명 인증서)를 직접 부르면 **CORS · 혼합 콘텐츠 · 인증서** 오류에 막힙니다. 그래서 키를 브라우저에 넣지 않고, `127.0.0.1`에서만 듣는 **로컬 브리지**를 사용합니다.

```sh
# 1) OPNsense: System ▸ Access ▸ Users ▸ (전용 사용자) ▸ API keys 에서 Key/Secret 발급 (관리자 비밀번호 아님)
# 2) 내 PC에서 브리지 실행 (Node 18+, 의존성 0)
OPN_URL=https://192.168.1.1 \
OPN_KEY=<API Key> \
OPN_SECRET=<API Secret> \
node tools/opnsense-bridge.mjs
# 기본 http://127.0.0.1:8787 · 자체 서명 인증서면 OPN_TLS_INSECURE=1 (로컬 LAN 전용)
```

3) 대시보드 상단 **API 연결** → **로컬 브리지** → `http://127.0.0.1:8787` → **연결 테스트**.
연결되면 배지가 `LIVE · 실서버`로 바뀌고 OPNsense `/api/diagnostics/firewall/log` 로그가 흐릅니다. **데모 모드로 되돌리기**로 언제든 복귀.

- 브리지가 제공하는 경로: `GET /api/health`, `GET /api/firewall/log?limit=N` (OPNsense 응답 정규화)
- 실서버 로그에 국가·좌표 정보가 없으면 지도에는 그리지 않고 로그에만 표시합니다 (`🏳️ 실서버`).
- 연결 설정은 `sessionStorage`(탭 세션)에만 저장되고, 탭을 닫으면 사라집니다. API Secret은 로그·화면·저장소 어디에도 출력하지 않습니다.

## 로컬에서 열기

```sh
cd site   # (또는 저장소 루트)
python3 -m http.server 8123
# http://127.0.0.1:8123/index.html
```

정적 파일이라 GitHub Pages·Vercel·Netlify 어디든 그대로 올리면 됩니다. (상대경로만 사용)

## 파일 구조

```
index.html                 페이지 (섹션·모달 마크업)
assets/
  styles.css               디자인 토큰·컴포넌트·반응형·reduced-motion
  app.js                   데이터 생성·지도(SVG)·로그·필터·API 연결
  posture-data.js          전 조직 보안 실측 258곳 · 핵심 방어 5곳 (v5.0.0 · 실측 고정 데이터)
  world-map-data.js        세계 176개국 SVG 경로 (Natural Earth 110m)
  korea-map-data.js        대한민국 17개 시도 SVG 경로 (Natural Earth 10m)
tools/
  opnsense-bridge.mjs      실서버 연결용 로컬 읽기 전용 브리지 (Node 18+)
docs/
  OPNsense_구축_런북.md/.pdf  실제 구축 런북 (GeoIP·Suricata·CrowdSec·Firewall Map+)
  screenshots/             스크린샷
```

## 데이터 · 라이선스

- **지도 경계**: [Natural Earth](https://github.com/nvkelso/natural-earth-vector) (public domain) — 세계 110m 국가, 10m 대한민국 시도
- **코드**: MIT License © 2026 송창기 (changgi) — [LICENSE](LICENSE)
- **참고**: Firewall Map+ / Dashboard Plus 아이디어는 [claudioguareschi/opnsense-dashboard-plus](https://github.com/claudioguareschi/opnsense-dashboard-plus) (BSD-2-Clause)에서 영감을 받았습니다. 이 저장소는 독립 구현이며 원본 코드·이미지를 포함하지 않습니다.
- OPNsense · Suricata · CrowdSec은 각 소유자의 상표이며 이 대시보드는 OPNsense 공식 제품이 아닙니다.
- **표시되는 모든 IP·ASN·기관명·로그는 시연용 합성 데이터**입니다. 실제 개인정보·비밀번호·실계정은 들어 있지 않습니다.
- **프로젝트 레지스트리**는 공개 상태를 확인한(HTTP 200) 프로젝트 주소만 기본값으로 두었으며, 사용자가 추가한 프로젝트는 이 브라우저의 `localStorage(fwmap_projects_v1)`에만 저장되고 외부로 전송되지 않습니다. 데모 모드의 프로젝트 배정(포트 일치 우선 · 없으면 등록 프로젝트에 안정 해시)은 합성 로직입니다.

## 🚦 게이트 (자기시험 · 문서 수치)

`.github/workflows/ci.yml` — push·PR `main` 마다 ① `node --test tests/bridge-gate.test.mjs`(브리지 보안 가드 시험 5개 — 127.0.0.1 기본 바인딩 · 허용 출처만 CORS · GET 전용 405 · 키·시크릿 비로그 · 환경변수 누락 exit 2 · 대시보드 로컬 주소 검사) ② 게이트 자기시험 ③ 문서–코드 수치 동기화를 돌립니다.

- 게이트 자기시험 — `python3 scripts/gate_selftest.py`: 게이트에 결함을 넣어 실제로 멈추는지 4케이스(깨끗한 상태 1 + 기본 바인딩 0.0.0.0 노출 · CORS 허용 출처 확대 · GET 전용 가드 제거 3) + v5.0.0 실측 데이터 무결성 시험
- 문서–코드 수치 동기화 — `python3 scripts/verify_doc_sync.py --gate`: README 수치 5가지를 저장소 실물과 대조 — 세계 지도 **176개국** · 대한민국 **17개 시도** · 관제 게이트 **13**(FWG-01~FWG-13) · 전 조직 실측 **258**곳 · 핵심 방어 **5**곳
- v5.0.0 로컬 Playwright 검수 `deliverables/security-posture/qa_v5_playwright.py` — **31 / 31 PASS** (전 조직 보안 관제 섹션: 데이터·게이트 13·핵심 카드·등급 필터·검색·더 보기·모바일 390 가로 넘침 0·#posture 터치 44px 미달 0·콘솔 오류 0)

## 검수

- Playwright 실검수 — v5.0.0 **31 / 31 PASS** (전 조직 보안 관제: 실측 258·핵심 카드 5·게이트 13/13 PASS·등급 필터·검색·더 보기) + 기존 v4.0.0 검수 112개 항목 유지 — 데스크톱 1920×1080 · 모바일 390×844 (가로 넘침 0, 콘솔 오류 0, 44px 터치 타겟 100%, v4.0.0 프로젝트 9개 레지스트리·보호 상태 전환·스냅샷, v3.0.0 Triage·색상 모드·Top Talkers 3탭)
- 디자인 17선 자동 감사 `design_17_audit.py`: **100.0 / 100 (A+)** — 1920·390 가로 넘침 0 · 콘솔 오류 0 · 명도 대비 1201/1201 · 390px 44px 터치 151/151 (v5.0.0 로컬 실측 2026-12-29 · 라이브 v4.0.0 100.0 A+)
- 라이브 스모크: **69 / 69 PASS**
- 버전: v5.0.0 Archive Edition (2026-12-29)
