# OPNsense 개인 방화벽 구축 런북
## GeoIP 국가 차단 · Suricata IDS · CrowdSec · Firewall Map+ 한 번에 세우기

- **버전** v1.0 · 2026-12-19
- **대상** 집/사무실 미니PC 앞단에 OPNsense를 두고 싶은 실무자·비개발자
- **기준** OPNsense 24.x~25.x (Community Edition, amd64) · `os-suricata` · `os-crowdsec` · `opnsense-dashboard-plus`(Firewall Map+)
- **소요** 약 60~120분 (설치 30분 + 설정 40분 + 검증 20분)
- **주의** 메뉴 이름·위치는 OPNsense 버전에 따라 조금씩 다를 수 있습니다. 각 단계의 **의도**를 기준으로 맞춰 보세요.

---

## 0. 이 런북으로 만드는 것

| 계층 | 무엇 | 담당 | 비유 |
|---|---|---|---|
| ① 경계 | **OPNsense** — 방화벽·라우터·NAT·DHCP | `em0`=WAN, `em1`=LAN | 건물 정문 경비실 |
| ② 국가 | **GeoIP 차단** — 중국·홍콩·싱가포르 등 10개국 | Firewall ▸ Aliases ▸ GeoIP | 출입금지 국가 명단 |
| ③ 시그니처 | **Suricata IDS** — 침입·악성코드 패턴 경보 | Services ▸ Intrusion Detection | 수상한 행동 감지 카메라 |
| ④ 행동 | **CrowdSec** — WAN 포트 스캔·무차별 대입 자동 차단 + 커뮤니티 블록리스트 | `os-crowdsec` 플러그인 | 문제 일으킨 IP 출입정지 명단 공유 |
| ⑤ 시각화 | **Firewall Map+ / Dashboard Plus** — 실시간 지도·위협 목록·스냅샷 | `os-firewall-map`, `os-dashboard-plus` | 경비실 모니터링 화면 |

### 최종 모습

```
[인터넷]
   │
 (모뎀/ISP) ── WAN(NIC 1, em0) ──┐
                                 │   OPNsense 미니PC (라우터 모드)
                                 │   ├─ GeoIP 별칭 FWMAP_GeoIP_BLOCK → WAN Block 규칙
                                 │   ├─ Suricata IDS (LAN 감시, ET Open)
                                 │   ├─ CrowdSec (LAPI + firewall bouncer + 커뮤니티 블록리스트)
                                 │   └─ Firewall Map+ (Reporting ▸ Firewall Map ▸ Map)
   LAN(NIC 2, em1) ──────────────┘
     │
   [공유기 = AP 모드] ── [PC · NAS · 미니PC · 아이폰 · IoT]
```

> **핵심 원칙 하나** — 공유기는 **AP(브리지) 모드**로 바꿔 OPNsense의 LAN 뒤에 둡니다. 공유기를 그대로 라우터로 두면 이중 NAT가 되어 OPNsense 로그에 사설 IP만 찍히고 GeoIP·Suricata·CrowdSec이 무의미해집니다.

---

## 1. 준비 (하드웨어 · 계정 · 체크리스트)

### 1.1 미니PC 권장 사양

| 항목 | 최소 | 권장 | 메모 |
|---|---|---|---|
| CPU | x86-64 2코어 | 4코어 (N100급 이상) | Suricata·CrowdSec·collector가 함께 돕니다 |
| RAM | 4GB | 8GB | GeoIP 테이블·Suricata 룰이 메모리를 씁니다 |
| 저장장치 | SSD 16GB | SSD 64GB+ | ZFS면 부트 환경(스냅샷) 사용 가능 |
| 네트워크 포트 | **NIC 2개 (듀얼 NIC)** | Intel i210/i225/i226 2.5GbE | FreeBSD 드라이버가 안정적. Realtek 2.5G(RTL8125)는 드라이버 이슈 이력 |
| USB | 설치용 USB 4GB+ | USB 3.0 8GB | 초기 1회만 사용 |
| 주변기기 | 모니터 + USB 키보드 | 동일 | 설치·긴급 복구 시 필요 |
| 전원 | 12V 어댑터 | UPS | 방화벽이 꺼지면 집 전체 인터넷이 끊깁니다 |

> **듀얼 NIC가 중요한 이유** — WAN(모뎀 쪽)과 LAN(내부 스위치/AP 쪽)을 물리적으로 분리해야 합니다. NIC 하나만 있으면 VLAN 하위 인터페이스로 가능은 하지만, 초보자에게는 듀얼 NIC가 압도적으로 단순합니다.

### 1.2 준비물 체크리스트

- [ ] 미니PC (유선 NIC 2개, USB 부팅 가능)
- [ ] OPNsense 설치 이미지용 USB (4GB 이상)
- [ ] 랜선 2개 이상 (모뎀↔미니PC, 미니PC↔스위치/AP)
- [ ] 기존 공유기(AP 모드로 돌릴 것) — 관리자 비밀번호 확인
- [ ] ISP 회선 정보 (PPPoE면 아이디·비밀번호, 고정 IP면 주소)
- [ ] **MaxMind** 무료 계정 → GeoLite2 라이선스 키 (GeoIP 차단 + Firewall Map+ 도시 단위 위치)
- [ ] **AbuseIPDB** 무료 계정 → API 키 (선택이지만 강력 권장: 평판 조회·블랙리스트)
- [ ] **CrowdSec** 무료 계정 (선택: 콘솔·커뮤니티 블록리스트 구독)
- [ ] OPNsense 관리자 비밀번호 후보 2개 (설치 직후 기본 `opnsense`를 반드시 바꿉니다)
- [ ] 변경 전 백업을 저장할 안전한 장소 (암호화된 파일/클라우드)

### 1.3 기존 네트워크와 무엇이 달라지나

| | 기존 | 구축 후 |
|---|---|---|
| 게이트웨이 | 공유기 (192.168.0.1 등) | **OPNsense** (예: 192.168.1.1) |
| 공유기 역할 | NAT·DHCP·Wi-Fi | **AP(브리지) 모드** — Wi-Fi·스위칭만 담당 |
| DHCP | 공유기 | OPNsense (LAN DHCP 서버) |
| 외부에서 보이는 IP | ISP 공인 IP | 동일 (OPNsense WAN) |

---

## 2. OPNsense 설치 (약 30분)

### 2.1 설치 이미지 내려받기

1. https://opnsense.org/download/ 접속
2. Architecture: **amd64**, Image type: **dvd** (VGA 설치 ISO) 또는 **vga** (USB 부팅 이미지) 선택
3. 압축 파일(`.bz2`)과 함께 `.sha256` 체크섬 파일을 내려받아 검증합니다.
   - Windows PowerShell: `certutil -hashfile OPNsense-<버전>-dvd-amd64.iso.bz2 SHA256`
   - macOS/Linux: `shasum -a 256 OPNsense-<버전>-dvd-amd64.iso.bz2`
   - 값이 `.sha256` 파일과 다르면 다시 받습니다.

### 2.2 설치 USB 만들기

- **vga 이미지(.img)**: balenaEtcher 또는 Rufus(DD 모드)로 USB에 굽습니다.
- **dvd ISO(.iso)**: Rufus에서 ISO 모드로 굽습니다.
- 굽기가 끝나면 안전하게 제거합니다.

### 2.3 BIOS · 부팅

1. 미니PC에 **설치 USB**, 모니터, 키보드, **WAN 랜선(모뎀 쪽)** 을 연결합니다. (LAN 랜선은 설치 후에 연결해도 됩니다)
2. BIOS에서 부팅 순서를 USB로 바꾸고 저장 후 재부팅합니다. (UEFI 권장)

### 2.4 설치 마법사

1. 라이브 환경이 뜨면 로그인: **`installer` / `opnsense`**
2. **Install (ZFS)** 선택을 권장합니다. (단일 디스크면 ZFS Stripe, 스왑 없음, 미러 불필요)
3. 대상 디스크를 고르고 설치를 진행합니다. 완료 후 재부팅합니다.
4. 재부팅 후 콘솔 로그인: **`root` / `opnsense`** → 로그인 즉시 **새 비밀번호로 변경**합니다. (필수)

### 2.5 콘솔에서 인터페이스 배정

콘솔 메뉴가 나타나면 다음을 진행합니다.

- **옵션 1) Assign interfaces**
  - Should VLANs be set up now? → `n`
  - WAN interface → 모뎀 쪽 NIC (`em0`·`igb0`·`re0` 등 하드웨어에 따라 다름)
  - LAN interface → 스위치/AP 쪽 NIC
  - 나머지 - `none`
- **옵션 2) Set interface IP address**
  - LAN 선택 → Configure IPv4 address LAN interface via DHCP? `n`
  - IPv4 address: **192.168.1.1** (예) / CIDR 24
  - IPv4 gateway: 비워 둠 (LAN에는 게이트웨이 없음)
  - IPv6 설정: 사용하지 않으면 `n`
  - DHCP server on LAN: **`y`**
  - DHCP range: 시작 192.168.1.100 / 끝 192.168.1.200 (예)
  - HTTP → HTTPS redirect: `y`
  - WAN: ISP가 자동 할당이면 DHCP(`y`), PPPoE면 옵션 2에서 WAN을 골라 PPPoE 아이디·비번 입력, 고정 IP면 수동 입력.

### 2.6 첫 웹 접속 · Setup Wizard

1. LAN 포트에 PC를 연결하고 브라우저에서 **`https://192.168.1.1`** 접속
2. 자체 서명 인증서 경고 → **고급 → 계속**
3. 로그인: `root` / (2.4에서 바꾼 비밀번호)
4. Setup Wizard가 자동으로 뜨면:
   - Hostname (예: `fw-home`), Domain (예: `lan`)
   - DNS servers: 예) `1.1.1.1`, `8.8.8.8` (또는 ISP DNS)
   - Timezone: **Asia/Seoul**, NTP: 기본
   - 비밀번호 변경
5. **System ▸ Firmware ▸ Status ▸ Check for updates** → 최신으로 업데이트합니다. (여러 번 재부팅이 필요할 수 있습니다)

### 2.7 플러그인 설치 (이후 단계에서 사용)

System ▸ Firmware ▸ Plugins 에서:

| 플러그인 | 용도 | 장 |
|---|---|---|
| `os-suricata` | Suricata IDS/IPS | 5장 |
| `os-crowdsec` | CrowdSec + firewall bouncer | 6장 |
| `os-dashboard-plus` · `os-firewall-map` | Dashboard Plus · Firewall Map+ | 7장 (저장소 등록 후) |
| `os-tailscale` (선택) | 원격 관리용 VPN | 9장 |

---

## 3. WAN · LAN 인터페이스와 기본 방화벽 규칙

### 3.1 인터페이스 점검

**Interfaces ▸ [WAN]** / **[LAN]**:

- Enable: 켜짐
- IPv4 Configuration Type: WAN=DHCP/PPPoE/Static, LAN=Static (`192.168.1.1/24`)
- MTU: 보통 1500 (PPPoE는 1492)
- **Interfaces ▸ Settings**: Hardware CRC / TSO / LRO 같은 오프로딩은 **비활성화**하는 편이 안전합니다. (특히 IPS/Netmap 모드에서 필요)

### 3.2 기본 정책 — 들어오는 건 막고, 나가는 건 허용

- OPNsense 기본값: **WAN 인바운드 전부 차단(Default deny)**, **LAN → any 허용 규칙 2개(IPv4/IPv6)** 자동 생성.
- 확인: **Firewall ▸ Rules ▸ WAN** — `Default deny / state violation rule` 이 마지막에 있는지 확인.
- 확인: **Firewall ▸ Rules ▸ LAN** — `Default allow LAN to any (IPv4)`, `(IPv6)` 와 **Anti-Lockout Rule** 이 있는지 확인.

### 3.3 Lockout(자기 차단) 방지 — 규칙 3가지

1. **WAN에 관리 UI(443)·SSH(22) 포트를 열지 않습니다.**
2. LAN의 **Anti-Lockout Rule**을 삭제하지 않습니다.
3. 큰 변경 전에는 **System ▸ Configuration ▸ Backups ▸ Download configuration** 으로 `config.xml`을 내려받습니다.

### 3.4 WAN 규칙은 이 순서로

| 순서 | 규칙 | 동작 | 장 |
|---|---|---|---|
| 1 | GeoIP 차단 (`FWMAP_GeoIP_BLOCK`) | Block | 4장 |
| 2 | CrowdSec 차단 (플러그인이 자동 관리하는 테이블/규칙) | Block | 6장 |
| 3 | 필요한 포트 포워드만 허용 (예: 443 → 홈페이지 서버) | Pass | 아래 3.5 |
| 마지막 | Default deny | Block | 자동 |

- 규칙을 위로 옮기려면 **Firewall ▸ Rules ▸ WAN**에서 규칙 체크 후 **Move selected rules before this rule**로 대상 규칙 앞으로 이동 → **Apply**.
- **규칙 순서가 곧 정책입니다.** 허용 규칙이 차단 규칙보다 위에 있으면 차단은 동작하지 않습니다.

### 3.5 포트 포워드 (외부에 공개할 서버가 있을 때만)

1. **Firewall ▸ NAT ▸ Port Forward ▸ +**
   - Interface: WAN · Protocol: TCP · Destination port: 443 · Target: `192.168.1.50` · Target port: 443
   - Description: `HTTPS → 홈페이지`
2. **Filter rule association**에서 "Add associated filter rule"를 고르면 WAN 허용 규칙이 함께 생성됩니다.
3. 공개할 서비스는 최소한만. 가능하면 공개 대신 VPN(9장)으로 접속하는 편이 안전합니다.

> 참고: CrowdSec은 플러그인이 설치되면 `crowdsec_blocklists` 계열 테이블과 규칙을 스스로 관리합니다. 별도로 손대지 않아도 됩니다.

---

## 4. GeoIP 국가별 차단 — 중국·홍콩·싱가포르 등 고위험 대역

### 4.1 MaxMind GeoLite2 라이선스 키 발급

1. https://www.maxmind.com/en/geolite2/signup 가입 (이메일 인증)
2. **Account ▸ Manage License Keys ▸ Generate new license key**
   - "Will this key be used for GeoIP Update?" → **No**
   - 설명: `opnsense-geoip`
3. 키를 복사해 둡니다. **다시 볼 수 없습니다.**
4. (확인) 브라우저 주소창에 아래를 붙여 넣어 **zip 파일이 내려받아지는지** 확인합니다. `<KEY>`를 방금 받은 키로 바꿔 넣습니다.

```
https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=<KEY>&suffix=zip
```

> `.tar.gz`가 아니라 **`.zip`** 이어야 OPNsense가 인식합니다.

### 4.2 OPNsense GeoIP 설정

1. **Firewall ▸ Aliases ▸ GeoIP settings** 탭
2. URL 상자에 위 zip URL을 붙이고 **Apply**
3. "GeoIP database updated" / 마지막 업데이트 시각이 바뀌는지 확인합니다 (일반적으로 주 1회 자동 업데이트)
4. **Firewall ▸ Settings ▸ Advanced**: `Firewall Maximum Table Entries`를 늘립니다 (예: `500000`~`1000000`). 국가 여러 개를 넣으면 테이블이 커지므로 메모리 여유를 확인하세요.

### 4.3 GeoIP 별칭 만들기

**Firewall ▸ Aliases ▸ + (Add)**

| 필드 | 값 |
|---|---|
| Name | `FWMAP_GeoIP_BLOCK` |
| Type | **GeoIP** |
| Countries | Asia: **China(CN) · Hong Kong(HK) · Singapore(SG) · North Korea(KP) · Vietnam(VN) · Indonesia(ID)** / Europe: **Russia(RU) · Romania(RO) · Bulgaria(BG) · Moldova(MD)** |
| Description | 고위험 국가 대역 차단 (Firewall Map+ GeoIP 연동) |

- 저장 후 목록에서 **Apply** (초록색 버튼)를 눌러야 실제 반영됩니다.
- **업무상 허용해야 하는 국가가 있으면** 그 국가는 빼거나, 허용 규칙을 **차단 규칙보다 위**에 두세요. (예: 해외 협력사 VPN, 클라우드 리전)

### 4.4 WAN 차단 규칙 만들기

**Firewall ▸ Rules ▸ WAN ▸ + (Add)**

| 필드 | 값 |
|---|---|
| Action | **Block** (또는 Reject) |
| Interface | WAN |
| Direction | in |
| TCP/IP Version | IPv4 (+ IPv6도 막으려면 IPv4+IPv6로 별도 규칙 하나 더) |
| Protocol | Any |
| Source | `FWMAP_GeoIP_BLOCK` |
| Destination | any |
| **Log** | **✓ 체크** (Firewall Map+·로그에 보이려면 필수) |
| Description | `GeoIP 차단 — CN·HK·SG·RU·KP·VN·ID·RO·BG·MD` |

- 저장 후 **가장 위로 이동** → **Apply**

### 4.5 확인

- **Firewall ▸ Log Files ▸ Live View**: 출발지가 중국·러시아 등인 Block 로그가 보이는지 확인
- 7장에서 Firewall Map+를 설치하면 지도에 **빨간 점**(차단 시도)으로 표시됩니다.
- 차단이 안 될 때: ① 규칙 순서(허용 규칙보다 위인지) ② Log 체크 ③ GeoIP 별칭 마지막 업데이트 시각 ④ Maximum Table Entries ⑤ IPv6용 규칙 유무

---

## 5. Suricata IDS — 침입 시그니처 탐지

### 5.1 설치 · 기본 설정

1. **System ▸ Firmware ▸ Plugins** → `os-suricata` 설치
2. **Services ▸ Intrusion Detection ▸ Administration**
   - **Enabled**: ✓
   - **Capture mode**: 처음에는 **PCAP live mode (IDS)** — 경보만 냅니다. (IPS는 오탐으로 정상 트래픽이 막힐 수 있어 안정화 후에)
   - **Interfaces**: **LAN** 권장
     - WAN을 감시하면 NAT 이전 주소가 보여 내부 호스트를 식별하기 어렵습니다. WAN을 감시해야 하면 `Home networks`에 **WAN 공인 주소 대역**을 반드시 추가하세요.
   - Pattern matcher: Hyperscan이 있으면 Hyperscan, 없으면 기본(Aho–Corasick) 유지
   - Save

### 5.2 HOME_NET · 인터페이스별 설정 (버전에 따라 탭 위치가 다름)

- **Interfaces** 탭(또는 Administration의 Home networks): 내부 네트워크 대역을 지정
  - 예: `HOME_NET = 192.168.1.0/24` (여러 개면 `[192.168.1.0/24, 10.0.0.0/24]`)
  - `EXTERNAL_NET = !$HOME_NET` (또는 any)
- HOME_NET이 실제 내부 대역과 다르면 **경보가 하나도 뜨지 않습니다.** 가장 흔한 실수입니다.

### 5.3 룰셋 내려받기 · 활성화

1. **Download** 탭 → **ET Open** 체크 → **Download (Update)**
2. **Rules** 탭 → 카테고리 활성화 (전부 켜면 오탐 폭발 — 시작은 아래 정도만)
   - `emerging-scan` (스캔) · `emerging-malware` · `emerging-trojan` · `emerging-exploit` · `emerging-botcc` · `emerging-attack_response` · `emerging-dns`
   - 웹 서버를 운영하면 `emerging-web_server`, 일반 클라이언트는 `emerging-web_client`, `emerging-policy` 추가
3. **Policies** 탭: 정책(예: `IDS-alert-only`)에서 동작이 `alert`인지 확인
4. **Apply** → **Alerts** 탭에서 경보 확인

### 5.4 IPS(차단)로 올리려면 — 주의

- Capture mode를 **Netmap (IPS)** 또는 Divert (IPS)로 바꾸고, 룰/정책에서 `drop` 지정
- NIC가 netmap을 지원해야 하고, **하드웨어 오프로딩(TSO·LRO·CRC)을 끄세요**
- WAN IPS는 이미 기본 거부로 막히는 패킷을 또 막는 경우가 많아 효용이 작습니다. **LAN IDS + CrowdSec 자동 차단** 조합을 먼저 안정화하는 것을 권장합니다.

### 5.5 검증 (SSH · 콘솔 Shell)

```sh
service suricata status
ps aux | grep suricata            # 실행 인자에 감시 인터페이스가 보이는지
ls -l /usr/local/etc/suricata/rules | head
grep -c '^alert' /usr/local/etc/suricata/rules/emerging-*.rules
tail -f /var/log/suricata/eve.json | head
```

- Suricata가 켜져 있으면 Firewall Map+가 `/var/log/suricata/eve.json` 경보를 자동으로 읽어 지도에 표시합니다.
- **WAN 감시 시**: `Services ▸ Intrusion Detection ▸ Administration`의 `Home networks`에 WAN 주소(들)를 추가해야 대부분의 ET 룰이 매칭됩니다.

---

## 6. CrowdSec — WAN 포트 스캔 탐지 · 자동 차단

### 6.1 설치

1. **System ▸ Firmware ▸ Plugins** → 오른쪽 **Show community plugins** 체크 → **`os-crowdsec`** 설치
   - 함께 설치: `os-crowdsec` + `crowdsec` + `crowdsec-firewall-bouncer`
2. **Services ▸ CrowdSec ▸ Overview** — 세 서비스가 실행 중인지 확인
   - Log Processor(전 IDS) · LAPI · Remediation Component(전 IPS, firewall bouncer)
   - 기본 컬렉션: `crowdsecurity/freebsd`, `crowdsecurity/opnsense`
3. 서비스는 **플러그인이 관리**합니다. 터미널에서 `service crowdsec start` 등을 직접 하지 마세요.

### 6.2 설정 · 커뮤니티 블록리스트

- **Services ▸ CrowdSec ▸ Settings**: LAPI · Remediation 활성화 상태 확인(기본 켜짐)
- **CrowdSec 콘솔 등록(선택)**: https://app.crowdsec.net → enroll key → Overview의 Console 탭(또는 SSH `cscli console enroll <KEY>`). 콘솔에서 차단 목록·결정·동기화 상태를 볼 수 있습니다.
- **커뮤니티 블록리스트**: CrowdSec 콘솔에서 **Blocklist ▸ Community** 구독(무료). OPNsense 플러그인의 블록리스트 테이블(`crowdsec_blocklists`, `crowdsec6_blocklists`)에 반영되고, Firewall Map+는 이를 **CrowdSec** 위협 목록으로 인식합니다.
- 다른 블록리스트(프리미엄 등)는 콘솔 **Blocklist ▸ Integrations**에서 URL을 만들어 OPNsense **URL Table (IPs) 별칭**으로 연결할 수 있습니다.

### 6.3 차단 동작 확인

- **Services ▸ CrowdSec ▸ Decisions** 목록에서 현재 차단 결정 확인
- SSH(콘솔 shell):

```sh
cscli decisions list
cscli collections list
cscli bouncers list
```

- (선택) 테스트: `cscli decisions add -t ban -d 2m -i <테스트할 IP>` → 2분간 차단됩니다.
  **주의**: 지금 접속한 IP를 넣으면 SSH가 끊깁니다. 반드시 다른 경로(다른 IP·콘솔)로 접속 가능한 상태에서 하세요. 기본 차단 기간이 4시간이므로 브루트포스 테스트보다 이 방법이 안전합니다.
- 차단 규칙은 Firewall Map+에서 `CrowdSec (IPv4) in` 등으로 표시됩니다.

### 6.4 Firewall Map+ 연동

- Firewall Map+ 설정 ▸ **Security** ▸ **Use CrowdSec** ON(기본값)
- 플러그인 설치 시 Firewall Map+가 `firewallmap` bouncer를 자동 등록해 CrowdSec 결정 스트림을 15초 간격으로 따라갑니다. 로컬 LAPI를 못 쓰면 5분마다 `cscli`로 읽습니다.
- 결정이 있을 때 Firewall Map+ 상세 카드의 **CrowdSec 카드**에 시나리오(예: `ssh:bruteforce`), 차단 출처(로컬 탐지/커뮤니티/관리자), 만료 시각이 보입니다.

---

## 7. Dashboard Plus · Firewall Map+ 설치 및 위젯 설정

### 7.1 저장소 등록 · 플러그인 설치

OPNsense 콘솔에서 root로 로그인(또는 SSH root) 후:

```sh
fetch -qo - https://raw.githubusercontent.com/claudioguareschi/opnsense-dashboard-plus/packages/install.sh | sh
```

이 명령은 패키지 저장소 설정(`/usr/local/etc/pkg/repos/dashboard-plus.conf`)과 공개 서명 키를 추가합니다.

그다음:

- **System ▸ Firmware ▸ Plugins** 에서 `os-firewall-map`, `os-dashboard-plus` (선택 `os-vnstat-plus`) 설치
- 또는 쉘에서: `pkg install os-firewall-map os-dashboard-plus`
- 업데이트는 일반 펌웨어 업데이트와 함께 옵니다.
- 제거할 때는 플러그인을 지운 뒤 `/usr/local/etc/pkg/repos/dashboard-plus.conf` 와 `/usr/local/etc/pkg/keys/dashboard-plus-repository.pub` 도 삭제합니다.

### 7.2 무료 키 2개 (있으면 훨씬 좋아짐)

| 키 | 어디서 | 무엇에 쓰나 | 넣는 곳 |
|---|---|---|---|
| **MaxMind GeoLite2 라이선스 키** | MaxMind 콘솔 ▸ Manage License Keys | 도시 단위 위치, ASN(네트워크 이름) | GeoIP settings에 키가 이미 있으면 자동 사용. 없으면 Firewall Map ▸ Settings |
| **AbuseIPDB API 키** | abuseipdb.com ▸ API | 블랙리스트(10,000개, 100% confidence, 하루 1회) + Investigate 평판 | Reporting ▸ Firewall Map ▸ Settings |

- 키는 **write-only**입니다. 다시 표시되지 않고 로그에도 남지 않습니다. 키 필드를 비우고 저장하면 저장된 키가 유지되고, "Remove the stored key"를 체크해 지울 수 있습니다.
- 키가 없으면 Firewall Map+는 DB-IP Lite(무료, 정확도 낮음)로 지오로케이션을 합니다.

### 7.3 위젯 추가 · 전체 화면

- **Lobby Dashboard ▸ Add widget(+)** ▸ **Firewall Map** 선택 → 위젯으로 배치
- 위젯 오른쪽 위 확장 아이콘 또는 **Reporting ▸ Firewall Map ▸ Map** (`/ui/firewallmap`) → 전체 화면

### 7.4 설정 (Reporting ▸ Firewall Map ▸ Settings — 4개 탭, 변경 후 Apply)

| 탭 | 핵심 항목 |
|---|---|
| **General** | Record in the background(위젯이 있으면 지도 없이도 위협 기록) · Maximum flows on the map(기본 150, 25~1000) · Country blocklists(GeoIP 별칭, 예: `FWMAP_GeoIP_BLOCK`) · Firewall map location(자동 — WAN 공인 IP 지오로케이션, 수동 좌표 가능) |
| **Geolocation** | MaxMind GeoLite2 / DB-IP 선택, 라이선스 키, 업데이트 주기 |
| **Security** | **Threat lists** — Spamhaus DROP · Emerging Threats compromised hosts · FireHOL level 1/2 · CINS Army · IPsum level 3 (+ AbuseIPDB, CrowdSec) / **Maintain blocklist aliases** — `FWMAP_*` 별칭 자동 생성(직접 만든 WAN 차단 규칙에 연결하면 실제 차단) / **Use CrowdSec** ON / AbuseIPDB API 키 |
| **Profiles** | Balanced(기본) · Bandwidth · Connections · Security 중 활성 프로필 선택. 복제해 사용자 프로필·우선순위 가중치 조정 |

> **Threat list는 "표시"만 합니다.** 실제 차단은 `FWMAP_*` 별칭을 쓰는 **내 차단 규칙**을 만들어야 일어납니다. GeoIP는 4장의 `FWMAP_GeoIP_BLOCK` WAN 규칙이 그 역할을 합니다.

### 7.5 화면 읽는 법

- **아크(연결선)**: 초록 = 아웃바운드(안에서 시작), 주황 = 인바운드(밖에서 시작), 회색 = 양방향
- **빨간 점**: 방화벽이 차단한 연결 시도 (필터 로그에서)
- **크림슨(진홍)**: 위협 목록·AbuseIPDB 75% 이상·감시 목록(`FWMAP_Watchlist`)·Suricata 심각도 1~2 경보
- **Suricata 경보**: IDS 서비스가 돌면 경보가 해당 주소에 표시됨
- **필터**: traffic(all / allowed / blocked / threats that got through / IDS alerts) · service · interface · inside host · country · network(ASN)
- **Top talkers**: host / country / network + 스파크라인 (클릭 → 필터)
- **Threats 패널**: *Passed / reached host*(기본, 통과한 것 — 먼저 볼 것) · Blocked by firewall · Dropped by IPS · All · Reviewed · Dismissed. 조사·메모·검토/무시·Block…
- **Snapshots**: 카메라 버튼 → 최대 5,000개 흐름 저장, 50개·30일·100MB 보관. 스냅샷 모드에서 메모·JSON 다운로드
- **Investigate**: RDAP 등록정보, RIPEstat 라우팅, (키가 있으면) AbuseIPDB 평판

### 7.6 이 저장소의 웹 대시보드(Firewall Map+ 스타일)와 연결

이 패키지에 함께 들어 있는 `site/` 웹 앱은 Firewall Map+의 화면 구성에 영감을 받아 **독립적으로 구현한** 별도 보안 관제 대시보드입니다. GitHub Pages에 배포되어 있으며, 두 모드로 동작합니다.

| 모드 | 데이터 | 방법 |
|---|---|---|
| **데모 모드** (기본) | 시연용 합성 데이터 (RFC 5737 문서용 IP, 합성 ASN) | 그냥 열면 됩니다 |
| **실서버 모드 (LIVE)** | OPNsense 실제 방화벽 로그 | `tools/opnsense-bridge.mjs` 로컬 브리지 |

**실서버 연결 순서**

1. OPNsense에서 **읽기 전용 API 키** 발급: **System ▸ Access ▸ Users** → 전용 사용자(관리자 아님, 최소 권한) → 사용자 편집 화면 아래 **API keys** → Key·Secret 생성 (Secret은 한 번만 표시)
2. 방화벽에 닿는 내 PC에서 브리지 실행:

```sh
OPN_URL=https://192.168.1.1 \
OPN_KEY=<API Key> \
OPN_SECRET=<API Secret> \
node tools/opnsense-bridge.mjs
# 기본 127.0.0.1:8787 에서만 듣습니다. 자체 서명 인증서면 OPN_TLS_INSECURE=1 추가(로컬 LAN 전용)
```

3. 대시보드 상단 **API 연결** → **로컬 브리지** → 주소 `http://127.0.0.1:8787` → **연결 테스트**
4. 연결되면 배지가 **LIVE · 실서버**로 바뀌고 방화벽 로그가 화면에 흐릅니다. **데모 모드로 되돌리기** 버튼으로 언제든 복귀합니다.

**왜 브리지인가?** 브라우저(HTTPS 페이지)에서 OPNsense API(사설 IP·자체 서명 인증서)를 직접 부르면 **CORS · 혼합 콘텐츠 · 인증서** 오류에 막힙니다. 브리지는 `127.0.0.1`에서만 듣고, 허용 출처(`https://changgi.github.io` + 로컬 개발)만 CORS로 허용하며, 키는 브리지 환경변수에만 둡니다.

| 대시보드가 읽는 것 | OPNsense API (예) |
|---|---|
| 방화벽 로그 | `GET /api/diagnostics/firewall/log` |
| 인터페이스 통계 | `GET /api/diagnostics/interface/getInterfaceStatistics` |
| Suricata 경보 | OPNsense IDS API (버전별 경로 상이) |
| CrowdSec 차단 결정 | `GET /api/crowdsec/crowdsec/decisions/…` (플러그인) |

> 경로는 설치된 OPNsense·플러그인 버전에 따라 다를 수 있습니다. 브리지의 `/api/firewall/log`는 OPNsense 응답을 정규화해 돌려줍니다.

---

## 8. 백업 · 롤백

### 8.1 변경 전 백업 (습관)

- **System ▸ Configuration ▸ Backups** → **Download configuration**
  - 비밀번호 암호화 옵션을 켜세요. (설정 파일에 각종 키·비밀번호가 들어 있습니다)
  - RRD 통계 포함 여부는 선택
- 백업 파일은 오프라인/암호화된 곳에 보관합니다.

### 8.2 히스토리로 되돌리기

- **System ▸ Configuration ▸ History**: 버전별 변경 내용(diff) 확인, **Revert to this backup**, 다운로드, 삭제
- 되돌린 뒤에는 서비스가 자동 재시작되지 않으므로 **재부팅**을 권장합니다.

### 8.3 자동 백업 (선택)

- Backups에서 **SSH/SFTP 백업**, **Git 백업**(설정 변경을 Git으로 추적), **Nextcloud/클라우드 백업**을 설정할 수 있습니다.
- 정기 백업을 최소 1개 이상(예: 주 1회) 걸어 두세요.

### 8.4 ZFS 부트 환경 · 롤백 순서

- **System ▸ Firmware ▸ Boot Environments** (버전에 따라 System ▸ Settings 메뉴): 업그레이드 전 현재 환경을 스냅샷 → 문제 시 이전 부트 환경으로 부팅
- **롤백 순서**
  1. 직후 문제 → History의 직전 백업으로 Revert → 재부팅
  2. 부팅 불가·설정 꼬임 → 콘솔(물리 키보드·모니터) 로그인 → 부트 환경 선택 또는 옵션 **8) Shell**
  3. 최악의 경우 → 콘솔 옵션 **4) Reset to factory defaults** 후 백업 복원 (복원 시 "Exclude console settings" 옵션 확인)

---

## 9. 원격 접속 — Tailscale · WireGuard · Lockout 방지

### 9.1 원칙

- **WAN에 관리 UI(443)·SSH(22) 포트를 열지 않습니다.**
- 원격 관리가 필요하면 **VPN 오버레이(Tailscale 또는 WireGuard)** 로만 들어옵니다.
- 굳이 WAN에 열어야 하면: GeoIP 화이트리스트(한국만) · 2단계 인증 · 강한 비밀번호 · CrowdSec 활성. 그래도 권장하지 않습니다.

### 9.2 Tailscale (가장 쉬움)

2. **System ▸ Firmware ▸ Plugins** → `os-tailscale` 설치
3. **Services ▸ Tailscale** → Enable → Auth key(또는 로그인 URL) 입력 → 시작
4. Tailscale 콘솔에서 기기 확인 → `https://100.x.y.z` 또는 MagicDNS 이름으로 접속
5. 주의: tailnet ACL로 본인 기기만 허용, 키 만료 주기 관리

### 9.3 WireGuard (직접 운영)

1. `os-wireguard` 플러그인(최근 버전은 기본 포함) → **VPN ▸ WireGuard**
2. Local(서버 키) → Peers(클라이언트 공개키, AllowedIPs `10.x.x.x/24`) → Instances(인터페이스 wg0, listen port 51820)
3. **Firewall ▸ Rules ▸ WAN**: UDP 51820만 허용하는 규칙 (그 외 WAN 인바운드 비활성 유지)
4. 클라이언트 앱(Windows/Mac/iPhone)에서 peer 설정 후 접속 → 내부 IP(`192.168.1.1`)로 관리 UI 접근
5. 주의: UDP 포트 최소 개방, 키 교체 계획, DNS를 내부 리졸버로 지정

### 9.4 Lockout(자기 차단) 방지 7계명

1. 변경 전 **config.xml 백업**
2. LAN **Anti-Lockout Rule** 유지
3. WAN 관리 접근 규칙을 만들지 않는다
4. 원격 작업은 VPN/Tailscale로
5. 물리 콘솔(모니터·키보드) 접근 경로 확보
6. 예약·자동화 규칙이 내 IP를 막지 않는지 확인
7. CrowdSec이 내 IP를 밴했다면: 다른 IP/콘솔에서 `cscli decisions delete -i <IP>` (안전한 테스트: `cscli decisions add -t ban -d 2m -i <내 IP>`)

---

## 10. 최종 점검 체크리스트

- [ ] WAN = 차단 기본, LAN = 허용 기본 + Anti-Lockout 유지
- [ ] GeoIP: MaxMind URL · `FWMAP_GeoIP_BLOCK` 10개국 · WAN Block 규칙 **최상단** · Log ✓
- [ ] Suricata: Enabled · Capture mode IDS · LAN 감시 · HOME_NET 정확 · ET Open Download · Rules 활성 · Alerts 표시
- [ ] CrowdSec: Overview 3서비스 실행 · Decisions 표시 · 커뮤니티 블록리스트 구독 · Firewall Map Settings ▸ Use CrowdSec ON
- [ ] opnsense-dashboard-plus: 저장소 등록 · `os-firewall-map` + `os-dashboard-plus` 설치 · Firewall Map 위젯 표시
- [ ] Firewall Map+: GeoLite2/AbuseIPDB 키 · Threat lists · Maintain blocklist aliases(→ WAN 차단 규칙에 연결) · Profiles 확인
- [ ] 백업: config.xml 수동 백업 + 자동 백업 + 부트 환경
- [ ] 원격: VPN/Tailscale 접속 확인 · **WAN에 443/22가 닫혀 있는지** 외부에서 `nmap -Pn -p 22,443 <공인 IP>` 또는 ShieldsUP로 확인
- [ ] Lockout 시 복구 절차(백업 revert·콘솔) 숙지

---

## 11. 문제 해결 FAQ

| 증상 | 원인 | 조치 |
|---|---|---|
| GeoIP 오류: "configure a source in the GeoIP settings tab" / 별칭이 비어 있음 | URL 없음·키 오타·`.tar.gz` URL | `.zip` URL인지 확인 → Apply → 마지막 업데이트 시각 확인 |
| 국가 차단했는데 차단 로그가 없다 | 규칙 순서(허용이 위) · Log 미체크 · IPv6 별칭 누락 | WAN 규칙 최상단 · Log ✓ · IPv6 규칙 추가 |
| GeoIP DB 업데이트 실패 | 키가 GeoIP Update용으로 발급됨 · 네트워크/DNS | 키를 "No"로 다시 생성 · 브라우저에서 URL로 zip 다운로드 테스트 |
| Suricata 설치했는데 경보 0건 | 룰 카테고리 미활성 · HOME_NET 불일치 · WAN 감시 시 공인 대역 누락 | Rules 활성 · Interfaces/HOME_NET 확인 · WAN 대역 추가 |
| Suricata가 트래픽을 막는다(IPS) | 오탐 · 정책 drop | IDS 모드로 되돌리기 · 해당 sid 예외 · 정책에서 alert만 |
| CrowdSec 차단이 안 된다 | Remediation 꺼짐 · Decisions 없음 · 커뮤니티 미구독 | Overview 3서비스 확인 · Decisions/Settings · 콘솔 구독 |
| Firewall Map 지도가 비어 있다 | 위젯/페이지 미오픈 · collector 정지 · MaxMind 업데이트 실패 | Reporting ▸ Firewall Map ▸ Status 확인(Update now) · `configctl firewallmap collector selftest` |
| Threat 목록에 보이지만 안 막힌다 | Threat list는 표시만 함 | `Maintain blocklist aliases` → `FWMAP_*` 별칭을 쓰는 WAN Block 규칙 만들기 |
| 관리 UI 접속 불가(lockout) | WAN 규칙·LAN 규칙·CrowdSec 밴 | 물리 콘솔 → 8) Shell 또는 부트 환경/백업 복원. 최후 수단으로만 `pfctl -d`(필터 일시 해제) 후 즉시 규칙 복구 |
| opnsense-dashboard-plus 설치 실패 | 인터넷/DNS · 저장소 서명 | 네트워크 확인 · `pkg update` · install 명령 재실행 · 플러그인 목록 새로고침 |
| 대시보드에 API 키를 입력하라고 한다 | 직접 연결은 CORS에 막힘 | `tools/opnsense-bridge.mjs` 로컬 브리지 사용 — 키는 브리지 환경변수에만 |

---

## 12. 부록

### A. 콘솔 메뉴 빠른 참조

| 번호 | 메뉴 | 쓸 때 |
|---|---|---|
| 1 | Assign interfaces | NIC → WAN/LAN 배정 |
| 2 | Set interface IP address | LAN IP·DHCP 설정 |
| 4 | Reset to factory defaults | 최후의 복구 |
| 8 | Shell | 긴급 조치, `cscli`, `configctl` |

### B. 자주 쓰는 명령 (SSH root 또는 콘솔 Shell)

```sh
# 방화벽 상태
pfctl -s rules | head -40
pfctl -t FWMAP_GeoIP_BLOCK -T show | wc -l     # GeoIP 별칭 테이블 크기

# Suricata
service suricata status
tail -f /var/log/suricata/eve.json | head

# CrowdSec
cscli decisions list
cscli collections list
cscli bouncers list

# Firewall Map+
configctl firewallmap collector selftest
service -l | grep -i firewallmap || true

# OPNsense 설정/서비스
configctl -h | head
service -e | head
```

### C. 포트 요약

| 포트 | 위치 | 용도 |
|---|---|---|
| 443/tcp, 22/tcp | LAN만 | OPNsense 관리 UI·SSH — **WAN에 열지 않음** |
| 53/udp·tcp, 67/udp, 68/udp | LAN | Unbound DNS, DHCP |
| 51820/udp | WAN (선택) | WireGuard (Tailscale을 쓰면 필요 없음) |
| 80/443/… | WAN (선택) | 포트 포워드 (공개 서비스가 있을 때만) |

### D. 참고 링크

- OPNsense 문서 — Intrusion Prevention System (Suricata): https://docs.opnsense.org/manual/ips.html
- OPNsense 문서 — MaxMind GeoIP 설정: https://docs.opnsense.org/manual/how-tos/maxmind_geo_ip.html
- OPNsense 문서 — Aliases(GeoIP): https://docs.opnsense.org/manual/aliases.html
- OPNsense 문서 — Configuration / Backups: https://docs.opnsense.org/manual/backups.html
- CrowdSec — OPNsense 플러그인 설치: https://docs.crowdsec.net/docs/getting_started/install_crowdsec_opnsense/
- CrowdSec — OPNsense 블록리스트 통합: https://docs.crowdsec.net/u/integrations/opnsense/
- opnsense-dashboard-plus (참고 프로젝트): https://github.com/claudioguareschi/opnsense-dashboard-plus
- Natural Earth (지도 데이터, public domain): https://github.com/nvkelso/natural-earth-vector

### E. 이 패키지 파일 안내

| 파일 | 내용 |
|---|---|
| `OPNsense_구축_런북.md` / `.pdf` | 이 문서 |
| `reference/opnsense-dashboard-plus-분석.md` | 참고 프로젝트 기능·구조 분석 |
| `site/` | Firewall Map+ 스타일 웹 대시보드 소스 (GitHub Pages 배포본과 동일) |
| `site/tools/opnsense-bridge.mjs` | 실서버 연결용 로컬 브리지 (Node 18+, 의존성 0) |
| `scripts/opnsense_health_audit.sh` | 구축 후 읽기 전용 점검 스크립트 (설정을 바꾸지 않음) |
| `scripts/build_map_data.py` | 세계·한국 지도 SVG 데이터 생성기 |
| `scripts/qa_dashboard.py` | 대시보드 Playwright 실검수 (27개 항목) |
| `screenshots/` | 대시보드 스크린샷 (데스크톱·모바일·한국 지도·API 모달·LIVE 모드) |
| `qa-report.json` · `reports/design-17/` | 검수 결과 · 디자인 17선 감사 리포트 |

---

> **면책** — 이 문서는 OPNsense Community Edition 기준의 실무 안내입니다. OPNsense·Suricata·CrowdSec은 각 소유자의 상표이며 이 자료는 공식 문서가 아닙니다. 방화벽 변경은 항상 백업 후 진행하고, 실제 운영 전에는 테스트 환경에서 먼저 검증하세요.
