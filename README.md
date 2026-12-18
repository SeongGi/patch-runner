# patch-runner

서버에 설치된 패키지(apt, dnf)의 보안 업데이트와 컨테이너 이미지 갱신을 웹 화면의 버튼으로 실행합니다. 화면은 요청만 남기고 실제 실행은 관리 호스트 한 대의 cron이 고정된 명령으로 합니다. 컨테이너 갱신은 실패하면 자동으로 되돌립니다.

![장비 카드와 진행 중인 작업](docs/screenshots/overview.png)

설치는 아래 [설치](#설치)를, 화면 사용법은 [사용 설명](docs/USAGE.md)을 보십시오.

## 무엇을 하나요

**조회**
- SSH로 각 서버의 보류 중인 보안 업데이트와 일반 업데이트, 재부팅 필요 여부, 자동 업데이트 엔진(unattended-upgrades, dnf-automatic)의 상태를 읽습니다. 조회에는 읽기 전용 명령만 씁니다.
- 관리 호스트가 macOS이면 설치된 Homebrew와 macOS의 업데이트 목록도 읽습니다. 화면은 목록과 터미널 명령만 보이고 설치하지 않습니다. Homebrew의 목록 파일이 36시간보다 오래됐으면 건수를 모르는 것으로 둡니다.
- 컨테이너마다 레지스트리의 새 이미지가 있는지 digest로 비교합니다. 직접 빌드한 이미지, digest로 고정한 이미지, compose 밖에서 띄운 컨테이너는 이유와 함께 따로 표시하고 갱신 버튼을 주지 않습니다.
- CISA KEV(실제 공격에 쓰인 취약점 목록)의 최근 항목을 받아 장비에 있는 소프트웨어와 맞춰 봅니다. Synology DSM은 장비 버전을 읽어 NVD의 수정 버전과 비교합니다.

**실행** (화면 버튼 → 요청 파일 → 큐에서 하나씩)
- OS 보안 업데이트, 전체 업데이트, 재부팅
- 컨테이너 이미지 갱신: 롤백 태그 → 새 이미지 받기 → 다시 띄우기 → 상태와 도메인 확인 → 나쁘면 되돌리기
- 컨테이너 태그 변경: 취약하다고 판정된 컨테이너의 태그가 고정돼 있고 관리 호스트(`local_node`)에서 돌면 compose 파일의 image 태그 한 줄을 같은 major.minor 안의 수정판으로 바꿔 다시 띄웁니다. 다시 띄우기 전에 실패하면 파일만 되돌리고 다시 띄운 뒤 실패하면 파일을 되돌린 다음 컨테이너를 이전 이미지로 되돌립니다. 파일을 되돌리지 못하면 컨테이너는 그대로 두고 백업 위치를 알립니다. 시간 초과로 상태를 확인하지 못했거나 그 사이 파일이 다른 내용으로 바뀌었으면 손대지 않고 백업 위치만 알립니다. 새 버전이 데이터 구조를 바꾸면 되돌린 옛 버전이 그 데이터를 읽지 못할 수 있습니다(데이터는 백업하지 않습니다).
- 전체 다시 조회, 취약점 "조치함" 표시

**진행 표시**: 단계, 백분율, 로그 끝 줄, 경과 시간을 2초마다 갱신합니다.

## 구조

```
브라우저
  │ HTTPS
  ▼
로그인 게이트 (예: oauth2-proxy)      ← 허용한 계정만 지나갑니다
  │ 고정 내부 주소에서 X-Forwarded-Email 헤더와 함께
  ▼
web/patch.py  ── 읽기 ──▶  state/*.json   ◀── 쓰기 ──  scripts/patch/patchd.py (cron)
  │                                                         │
  └── 쓰기 ──▶  state/web-requests/<id>.json  ── 읽기 ──────┘
                                                            │ SSH (키는 관리 호스트에만)
                                                            ▼
                                                   서버들 (apt 또는 dnf, systemd)
```

- `scripts/patch/patchd.py`: 조회, 알림, 요청 실행을 모두 맡는 한 파일입니다. 표준 라이브러리만 씁니다.
- `web/patch.py`: 상태 파일을 읽어 화면에 주고 버튼 요청을 요청 파일 하나로 남깁니다. 서버에 접속하지 않습니다.
- `web/patch.html`: 화면 한 장입니다. 외부 스크립트나 글꼴을 쓰지 않습니다.

## 보안 설계

이 도구는 서버 여러 대에 root로 명령을 내리는 경로를 웹에 연결합니다. 그래서 다음 원칙으로 만들었습니다.

1. **화면에는 실행 권한이 없습니다.** `patch.py`는 요청 파일을 쓰는 것 말고는 아무것도 하지 않습니다. 웹 컨테이너가 뚫려도 SSH 키와 Docker 소켓은 그 안에 없습니다.
2. **명령은 코드에 고정돼 있습니다.** 서버에서 도는 본문은 모두 `patchd.py` 안의 상수입니다. 요청에서 읽는 값은 동작 이름과 대상 같은 정해진 값뿐이고 정규식과 지금 상태 파일에 대조한 뒤에만 씁니다. 버튼이 꺼져 있어야 할 요청(예: 보류 업데이트가 없는 서버의 업데이트)은 서버 쪽에서 다시 거절합니다.
3. **게이트를 믿되 한 번 더 확인합니다.** `patch.py`는 신뢰하는 프록시 주소에서 온 요청만 받습니다. 게이트가 넘긴 이메일은 자기 허용 목록과 다시 대조하고 POST는 Origin을 확인합니다. 게이트 설정에 "모든 도메인 허용" 같은 값이 섞여 허용 목록이 무시되는 실수가 실제로 있었기 때문입니다. 신뢰 주소나 허용 출처를 설정하지 않으면 모든 요청을 거절합니다.
4. **실패하면 되돌립니다.** 컨테이너 갱신은 이전 이미지에 롤백 태그를 붙인 뒤 시작하고, 다시 띄운 뒤 상태와 헬스체크와 연결된 도메인 응답을 확인해 나쁘면 이전 이미지로 되돌립니다. OS 패키지는 자동으로 되돌리지 않으며 화면이 이 점을 확인 창에 적습니다.
5. **재부팅은 승인을 받습니다.** 재부팅 요청은 바로 실행하지 않고 승인 파일(`state/approvals/`)이 생긴 뒤에 실행합니다. 텔레그램 봇을 쓰면 버튼으로 승인할 수 있고 봇 없이 파일을 직접 써도 됩니다.
6. **원격 출력은 그대로 보여 주지 않습니다.** 서버에서 온 글은 정해진 형식에 맞는 것만 상태 파일과 화면에 들어갑니다. 화면은 모든 값을 `textContent`로만 넣습니다.
7. **화면 접속에 관련된 컨테이너는 경고합니다.** 게이트, 리버스 프록시, 대시보드처럼 갱신하는 동안 화면이 끊길 수 있는 컨테이너는 주의 표시를 붙입니다. 화면이 끊겨도 작업과 되돌리기는 관리 호스트에서 끝까지 진행됩니다.

### 알아 두어야 할 위험

- patchd는 고정 스크립트를 `systemd-run`으로 root 권한으로 실행합니다. 그래서 서버의 sudo 권한을 명령 몇 개로 좁혀도 실질적으로 root와 같습니다. `setup`이 안내하는 sudoers 줄(`<계정> ALL=(root) NOPASSWD: ALL`)은 이 사실을 숨기지 않으려고 그렇게 씁니다.
- 결국 **관리 호스트와 그 SSH 키가 모든 서버의 root 열쇠**입니다. 키는 암호 없는 전용 키를 관리 호스트 한 대에만 두고, 관리 호스트는 외부에 포트를 열지 않는 것을 권합니다.
- 태그 변경은 관리 호스트(`local_node`)의 compose 파일 한 줄을 바꿉니다. 원본은 `~/.local/share/secdash-patchd/retag-backup/`에 백업하고 같은 major.minor 안의 수정판으로만 바꿉니다. `-security-NN` 보안판은 번호가 해당 취약점의 수정판인지 확인하지 않습니다. Git이 추적하는 파일이면 바뀐 내용을 직접 커밋하십시오.
- 화면은 반드시 로그인 게이트 뒤에 두십시오. `patch.py` 자체에는 로그인 기능이 없습니다.

## 요구 사항

- 관리 호스트: macOS 또는 Linux, Python 3.9 이상, OpenSSH 클라이언트, cron. 컨테이너 갱신과 화면을 쓰려면 Docker와 Docker Compose.
- 서버: apt(Debian, Ubuntu) 또는 dnf(Oracle Linux, RHEL 계열) 리눅스, systemd, 암호 없는 sudo.
- 화면: 이메일 헤더를 넘겨 주는 로그인 게이트(예: oauth2-proxy)와 리버스 프록시.

## 설치

아래 명령은 모두 **관리 호스트**(patchd를 돌릴 컴퓨터 한 대)에서 실행합니다. 예시의 `web1`과 `deploy@203.0.113.21`은 자기 서버의 이름과 접속 계정으로 바꿉니다.

### 1. 저장소 받기

```sh
git clone https://github.com/SeongGi/patch-runner.git
cd patch-runner
cp config/assets.example.yml config/assets.yml
cp config/patchd.example.json config/patchd.json   # 선택. 기본값만 들어 있습니다
```

`config/assets.yml`의 예시 노드(`edge`, `web1`, `db1`, `nas`)와 `software`, `domains` 항목은 **모두 지우거나 자기 값으로 바꾸십시오.** 남겨 두면 patchd가 없는 주소에 접속을 시도하느라 매번 시간이 걸리고 화면에 "조치 필요" 카드가 뜹니다.

### 2. 서버마다 접속 키 만들기와 점검

서버 한 대마다 암호 없는 전용 키를 만들고 서버에 등록합니다. cron에는 ssh-agent가 없어 암호가 걸린 키는 쓸 수 없습니다.

```sh
ssh-keygen -t ed25519 -f ~/.ssh/patchd_web1 -N "" -C patchd-web1
ssh-copy-id -i ~/.ssh/patchd_web1.pub deploy@203.0.113.21
```

처음 접속하는 서버라면 호스트 키를 먼저 등록해야 합니다. 서버 콘솔에서 확인한 지문과 `ssh-keyscan -t ed25519 203.0.113.21 | ssh-keygen -lf -`의 결과가 같으면, 직접 한 번 접속하거나 `ssh-keyscan -t ed25519 203.0.113.21 >> ~/.ssh/known_hosts`로 등록합니다.

그다음 `setup`으로 점검합니다. `setup`은 서버나 설정 파일에 아무것도 쓰지 않고 점검 결과와 고칠 방법만 출력합니다.

```sh
python3 scripts/patch/patchd.py setup --id web1 --ssh deploy@203.0.113.21 --key ~/.ssh/patchd_web1
```

실패한 항목이 있으면 고칠 방법(공개 키 등록 명령, sudoers 줄과 넣는 명령 등)을 함께 출력합니다. 고친 뒤 같은 명령을 다시 실행합니다. `--json`을 붙이면 같은 결과를 JSON으로 냅니다.

### 3. 접속 별칭 만들기

patchd는 cron에서 `ssh <노드 id>`로 접속하므로 키는 `~/.ssh/config`의 별칭으로 알려 줘야 합니다. `setup`이 출력한 Host 묶음을 `~/.ssh/config`에 넣습니다.

```
Host web1
  HostName 203.0.113.21
  User deploy
  IdentityFile ~/.ssh/patchd_web1
  IdentitiesOnly yes
```

그리고 `--key` 없이 다시 점검합니다. 모두 통과하면 끝에 나온 노드 조각을 `config/assets.yml`의 `nodes`에 넣습니다.

```sh
python3 scripts/patch/patchd.py setup --id web1 --ssh deploy@203.0.113.21
```
```
서버 연동 점검: web1 (deploy@203.0.113.21)
  ✓ SSH 접속            deploy@203.0.113.21
  ✓ 접속 계정           deploy
  - 키 암호             --key 없음
  ✓ 암호 없는 sudo
  ✓ systemd-run
  ✓ 패키지 관리자       apt (Ubuntu 24.04.1 LTS, x86_64)
  - Docker              없음(해당 없음)
  ✓ patchd 조회         보안 2, 일반 14, 자동 업데이트 켜짐, 재부팅 필요 없음
  ✓ 접속 별칭           별칭 web1
```

서버마다 2~3단계를 되풀이합니다.

화면이 뜬 뒤에는 `/patch` 화면의 "서버 추가" 버튼으로도 같은 점검을 할 수 있습니다. 화면은 요청 파일만 남기고 cron의 `patchd.py jobs`가 `setup`과 같은 코드로 점검한 뒤 결과와 복사할 조각을 보여 줍니다. 화면에서는 루프백과 링크로컬 주소를 받지 않고 키는 `~/.ssh/patchd_<id>`만 고를 수 있습니다.

### 4. cron 등록

```sh
scripts/patch/install-cron.sh
```

매일 04:40 조회와 알림, 5분마다 재부팅 승인 처리, 매분 화면 요청 실행이 등록됩니다. 스크립트는 저장소의 `patchd.py`와 설정을 **실행 사본** `~/.local/share/secdash-patchd`에 복사해 거기서 돌립니다(macOS의 cron이 데스크톱 같은 보호 폴더를 읽지 못하기 때문입니다). 그래서:

- 설정(`assets.yml`, `patchd.json`)을 고친 뒤에는 `scripts/patch/install-cron.sh --sync`로 사본을 맞춥니다.
- 상태 파일은 `~/.local/share/secdash-patchd/state`에 쌓입니다. 스크립트가 끝에 이 경로를 출력합니다. 저장소 안의 `state/`가 아닙니다.
- cron은 Python을 절대 경로로 부릅니다. `/usr/bin/python3`가 없으면 `PATH`의 `python3`를 찾고, 3.9 이상을 찾지 못하면 멈춥니다. 다른 Python을 쓰려면 `SECDASH_PYTHON=/절대/경로/python3 scripts/patch/install-cron.sh`로 실행합니다.
- 실행 사본 위치는 `SECDASH_PATCHD_HOME`으로 바꿀 수 있습니다. 지우려면 `install-cron.sh --uninstall`을 실행합니다(사본 폴더는 남깁니다).

첫 조회를 바로 보려면 `cd ~/.local/share/secdash-patchd && python3 scripts/patch/patchd.py run`을 한 번 실행합니다.

### 5. 화면 띄우기

화면은 Docker Compose로 띄우고 반드시 로그인 게이트 뒤에 둡니다. `web/docker-compose.example.yml`에 게이트(oauth2-proxy)와 화면 서비스가 함께 들어 있습니다.

```sh
cd web
cp docker-compose.example.yml docker-compose.yml
cp ui.example.json ui.json
echo "you@example.com" > allowed-emails.txt
echo "PATCHD_STATE=$HOME/.local/share/secdash-patchd/state" > .env
```

`gate.env`에는 로그인 제공자(예: GitHub OAuth 앱)에서 받은 값과 쿠키 비밀값을 넣습니다.

```
OAUTH2_PROXY_CLIENT_ID=<OAuth 앱의 client id>
OAUTH2_PROXY_CLIENT_SECRET=<OAuth 앱의 client secret>
OAUTH2_PROXY_COOKIE_SECRET=<python3 -c 'import secrets; print(secrets.token_urlsafe(24))'의 출력>
```

`docker-compose.yml`의 `patch.example.com`을 화면 주소로 바꾸고 `docker compose up -d`로 띄웁니다. 게이트는 `127.0.0.1:4180`에서 기다리므로 같은 호스트의 리버스 프록시(nginx, Traefik 등)가 HTTPS로 받아 이 주소로 넘기게 합니다. 화면은 `https://patch.example.com/patch`에서 열립니다(경로 `/patch`). 주소 뒤에 `/patch`를 붙이지 않으면 404가 납니다.

`ui.json`의 `devices`는 노드 id(`assets.yml`의 `id`)를 키로 화면 이름과 부제와 아이콘을 정합니다. 예시의 `mgmt`, `edge`, `web1` 등은 자기 노드 id로 바꾸거나 지웁니다. 없는 노드는 id를 그대로 보여 줍니다.

`TRUSTED_PROXY`(게이트 컨테이너의 고정 주소)와 `ALLOWED_ORIGIN`(화면 주소)은 반드시 맞게 넣으십시오. 둘 중 하나라도 비거나 틀리면 화면이 모든 요청을 거절합니다.

## 설정

**`config/assets.yml`**: 장비 목록입니다. 노드마다 `id`, `ssh`(계정@주소)를 적고 필요하면 켜지는 시간(`schedule`)과 장비 버전 읽기(`version_probe`)를 적습니다. `software`는 KEV 항목과 맞춰 볼 제품 이름입니다. 컨테이너로 도는 제품에는 `images`(이미지 저장소 이름 목록)와 `cpe`(NVD의 `vendor:product`)를 함께 적으면 이미지 태그의 버전을 NVD 영향 범위와 비교해 patched, vulnerable, unknown으로 판정합니다. 그리고 `domains`는 갱신 뒤 응답을 확인할 도메인입니다. 예시 파일의 주석을 보십시오.

**`config/patchd.json`** (선택)

| 키 | 뜻 | 기본값 |
|---|---|---|
| `local_node` | patchd가 도는 호스트 자신의 노드 id. 이 노드의 컨테이너는 SSH 없이 로컬 Docker로 다룹니다. | `null` |
| `proxy_node` | 모든 도메인이 지나는 리버스 프록시 노드 id. 이 노드를 재부팅하면 모든 도메인의 응답을 확인합니다. | `null` |
| `timezone` | `schedule`에 시간대가 없을 때 쓰는 시간대 | `"UTC"` |
| `cli_image` | 컨테이너 안에서 compose를 돌릴 때 쓰는 docker CLI 이미지(digest 고정 권장) | 코드의 기본값 |
| `caution.name_prefixes`, `caution.image_contains` | 화면 접속에 관련된 컨테이너를 고르는 규칙 | 빈 목록 |
| `stop_protect` | 컨테이너 중지 버튼에서 뺄 compose project 이름 목록. 화면과 로그인 게이트가 든 project를 넣습니다. `null`이면 중지 기능이 꺼집니다. 빈 목록이면 주의 표시 컨테이너를 뺀 모든 project를 멈출 수 있습니다. | `null` |
| `telegram_env` | 텔레그램 봇 토큰과 chat id를 담은 파일 경로 | `~/.config/patch-runner/telegram.env` |
| `health_units` | 재부팅 전후에 상태를 비교할 systemd 유닛 이름 목록(최대 10개) | 빈 목록 |
| `health_nft_table` | 재부팅 전후에 있는지 비교할 nft `inet` 표 이름. 없으면 이 점검을 하지 않습니다. | `null` |

**`web/ui.json`** (선택): 화면에 보일 장비 이름과 부제와 아이콘, 앱 표시 이름, 주의 문구, 관리 호스트 이름입니다. 없으면 노드 id와 컨테이너 이름을 그대로 보여 줍니다.

## 명령

| 명령 | 하는 일 |
|---|---|
| `patchd.py scan` | 서버 패치 상태를 조회합니다 |
| `patchd.py images` | 컨테이너 이미지의 새 버전을 조회합니다 |
| `patchd.py kev` | CISA KEV를 받습니다 |
| `patchd.py packages` | 관리 호스트(macOS)에 설치된 Homebrew와 macOS 업데이트를 조회합니다 |
| `patchd.py run` | scan, kev, images, packages, notify를 차례로 합니다(매일 cron) |
| `patchd.py jobs` | 화면 요청을 큐로 옮기고 하나씩 실행합니다(매분 cron) |
| `patchd.py approvals` | 재부팅 승인 파일을 처리합니다(5분마다 cron) |
| `patchd.py notify [--dry-run]` | 알릴 일을 텔레그램으로 보냅니다 |
| `patchd.py setup` | 새 서버 연결을 점검합니다 |

## 텔레그램 (선택)

`telegram_env` 파일에 `TELEGRAM_BOT_TOKEN=`과 `TELEGRAM_CHAT_ID=` 두 줄을 넣으면 작업 결과, 새 취약점, 재부팅 승인 요청을 보냅니다. patchd는 메시지를 보내기만 하고 버튼 응답은 받지 않습니다. 승인 버튼을 쓰려면 버튼 응답을 받아 `state/approvals/<요청번호>.json`에 결정을 적는 봇이 따로 있어야 합니다. 봇이 없으면 그 파일을 직접 써도 됩니다.

텔레그램을 설정하지 않으면 알림을 보내지 않고 넘어갑니다. 재부팅 요청도 기록만 남기므로 `state/approvals/<요청번호>.json`에 `{"decision": "approve"}`(또는 `"hold"`)를 써서 승인합니다. 요청번호는 `state/requests.json`과 cron 로그(`state/patchd.log`)에 나옵니다.

## 테스트

```sh
for t in scripts/tests/test_patchd*.py web/test_patch.py; do python3 -I "$t"; done
```

테스트는 SSH와 네트워크를 모두 가짜로 바꿔 돌립니다.

## 스크린샷

| 확인 창 | 휴대폰 |
|---|---|
| ![확인 창](docs/screenshots/modal.png) | ![휴대폰 화면](docs/screenshots/mobile.png) |

시스템이 어두운 모드면 화면도 어두운 테마로 바뀝니다.

![어두운 테마](docs/screenshots/dark.png)

스크린샷은 더미 데이터로 찍었습니다.

## 이름에 대해

실행 사본 경로, 환경 변수(`SECDASH_*`), 서버에 남는 단위 이름(`secdash-patch-*`)과 로그 경로(`/var/log/secdash`)의 `secdash`는 이 도구가 처음 만들어진 보안 대시보드 프로젝트의 이름입니다. 이미 돌고 있는 서버와 호환되도록 그대로 둡니다.

## 라이선스

MIT
