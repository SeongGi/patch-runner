#!/usr/bin/env python3
"""원격 서버의 패치 상태와 CISA KEV 목록을 읽어 state/ 폴더에 JSON으로 쓴다.

표준 라이브러리만 쓰고 관리 호스트의 Python 3.9에서 돈다.
조회(scan, images)는 원격에 읽기 전용 명령만 보낸다. 원격에서 바뀌는 일은 승인 버튼을 받은 재부팅과
홈 화면에서 누른 요청(jobs)뿐이고 그 명령은 모두 코드에 고정돼 있다. 텔레그램과 화면 요청 파일의 글은
명령에 들어가지 않는다. 요청에서 읽는 값은 action과 target과 project와 service뿐이며 정규식과 상태 파일 대조를 거친 뒤에만 쓴다.
자동 설치는 하지 않는다(패키지 자동 업데이트는 배포판의 unattended-upgrades와 dnf-automatic이 맡는다).

사용:
  python3 scripts/patch/patchd.py scan            # 서버 조회 뒤 state/patch.json을 쓴다
  python3 scripts/patch/patchd.py kev [--input F] # KEV를 받아 state/kev.json을 쓴다
  python3 scripts/patch/patchd.py images          # 컨테이너 이미지의 갱신 여부를 조회해 state/images.json을 쓴다
  python3 scripts/patch/patchd.py packages        # 관리 호스트(macOS)에 설치된 Homebrew와 macOS 업데이트를 조회해 state/packages.json을 쓴다
  python3 scripts/patch/patchd.py run             # scan, kev, images, packages, notify를 차례로 한다(cron 진입점)
  python3 scripts/patch/patchd.py notify [--dry-run]  # 알릴 일과 재부팅 승인 요청을 텔레그램으로 보낸다
  python3 scripts/patch/patchd.py approvals       # 받은 승인을 처리한다(cron이 5분마다 부른다)
  python3 scripts/patch/patchd.py jobs            # 화면 요청을 큐로 옮기고 하나씩 실행한다(cron이 매분 부른다)

텔레그램은 선택 기능이고 이쪽은 sendMessage만 부른다.
승인 버튼(callback_data sd:ok|no:<요청번호>)은 텔레그램 봇이 받아 state/approvals/<요청번호>.json에
결정만 적고, 그 파일을 approvals가 읽어 처리한다.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent.parent
ASSETS = ROOT / "config" / "assets.yml"
STATE_DIR = ROOT / "state"
SETTINGS_PATH = ROOT / "config" / "patchd.json"

SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
SCAN_TIMEOUT = 420  # 서버 조회다. dnf 건수 조회가 두 번 최대 150초씩 걸린다.
IMAGES_TIMEOUT = 120  # 컨테이너 조회다.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_TIMEOUT = 30
KEV_DAYS = 30
KEV_LINKS_MAX = 3  # 항목마다 두는 제조사 공지 주소의 상한이다.
KEV_ACTION_MAX = 400  # CISA 권고 문장을 자르는 길이다.
USER_AGENT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
MAX_PACKAGES = 200
NAME_MAX = 80
# dnf는 저장소를 확인할 때마다 캐시의 메타데이터 시각을 고친다. 만료 48시간에 타이머가 하루 한 번이고 무작위 지연이 1시간이다.
DNF_META_MAX_AGE = 96 * 3600

# 원격 출력에서 온 글은 지표 라벨에 들어가므로 이 모양에 맞는 것만 남긴다.
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]*$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

# 원격에서 실행하는 고정 본문이다. 읽기 전용 명령만 있다.
# 패키지 메타데이터 갱신(apt-get update, dnf makecache)도 하지 않는다.
# dnf 건수는 캐시만 읽고(-C) 저장소 목록을 받지 않는다. 이 본문은 sh -s의 표준 입력이므로 안에서 부르는 dnf에는 </dev/null을 준다.
REMOTE_SCRIPT = r"""
export LC_ALL=C
echo "@@BEGIN kernel"; uname -r
echo "@@BEGIN uptime"; uptime -s
echo "@@BEGIN tz"; date +%z
if command -v apt >/dev/null 2>&1; then
  echo "@@BEGIN os"; echo apt
  echo "@@BEGIN upgradable"; apt list --upgradable 2>/dev/null
  echo "@@BEGIN reboot"; if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi
  echo "@@BEGIN reboot_pkgs"; cat /var/run/reboot-required.pkgs 2>/dev/null
  echo "@@BEGIN auto_conf"; cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null
  echo "@@BEGIN uu_installed"; dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null; echo
  echo "@@BEGIN auto_reboot"; grep -rhE '^[[:space:]]*Unattended-Upgrade::Automatic-Reboot[[:space:]]+"true"' /etc/apt/apt.conf.d/ 2>/dev/null
  echo "@@BEGIN uu_log"; sudo -n tail -n 200 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null
elif command -v dnf >/dev/null 2>&1; then
  echo "@@BEGIN os"; echo dnf
  echo "@@BEGIN auto_timers"
  for u in dnf-automatic-install.timer dnf-automatic.timer; do
    echo "$u $(systemctl is-enabled "$u" 2>/dev/null || true)"
  done
  echo "@@BEGIN needs_restarting"
  if command -v needs-restarting >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo -n needs-restarting -r >/dev/null 2>&1; echo "rc=$?"
  else
    echo "rc=unknown"
  fi
  echo "@@BEGIN rpm_log"; sudo -n tail -n 5 /var/log/dnf.rpm.log 2>/dev/null
  echo "@@BEGIN uptrack_unit"; systemctl is-enabled uptrack 2>/dev/null || true
  echo "@@BEGIN uptrack_uname"
  if command -v uptrack-uname >/dev/null 2>&1; then sudo -n uptrack-uname -r 2>/dev/null || echo "@@FAIL"; else echo "@@MISSING"; fi
  echo "@@BEGIN dnf_meta"
  sudo -n sh -s <<'META' 2>/dev/null
echo "now $(date +%s)"
ids=$(awk '
  function flush() { if (id != "" && on) print id }
  /^[ \t]*\[/ { flush(); id=$0; sub(/^[ \t]*\[/, "", id); sub(/\].*$/, "", id); on=1; next }
  /^[ \t]*enabled[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]*$/, "", v); v=tolower(v); on=!(v=="0"||v=="false"||v=="no"||v=="off") }
  ENDFILE { flush(); id="" }
' /etc/yum.repos.d/*.repo)
for id in $ids; do
  t=$(for f in /var/cache/dnf/"$id"-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]/repodata/*primary.xml*; do
    [ -f "$f" ] && stat -c %Y "$f"; done | sort -n | tail -n 1)
  echo "repo ${t:-missing} $id"
done
META
  echo "@@BEGIN dnf_security"
  out=$(sudo -n timeout 150 nice -n 10 dnf -C -q --security check-update </dev/null 2>/dev/null); rc=$?
  printf '%s\n' "$out"; echo "@@RC $rc"
  echo "@@BEGIN dnf_all"
  out=$(sudo -n timeout 150 nice -n 10 dnf -C -q check-update </dev/null 2>/dev/null); rc=$?
  printf '%s\n' "$out"; echo "@@RC $rc"
else
  echo "@@BEGIN os"; echo unknown
fi
echo "@@END"
exit 0
"""


# ---------------------------------------------------------------- patchd 설정(config/patchd.json)
# 환경마다 다른 값(로컬 노드, 프록시 노드, 기본 시간대, 주의 컨테이너)은 코드에 두지 않고 이 선택 파일에서 읽는다.
# import할 때는 읽지 않는다. main이 하위 명령을 고른 뒤 load_settings()를 불러 SETTINGS에 넣는다.

SETTINGS_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
SETTINGS_WORD_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")
# parse_health가 읽는 키 모양과 같게 둔다. 이 모양이 아니면 비교 결과에서 조용히 빠지기 때문이다.
HEALTH_UNIT_RE = re.compile(r"[a-z0-9_]{1,64}")
HEALTH_RESERVED = ("boot_id", "docker", "geo", "sshd")
HEALTH_NFT_RE = re.compile(r"[A-Za-z0-9_]{1,32}")
HEALTH_UNITS_MAX = 10
DEFAULT_SETTINGS = {
    "local_node": None,
    "proxy_node": None,
    "timezone": "UTC",
    "cli_image": None,
    "caution": {"name_prefixes": [], "image_contains": []},
    "telegram_env": None,
    "health_units": [],
    "health_nft_table": None,
    "stop_protect": None,  # null이면 컨테이너 중지 기능이 꺼진다. 목록(빈 목록 포함)을 적어야 켜지고 목록의 project는 중지하지 않는다.
}
STOP_PROTECT_MAX = 50
SETTINGS: dict = copy.deepcopy(DEFAULT_SETTINGS)


class SettingsError(ValueError):
    """설정 파일을 읽을 수 없거나 형식이 틀렸을 때 올린다."""


def _settings_id(value, key: str):
    if value is None:
        return None
    if not isinstance(value, str) or not SETTINGS_ID_RE.fullmatch(value):
        raise SettingsError("%s는 null이거나 영문 소문자와 숫자와 하이픈으로 된 노드 id여야 합니다" % key)
    return value


def _settings_words(value, key: str) -> list:
    if not isinstance(value, list):
        raise SettingsError("caution.%s는 목록이어야 합니다" % key)
    for w in value:
        if not isinstance(w, str) or not SETTINGS_WORD_RE.fullmatch(w):
            raise SettingsError("caution.%s의 원소는 영문, 숫자, 점, 밑줄, 슬래시, 하이픈 1자에서 64자여야 합니다" % key)
    return list(value)


def load_settings(path: Path | None = None) -> dict:
    """설정 파일을 읽어 검사한 값을 돌려준다. 파일이 없으면 기본값이고 깨졌으면 SettingsError를 올린다."""
    path = SETTINGS_PATH if path is None else Path(path)
    if not path.exists():
        return copy.deepcopy(DEFAULT_SETTINGS)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SettingsError("설정 파일을 읽지 못했습니다: %s" % type(exc).__name__) from None
    if not isinstance(raw, dict):
        raise SettingsError("설정 파일의 최상위는 객체여야 합니다")
    unknown = sorted(set(raw) - set(DEFAULT_SETTINGS))
    if unknown:
        raise SettingsError("알 수 없는 설정 키입니다: %s" % ", ".join(clean_line(str(k))[:40] for k in unknown))
    out = copy.deepcopy(DEFAULT_SETTINGS)
    if "local_node" in raw:
        out["local_node"] = _settings_id(raw["local_node"], "local_node")
    if "proxy_node" in raw:
        out["proxy_node"] = _settings_id(raw["proxy_node"], "proxy_node")
    if "timezone" in raw:
        tz = raw["timezone"]
        try:
            if not isinstance(tz, str):
                raise ValueError
            ZoneInfo(tz)
        except Exception:
            raise SettingsError("timezone은 ZoneInfo로 열 수 있는 이름이어야 합니다") from None
        out["timezone"] = tz
    if "cli_image" in raw:
        image = raw["cli_image"]
        if image is not None and (not isinstance(image, str) or not IMAGE_RE.fullmatch(image)):
            raise SettingsError("cli_image는 null이거나 이미지 참조 형식이어야 합니다")
        out["cli_image"] = image
    if "telegram_env" in raw:
        tg = raw["telegram_env"]
        if tg is not None and (not isinstance(tg, str) or not tg or len(tg) > 1024 or not tg.isprintable()):
            raise SettingsError("telegram_env는 null이거나 파일 경로여야 합니다")
        out["telegram_env"] = tg
    if "health_units" in raw:
        units = raw["health_units"]
        if not isinstance(units, list) or len(units) > HEALTH_UNITS_MAX:
            raise SettingsError("health_units는 최대 %d개의 목록이어야 합니다" % HEALTH_UNITS_MAX)
        for u in units:
            if not isinstance(u, str) or not HEALTH_UNIT_RE.fullmatch(u) or u in HEALTH_RESERVED:
                raise SettingsError("health_units의 원소는 영문 소문자와 숫자와 밑줄 1자에서 64자이고 boot_id, docker, geo, sshd가 아니어야 합니다")
        out["health_units"] = list(units)
    if "health_nft_table" in raw:
        table = raw["health_nft_table"]
        if table is not None and (not isinstance(table, str) or not HEALTH_NFT_RE.fullmatch(table)):
            raise SettingsError("health_nft_table은 null이거나 영문, 숫자, 밑줄 1자에서 32자여야 합니다")
        out["health_nft_table"] = table
    if "stop_protect" in raw:
        sp = raw["stop_protect"]
        if sp is not None and (not isinstance(sp, list) or len(sp) > STOP_PROTECT_MAX
                               or any(not isinstance(p, str) or not NAME_RE.fullmatch(p) for p in sp)):
            raise SettingsError("stop_protect는 null이거나 compose project 이름 목록(최대 %d개)이어야 합니다" % STOP_PROTECT_MAX)
        out["stop_protect"] = None if sp is None else list(sp)
    if "caution" in raw:
        caution = raw["caution"]
        if not isinstance(caution, dict):
            raise SettingsError("caution은 객체여야 합니다")
        extra = sorted(set(caution) - set(DEFAULT_SETTINGS["caution"]))
        if extra:
            raise SettingsError("알 수 없는 caution 키입니다: %s" % ", ".join(clean_line(str(k))[:40] for k in extra))
        for key in DEFAULT_SETTINGS["caution"]:
            if key in caution:
                out["caution"][key] = _settings_words(caution[key], key)
    return out


def apply_settings(new: dict) -> None:
    """모듈 값 SETTINGS를 같은 객체 안에서 새 값으로 바꾼다."""
    SETTINGS.clear()
    SETTINGS.update(copy.deepcopy(new))


def check_local_node(assets: dict) -> None:
    """local_node가 assets의 SSH 노드 id와 겹치면 SettingsError를 올린다."""
    local = SETTINGS["local_node"]
    if local and any(n["id"] == local for n in assets.get("ssh_nodes") or []):
        raise SettingsError("local_node %s가 assets.yml의 SSH 노드 id와 겹칩니다" % local)


# ---------------------------------------------------------------- 설정 읽기

def _strip_comment(line: str) -> str:
    # 따옴표 안의 #은 이 저장소의 설정에서 쓰지 않으므로 단순하게 자른다.
    return line.split(" #", 1)[0].rstrip() if not line.lstrip().startswith("#") else ""


SW_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,199}$")
SW_CPE_RE = re.compile(r"^[a-z0-9._-]+:[a-z0-9._-]+$")


def _flow_list(text: str) -> list:
    text = text.strip()
    if not (text.startswith("[") and text.endswith("]")):
        return []
    return [i.strip().strip("'\"") for i in text[1:-1].split(",") if i.strip()]


def _pick(body: str, key: str) -> str:
    """한 줄 흐름 매핑 본문에서 key의 값을 꺼낸다. 따옴표가 있어도 없어도 읽는다."""
    m = re.search(r'(?:^|,)\s*%s:\s*(?:"([^"]*)"|([^,\s{}]+))' % re.escape(key), body)
    if not m:
        return ""
    return (m.group(1) if m.group(1) is not None else m.group(2)) or ""


def parse_assets(text: str) -> dict:
    """assets.yml에서 노드와 software와 domains 목록만 뽑는다.

    호스트에 PyYAML이 없어 필요한 부분만 읽는 작은 해석기를 쓴다.
    nodes는 블록 형식이고 software와 domains는 한 줄 흐름 매핑 형식이라고 가정한다.
    노드에 schedule이 있거나 powered가 false이면 표시해 둔다(도메인 점검에서 뺀다).
    """
    nodes: list = []
    software: list = []
    domains: list = []
    section = None
    current = None
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        if not line.startswith(" ") and not line.startswith("-"):
            section = line.split(":", 1)[0].strip()
            continue
        if section == "nodes":
            m = re.match(r"^\s*-\s+id:\s*(\S+)\s*$", line)
            if m:
                current = {"id": m.group(1).strip("'\"")}
                nodes.append(current)
                continue
            m = re.match(r"^\s+ssh:\s*(\S+)\s*$", line)
            if m and current is not None:
                current["ssh"] = m.group(1).strip("'\"")
            elif current is not None and re.match(r"^\s+schedule:\s*\S", line):
                sm = re.match(r"^\s+schedule:\s*\{(.*)\}\s*$", line)
                if sm:
                    grace = _pick(sm.group(1), "grace_minutes")
                    current["schedule"] = {
                        "start": _pick(sm.group(1), "start"), "end": _pick(sm.group(1), "end"),
                        "timezone": _pick(sm.group(1), "timezone") or SETTINGS["timezone"],
                        "grace_minutes": int(grace) if grace.isdigit() else 10}
                else:
                    current["schedule"] = True
            elif current is not None and re.match(r"^\s+version_probe:\s*\{", line):
                pm = re.match(r"^\s+version_probe:\s*\{(.*)\}\s*$", line)
                if pm:
                    probe = {"ssh": _pick(pm.group(1), "ssh"), "kind": _pick(pm.group(1), "kind")}
                    port_text = _pick(pm.group(1), "port")
                    port_ok = not port_text or (re.fullmatch(r"[0-9]{1,5}", port_text) and 1 <= int(port_text) <= 65535)
                    if PROBE_SSH_RE.match(probe["ssh"]) and probe["kind"] in PROBE_KINDS and port_ok:
                        if port_text:
                            probe["port"] = int(port_text)
                        current["version_probe"] = probe
            elif current is not None and re.match(r"^\s+powered:\s*false\s*$", line):
                current["powered"] = False
        elif section == "software":
            m = re.match(r"^\s*-\s*\{(.*)\}\s*$", line)
            if not m:
                continue
            body = m.group(1)
            name = re.search(r"name:\s*\"([^\"]*)\"|name:\s*([^,\[\]{}]+)", body)
            match = re.search(r"match:\s*(\[[^\]]*\])", body)
            where = re.search(r"nodes:\s*(\[[^\]]*\])", body)
            os_pkg = re.search(r"(?:^|,)\s*os_package:\s*(true|false)\b", body)
            if not name or not match:
                continue
            imgs = re.search(r"images:\s*(\[[^\]]*\])", body)
            cpe = _pick(body, "cpe").lower()
            software.append({
                "name": (name.group(1) or name.group(2) or "").strip(),
                "match": [w.lower() for w in _flow_list(match.group(1)) if w],
                "nodes": _flow_list(where.group(1)) if where else [],
                "os_package": bool(os_pkg and os_pkg.group(1) == "true"),  # 배포판 패키지로 고쳐지는 제품이다.
                # 컨테이너로 도는 제품의 이미지 저장소 이름과 NVD CPE(vendor:product)다. 형식이 틀린 값은 버린다.
                "images": [i for i in (w.lower() for w in (_flow_list(imgs.group(1)) if imgs else [])) if SW_IMAGE_RE.match(i)],
                "cpe": cpe if SW_CPE_RE.match(cpe) else "",
            })
        elif section == "domains":
            m = re.match(r"^\s*-\s*\{(.*)\}\s*$", line)
            if not m:
                continue
            body = m.group(1)
            name = _pick(body, "name")
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$", name):
                continue
            domains.append({"name": name, "node": _pick(body, "node"),
                            "upstream": _pick(body, "upstream"), "auth": _pick(body, "auth")})
    return {"ssh_nodes": [n for n in nodes if n.get("ssh")], "software": software,
            "nodes": nodes, "domains": domains}


def load_assets(path: Path = ASSETS) -> dict:
    assets = parse_assets(path.read_text(encoding="utf-8"))
    check_local_node(assets)
    return assets


def admin_alias(node_id: str, target: str) -> str:
    """remote-common.sh의 admin_target_of와 같은 규칙으로 관리용 접속 대상을 정한다.

    ~/.ssh/config에 노드 id와 같은 Host가 있고 그 HostName이 assets.yml 주소와 같으면 별칭을 쓴다.
    """
    host = target.split("@", 1)[-1]
    try:
        out = subprocess.run(["ssh", "-G", node_id], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return target
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "hostname":
            return node_id if parts[1] == host else target
    return target


# ---------------------------------------------------------------- 원격 출력 해석(순수 함수)

def split_sections(text: str) -> dict:
    sections: dict = {}
    name = None
    for line in text.splitlines():
        if line.startswith("@@BEGIN "):
            name = line[len("@@BEGIN "):].strip()
            sections[name] = []
        elif line.strip() == "@@END":
            name = None
        elif name is not None:
            sections[name].append(line)
    return sections


def tz_offset(text: str) -> timezone:
    m = re.match(r"^([+-])([0-9]{2})([0-9]{2})$", (text or "").strip())
    if not m:
        return timezone.utc
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return timezone(delta if m.group(1) == "+" else -delta)


def local_epoch(text: str, tz: timezone) -> int | None:
    """'YYYY-MM-DD HH:MM:SS' 꼴의 원격 현지 시각을 epoch 초로 바꾼다."""
    m = re.match(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})[ T]([0-9]{2}:[0-9]{2}:[0-9]{2})", (text or "").strip())
    if not m:
        return None
    dt = datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    return int(dt.replace(tzinfo=tz).timestamp())


def parse_apt_upgradable(lines: list) -> dict:
    """apt list --upgradable 출력을 읽는다.

    줄 모양: 이름/저장소[,저장소] 새버전 아키텍처 [upgradable from: 옛버전]
    """
    pending = {"security": 0, "other": 0}
    packages: list = []
    dropped = 0
    pat = re.compile(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from:\s*(\S+?)\]\s*$")
    for line in lines:
        m = pat.match(line.strip())
        if not m:
            continue
        name, repos, new, old = m.groups()
        cls = "security" if "-security" in repos else "other"
        pending[cls] += 1
        if not all(TOKEN_RE.match(v) for v in (name, new, old)):
            dropped += 1
            continue
        packages.append({"name": name, "class": cls, "from": old, "to": new})
    # 보안 업데이트를 앞에 두고 서버당 MAX_PACKAGES개에서 자른다.
    packages.sort(key=lambda p: (p["class"] != "security", p["name"]))
    return {"pending": pending, "packages": packages[:MAX_PACKAGES], "dropped": dropped}


def parse_token_lines(lines: list) -> tuple:
    """패키지 이름 목록을 검증한다. 버린 수를 함께 돌려준다."""
    kept: list = []
    dropped = 0
    for line in lines:
        item = line.strip()
        if not item:
            continue
        if TOKEN_RE.match(item):
            if item not in kept:
                kept.append(item)
        else:
            dropped += 1
    return kept[:MAX_PACKAGES], dropped


def parse_auto_upgrades(lines: list) -> bool:
    for line in lines:
        text = line.strip()
        if text.startswith("//") or text.startswith("#"):
            continue
        if re.search(r'Unattended-Upgrade\s+"1"', text):
            return True
    return False


UU_TIME_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})")


def parse_uu_log(lines: list, tz: timezone) -> tuple:
    """unattended-upgrades 로그의 마지막 실행 시각과 결과를 돌려준다.

    결과: ok(All upgrades installed), none(올릴 패키지 없음), error(ERROR 줄), unknown
    결과 줄이 없는 실행(재부팅 때 도는 종료 모드나 아직 도는 실행)은 건너뛰고
    결과가 남은 가장 최근 실행을 쓴다. 그런 실행이 없으면 마지막 실행 시각과 unknown을 돌려준다.
    """
    runs: list = []
    for line in lines:
        if not UU_TIME_RE.match(line):
            continue
        if "Starting unattended upgrades script" in line or not runs:
            runs.append([])
        runs[-1].append(line)
    if not runs:
        return None, "unknown"

    def outcome(run: list) -> str:
        if any(" ERROR " in l for l in run):
            return "error"
        if any("All upgrades installed" in l for l in run):
            return "ok"
        if any("No packages found that can be upgraded unattended" in l for l in run):
            return "none"
        return "unknown"

    chosen = runs[-1]
    for run in reversed(runs):
        if outcome(run) != "unknown":
            chosen = run
            break
    return local_epoch(UU_TIME_RE.match(chosen[0]).group(1), tz), outcome(chosen)


def parse_rpm_log_time(lines: list) -> int | None:
    """dnf.rpm.log 마지막 줄의 시각(예: 2024-01-01T00:00:00+0000 또는 ...Z)을 epoch로 바꾼다."""
    for line in reversed(lines):
        m = re.match(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(Z|[+-][0-9]{2}:?[0-9]{2})?", line.strip())
        if not m:
            continue
        tz = timezone.utc
        if m.group(2) and m.group(2) != "Z":
            tz = tz_offset(m.group(2).replace(":", ""))
        dt = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=tz)
        return int(dt.timestamp())
    return None


DNF_ARCH_RE = re.compile(r"^\S+\.(noarch|src|x86_64(_v[0-9])?|aarch64|i[3-6]86|ppc64(le)?|s390x?|armv[5-8][a-z0-9]*|riscv64|loongarch64)$")
DNF_RC_RE = re.compile(r"^@@RC ([0-9]{1,3})$")
EPOCH_RE = re.compile(r"^[0-9]{1,12}$")


def parse_dnf_check(lines: list) -> list | None:
    """dnf check-update 구역을 읽어 (이름.아키텍처, 버전, 저장소) 목록을 돌려준다. 건수를 믿을 수 없으면 None이다.

    마지막 @@RC가 0이면 빈 목록이고 100이면 패키지 목록이며 그 밖이나 표식 없음은 None이다.
    dnf는 파이프로 내보낼 때도 긴 이름을 다음 줄로 넘기므로 공백으로 나눈 토큰을 세 개씩 묶는다.
    Security: 줄과 Obsoleting Packages 이후는 읽지 않는다. 100인데 하나도 읽지 못하거나 토큰이 남으면 None이다.
    """
    rc = None
    body: list = []
    for line in lines:
        m = DNF_RC_RE.match(line.strip())
        if m:
            rc = int(m.group(1))
        else:
            body.append(line)
    if rc == 0:
        return []
    if rc != 100:
        return None
    tokens: list = []
    for line in body:
        text = line.strip()
        if text.startswith("Obsoleting Packages"):
            break
        if text and not text.startswith("Security:"):
            tokens.extend(text.split())
    if not tokens or len(tokens) % 3:
        return None
    items = [tuple(tokens[i:i + 3]) for i in range(0, len(tokens), 3)]
    if not all(DNF_ARCH_RE.match(name) for name, _, _ in items):
        return None
    return items


def parse_dnf_meta(lines: list) -> tuple:
    """dnf_meta 구역을 (가장 오래된 저장소 캐시 시각, 서버의 현재 시각)으로 읽는다. 하나라도 어긋나면 (None, None)이다.

    줄은 'now 시각'과 'repo 시각 id'이고 캐시가 없는 저장소는 'repo missing id'다. missing이 있거나 저장소가 없으면 모른다.
    """
    now = None
    times: list = []
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "now" and len(parts) == 2 and EPOCH_RE.match(parts[1]) and now is None:
            now = int(parts[1])
        elif parts[0] == "repo" and len(parts) == 3 and EPOCH_RE.match(parts[1]):
            times.append(int(parts[1]))
        else:
            return None, None
    if now is None or not times:
        return None, None
    return min(times), now


def dnf_pending(security: list | None, everything: list | None) -> dict:
    """보안 목록과 전체 목록을 노드의 pending, packages, dropped로 바꾼다.

    보안 목록을 모르면 일반도 모른다. 전체 목록만 모르면 일반만 모른다. 일반은 전체에서 보안의 이름.아키텍처를 뺀 것이다.
    건수는 이름.아키텍처로 중복을 없앤 뒤 TOKEN_RE로 거르기 전에 세고 거른 수는 dropped에 담는다. dnf는 옛 버전을 주지 않아 from은 빈 문자열이다.
    """
    if security is None:
        return {"pending": {"security": None, "other": None}, "packages": [], "dropped": 0}

    def unique(items: list) -> list:  # 같은 이름.아키텍처가 두 번 나와도 한 건으로 센다.
        seen: set = set()
        return [x for x in items if not (x[0] in seen or seen.add(x[0]))]
    security = unique(security)
    secured = {name for name, _, _ in security}
    other = None if everything is None else [x for x in unique(everything) if x[0] not in secured]
    packages: list = []
    dropped = 0
    for cls, items in (("security", security), ("other", other or [])):
        for name, version, _repo in items:
            if TOKEN_RE.match(name) and TOKEN_RE.match(version):
                packages.append({"name": name, "class": cls, "from": "", "to": version})
            else:
                dropped += 1
    packages.sort(key=lambda p: (p["class"] != "security", p["name"]))
    return {"pending": {"security": len(security), "other": None if other is None else len(other)},
            "packages": packages[:MAX_PACKAGES], "dropped": dropped}


def empty_node(error: str = "") -> dict:
    return {
        "scan_ok": False, "error": error, "os": None, "kernel": None, "auto_engine": None,
        "pending": {"security": None, "other": None}, "packages": [], "reboot_required": None,
        "reboot_pkgs": [], "last_auto_run": None, "last_auto_result": "unknown",
        "uptime_since": None, "ksplice": None, "dropped": 0, "metadata_at": None,
    }


def first(sections: dict, name: str) -> str:
    lines = sections.get(name) or []
    return lines[0].strip() if lines else ""


def parse_remote(text: str) -> dict:
    """원격 본문의 출력 전체를 노드 상태 하나로 바꾼다."""
    sections = split_sections(text)
    os_kind = first(sections, "os")
    if os_kind not in ("apt", "dnf"):
        return empty_node("배포판을 알아내지 못했습니다" if os_kind else "원격 출력에 os 구역이 없습니다")
    node = empty_node()
    node["scan_ok"] = True
    node["os"] = os_kind
    tz = tz_offset(first(sections, "tz"))
    kernel = first(sections, "kernel")
    if TOKEN_RE.match(kernel):
        node["kernel"] = kernel
    elif kernel:
        node["dropped"] += 1
    node["uptime_since"] = local_epoch(first(sections, "uptime"), tz)

    if os_kind == "apt":
        apt = parse_apt_upgradable(sections.get("upgradable") or [])
        node["pending"] = apt["pending"]
        node["packages"] = apt["packages"]
        node["dropped"] += apt["dropped"]
        node["reboot_required"] = first(sections, "reboot") == "yes"
        pkgs, dropped = parse_token_lines(sections.get("reboot_pkgs") or [])
        node["reboot_pkgs"] = pkgs
        node["dropped"] += dropped
        node["auto_engine"] = parse_auto_upgrades(sections.get("auto_conf") or [])
        node["uu_installed"] = first(sections, "uu_installed") == "install ok installed"
        node["auto_reboot"] = any(re.match(r'^\s*Unattended-Upgrade::Automatic-Reboot\s+"true"\s*;', l)
                                  for l in sections.get("auto_reboot") or [])
        node["last_auto_run"], node["last_auto_result"] = parse_uu_log(sections.get("uu_log") or [], tz)
    else:
        timers = sections.get("auto_timers") or []
        node["auto_engine"] = any(l.split()[-1:] == ["enabled"] for l in timers)
        rc = first(sections, "needs_restarting")
        node["reboot_required"] = {"rc=0": False, "rc=1": True}.get(rc)
        # dnf는 실행 결과를 따로 남기지 않으므로 마지막 패키지 변경 시각만 적는다.
        node["last_auto_run"] = parse_rpm_log_time(sections.get("rpm_log") or [])
        node["last_auto_result"] = "unknown"
        unit = first(sections, "uptrack_unit")
        uname = first(sections, "uptrack_uname")
        if unit == "enabled":
            node["ksplice"] = True
        elif unit or uname not in ("", "@@MISSING"):
            node["ksplice"] = False
        if uname and not uname.startswith("@@") and TOKEN_RE.match(uname):
            node["ksplice_kernel"] = uname
        # 목록 기준 시각이 너무 오래됐거나 읽지 못했으면 캐시의 건수를 믿지 않는다. 0건이나 최신으로 보이면 안 된다.
        node["metadata_at"], server_now = parse_dnf_meta(sections.get("dnf_meta") or [])
        security = parse_dnf_check(sections.get("dnf_security") or [])
        everything = parse_dnf_check(sections.get("dnf_all") or [])
        if node["metadata_at"] is None or server_now - node["metadata_at"] > DNF_META_MAX_AGE:
            security = everything = None
        dnf = dnf_pending(security, everything)
        node["pending"], node["packages"] = dnf["pending"], dnf["packages"]
        node["dropped"] += dnf["dropped"]
    return node


# ---------------------------------------------------------------- 파일 쓰기

def write_atomic(path: Path, data: dict) -> None:
    """같은 폴더의 임시 파일에 쓰고 이름을 바꿔 교체한다. 읽는 쪽이 반쯤 쓴 파일을 보지 않는다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- scan

def run_remote(alias: str, timeout: int = SCAN_TIMEOUT) -> str:
    proc = subprocess.run(["ssh", *SSH_OPTS, alias, "sh -s"], input=REMOTE_SCRIPT,
                          capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        log_stderr("scan", alias, proc.stderr)
        raise RuntimeError("ssh 종료 코드 %d" % proc.returncode)
    return proc.stdout


def log_stderr(tag: str, who: str, stderr: str | None) -> None:
    """원격 stderr의 끝 줄은 patchd.log에만 남긴다. 상태 파일과 알림에는 넣지 않는다."""
    lines = [l for l in (stderr or "").strip().splitlines() if l.strip()]
    if lines:
        print("[%s] %s: stderr 끝 줄: %s" % (tag, who, re.sub(r"[\x00-\x1f\x7f-\x9f]", "", lines[-1])[:200]), flush=True)


def safe_error(exc: BaseException) -> str:
    """상태 파일과 알림에 넣을 오류 문구다. 우리가 만든 RuntimeError의 고정 문구만 쓰고 나머지는 종류만 적는다."""
    if isinstance(exc, RuntimeError):
        return "%s: %s" % (type(exc).__name__, str(exc)[:100])
    return type(exc).__name__


def scan_node(node: dict, runner=run_remote, alias_of=admin_alias) -> dict:
    try:
        alias = alias_of(node["id"], node["ssh"])
        result = parse_remote(runner(alias))
    except subprocess.TimeoutExpired:
        result = empty_node("시간 제한 %d초를 넘었습니다" % SCAN_TIMEOUT)
    except Exception as exc:  # 한 서버의 실패가 나머지 조회를 막지 않게 한다.
        result = empty_node(safe_error(exc))
    return result


STATE_LOCK_WAIT = 30


@contextlib.contextmanager
def state_lock(state_dir: Path, wait: float = STATE_LOCK_WAIT, sleep=time.sleep, clock=time.monotonic):
    """상태 파일을 읽고 고쳐 쓰는 동안만 잡는 짧은 잠금이다. wait초 안에 못 얻으면 TimeoutError를 낸다."""
    state_dir.mkdir(parents=True, exist_ok=True)
    fh = open(state_dir / ".state.lock", "w")
    try:
        deadline = clock() + wait
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if clock() >= deadline:
                    raise TimeoutError("상태 파일 잠금을 얻지 못했습니다") from None
                sleep(0.2)
        yield
    finally:
        fh.close()


def _is_newer(entry, started) -> bool:
    return isinstance(entry, dict) and (entry.get("scanned_at") or 0) > started


def merge_node(state_dir: Path, filename: str, node_id: str, entry: dict | None, now=time.time,
               started: float | None = None) -> bool:
    """상태 파일의 nodes에서 노드 하나만 바꾼다. entry가 None이면 그 노드를 지운다.

    파일에 있는 그 노드가 이번 조회가 시작된 뒤에 쓰인 값이면 덮어쓰지 않는다. 값을 반영했는지 돌려준다.
    """
    with state_lock(state_dir):
        data = read_json(state_dir / filename)
        nodes = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        if entry is None:
            nodes.pop(node_id, None)
        elif started is not None and _is_newer(nodes.get(node_id), started):
            return False
        else:
            nodes[node_id] = entry
        out = dict(data)
        out["nodes"] = nodes
        out.setdefault("generated_at", int(now()))
        write_atomic(state_dir / filename, out)
    return True


def merge_nodes(state_dir: Path, filename: str, fresh: dict, started: float, now=time.time) -> set:
    """이번에 조회한 노드 전체를 잠금 안에서 합친다. 더 늦게 쓰인 노드 값은 그대로 두고 값을 반영한 노드 id 집합을 돌려준다."""
    with state_lock(state_dir):
        data = read_json(state_dir / filename)
        old = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        applied = {nid for nid in fresh if not _is_newer(old.get(nid), started)}
        nodes = {nid: (entry if nid in applied else old[nid]) for nid, entry in fresh.items()}
        out = dict(data)
        out["nodes"] = nodes
        out["generated_at"] = int(now())  # 수집기가 읽는 최상위 키다.
        write_atomic(state_dir / filename, out)
    return applied


def rescan_node(state_dir: Path, node: dict, runner=run_remote, alias_of=admin_alias, now=time.time) -> dict:
    """노드 하나만 다시 조회해 patch.json에 합친다."""
    t0 = now()
    result = scan_node(node, runner, alias_of)
    result["scanned_at"] = int(now())
    merge_node(state_dir, "patch.json", node["id"], result, now, started=t0)
    return result


def cmd_scan(state_dir: Path = STATE_DIR, assets: dict | None = None, runner=run_remote,
             alias_of=admin_alias, now=time.time, version_runner=None, after_version_change=None, progress=None) -> int:
    """progress(노드 id)는 서버 조회를 시작할 때마다 부른다. 오래 걸리는 조회가 멈춘 것으로 보이지 않게 하는 용도다."""
    assets = assets if assets is not None else load_assets()
    t0 = now()
    nodes: dict = {}
    for node in assets["ssh_nodes"]:
        started = time.time()
        if progress:
            progress(node["id"])
        nodes[node["id"]] = scan_node(node, runner, alias_of)
        nodes[node["id"]]["scanned_at"] = int(now())
        r = nodes[node["id"]]
        print("[scan] %s: scan_ok=%s 보안=%s 일반=%s 재부팅=%s 자동=%s (%.1f초)%s" % (
            node["id"], r["scan_ok"], r["pending"]["security"], r["pending"]["other"],
            r["reboot_required"], r["auto_engine"], time.time() - started,
            " 오류: " + r["error"] if r["error"] else ""), flush=True)
    merge_nodes(state_dir, "patch.json", nodes, t0, now)
    try:  # 지금 켜져 있을 시간인 노드의 버전도 읽는다. 실패해도 조회 결과에는 영향이 없다.
        probe_versions(state_dir, assets, version_runner, now, after_change=after_version_change)
    except Exception as exc:
        print("[version] 버전을 읽지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
    return 0 if nodes and all(n["scan_ok"] for n in nodes.values()) else 1


# ---------------------------------------------------------------- kev

# ---------------------------------------------------------------- 장비 버전 읽기와 취약점 판정

NAS_KEY = os.environ.get("SECDASH_NAS_KEY") or str(Path.home() / ".ssh" / "secdash_nas_version")
PROBE_SSH_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}@[0-9.]{7,15}$")
PROBE_KINDS = ("synology_dsm",)
PROBE_PRODUCTS = {"synology_dsm": "Synology DSM"}
VERSION_LINE_RE = re.compile(r'^(productversion|buildnumber|smallfixnumber)="([0-9.]+)"$')
VERSION_INTERVAL = 6 * 3600
VERSION_RETRY = 600
TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
NVD_TTL = 7 * 24 * 3600
NVD_KEEP = 30 * 24 * 3600
NVD_INTERVAL = 6  # 키 없이는 30초에 5번까지라 요청 사이를 6초 띄운다.
NVD_TIMEOUT = 30


def in_schedule(schedule, t: float) -> bool:
    """노드가 켜져 있을 것으로 보는 시간인지 본다. 수집기의 Schedule.expected_up과 같은 규칙이다.

    schedule이 없으면 늘 켜진 노드이므로 참이다. 읽을 수 없는 schedule은 거짓으로 본다.
    """
    if not schedule:
        return True
    if not isinstance(schedule, dict):
        return False
    sm, em = TIME_RE.match(schedule.get("start") or ""), TIME_RE.match(schedule.get("end") or "")
    if not sm or not em:
        return False
    try:
        local = datetime.fromtimestamp(t, ZoneInfo(schedule.get("timezone") or SETTINGS["timezone"]))
    except Exception:
        return False
    start, end = int(sm.group(1)) * 60 + int(sm.group(2)), int(em.group(1)) * 60 + int(em.group(2))
    grace = schedule.get("grace_minutes")
    grace = grace if isinstance(grace, int) and not isinstance(grace, bool) and grace >= 0 else 10
    length = (end - start) % 1440
    offset = (local.hour * 60 + local.minute + local.second / 60 - start) % 1440
    return grace <= offset < length - grace


def version_probe_argv(target: str, key: str = NAS_KEY, port: int | None = None) -> list:
    """장비 버전 읽기용 ssh 인자를 만든다. 원격 명령 인자는 넣지 않는다(서버에 묶인 명령이 실행된다)."""
    argv = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10"]
    if port is not None:
        argv += ["-p", str(int(port))]
    return argv + [target]


def run_version_probe(target: str, timeout: int = 30, port: int | None = None) -> str:
    """읽기 전용 키로 접속해 서버에 묶인 명령의 출력을 받는다. 원격 명령 인자는 넣지 않는다."""
    if not PROBE_SSH_RE.match(target):
        raise ValueError("접속 대상 형식이 올바르지 않습니다")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        raise ValueError("포트 형식이 올바르지 않습니다")
    argv = version_probe_argv(target, port=port)
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        log_stderr("version", target, proc.stderr)
        raise RuntimeError("ssh 종료 코드 %d" % proc.returncode)
    return proc.stdout


def parse_version_output(text: str) -> str:
    """VERSION 파일 출력에서 productversion-buildnumber-smallfixnumber 문자열을 만든다. smallfix가 없으면 0이다."""
    vals: dict = {}
    for line in (text or "").splitlines():
        text_line = line.strip()
        m = VERSION_LINE_RE.match(text_line)
        if m and m.group(1) not in vals:
            vals[m.group(1)] = m.group(2)
        elif not m and re.match(r"^(productversion|buildnumber|smallfixnumber)=", text_line):
            raise ValueError("VERSION 출력 형식이 맞지 않습니다")  # 값이 이상하면 기본값으로 덮지 않고 실패시킨다.
    pv, bn, sf = vals.get("productversion", ""), vals.get("buildnumber", ""), vals.get("smallfixnumber", "0")
    if not (re.match(r"^[0-9]{1,3}(\.[0-9]{1,3}){1,3}$", pv) and re.match(r"^[0-9]{1,9}$", bn)
            and re.match(r"^[0-9]{1,6}$", sf)):
        raise ValueError("VERSION 출력 형식이 맞지 않습니다")
    return "%s-%s-%s" % (pv, bn, sf)


def read_version(node: dict, runner=None) -> dict:
    probe = node.get("version_probe") or {}
    if probe.get("kind") not in PROBE_KINDS or not PROBE_SSH_RE.match(probe.get("ssh") or ""):
        raise ValueError("version_probe 설정이 올바르지 않습니다")
    run = runner or run_version_probe
    port = probe.get("port")
    version = parse_version_output(run(probe["ssh"], port=port) if port is not None else run(probe["ssh"]))
    return {"kind": probe["kind"], "product": PROBE_PRODUCTS[probe["kind"]], "version": version}


def record_version(state_dir: Path, node_id: str, result: dict | None, error: str, t: float) -> None:
    """versions.json에서 노드 하나만 바꾼다. 읽기에 실패하면 옛 version을 두고 error만 고친다."""
    with state_lock(state_dir):
        data = read_json(state_dir / "versions.json")
        nodes = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        if result is not None:
            entry = dict(result, read_at=int(t), error="", tried_at=int(t))
        else:
            old = nodes.get(node_id) if isinstance(nodes.get(node_id), dict) else {}
            entry = dict(old, error=error, tried_at=int(t))
            entry.setdefault("version", "")
            entry.setdefault("read_at", None)
        nodes[node_id] = entry
        out = dict(data)
        out["nodes"] = nodes
        out["generated_at"] = int(t)
        write_atomic(state_dir / "versions.json", out)


def version_due(entry, t: float) -> bool:
    """마지막으로 읽은 지 6시간이 넘었는지 본다. 실패 뒤에는 10분 안에 다시 시도하지 않는다."""
    if not isinstance(entry, dict):
        return True
    if t - (entry.get("read_at") or 0) <= VERSION_INTERVAL:
        return False
    return t - (entry.get("tried_at") or 0) >= VERSION_RETRY


def probe_versions(state_dir: Path, assets: dict, runner=None, now=time.time, respect_interval: bool = False,
                   after_change=None) -> int:
    """version_probe가 있는 노드 가운데 지금 켜져 있을 시간인 것의 버전을 읽어 기록한다. 읽은 노드 수를 돌려준다.

    respect_interval이 참이면 6시간 안에 읽은 노드는 건너뛴다. 버전이 바뀌면 after_change를 부른다.
    """
    t = now()
    done = 0
    changed = False
    for node in assets.get("nodes") or []:
        if not node.get("version_probe") or node.get("powered") is False or not in_schedule(node.get("schedule"), t):
            continue
        old = (read_json(state_dir / "versions.json").get("nodes") or {}).get(node["id"])
        if respect_interval and not version_due(old, t):
            continue
        try:
            result = read_version(node, runner)
        except Exception as exc:
            record_version(state_dir, node["id"], None, safe_error(exc) if not isinstance(exc, ValueError) else str(exc)[:100], t)
            print("[version] %s: 읽기 실패 (%s)" % (node["id"], safe_error(exc)), flush=True)
            continue
        record_version(state_dir, node["id"], result, "", t)
        done += 1
        if not isinstance(old, dict) or old.get("version") != result["version"]:
            changed = True
        print("[version] %s: %s %s" % (node["id"], result["product"], result["version"]), flush=True)
    if changed and after_change is not None:
        after_change()
    return done


def nvd_http(url: str, timeout: int = NVD_TIMEOUT) -> tuple:
    """(상태 코드, 본문)을 돌려준다. 리다이렉트는 따라가지 않는다."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(8_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


NVD_CPE_MAX = 1000  # 제품별로 거르기 전 일치 목록의 상한이다. 넘기면 truncated로 표시하고 판정은 unknown이다.
NVD_STR_MAX = 200
NVD_BOUNDS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
NVD_REFS_MAX = 5
LINK_URL_MAX = 300
LINK_URL_RE = re.compile(r"https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?)(:[0-9]{1,5})?(/[^\s\"'<>\\`]*)?")


def safe_url(url) -> tuple | None:
    """화면에 링크로 내보내도 되는 주소인지 검사한다. 맞으면 (주소, 소문자로 바꾸고 끝 점을 지운 호스트)를 돌려준다.

    https만 받고 300자를 넘거나 공백, 따옴표, 꺾쇠, 역슬래시, 역따옴표가 든 주소는 버린다. 화면도 같은 규칙으로 다시 검사한다.
    """
    if not isinstance(url, str) or len(url) > LINK_URL_MAX:
        return None
    m = LINK_URL_RE.fullmatch(url)
    if not m:
        return None
    return url, m.group(1).lower().rstrip(".")


def link_host_excluded(host: str) -> bool:
    """NVD와 CISA 자신의 주소는 제조사 공지가 아니라서 뺀다. evilcisa.gov처럼 이름만 닮은 호스트는 남긴다."""
    return host == "nvd.nist.gov" or host == "cisa.gov" or host.endswith(".cisa.gov")


def vendor_link(url) -> str | None:
    """safe_url을 통과하고 제외 호스트가 아닌 주소만 돌려준다."""
    r = safe_url(url)
    if r is None or link_host_excluded(r[1]):
        return None
    return r[0]


def fetch_nvd_record(cve: str, http=nvd_http) -> dict:
    """NVD에서 CVE의 영어 설명과 CPE 일치 목록을 받는다. 보내는 값은 검증한 CVE id뿐이다.

    돌려주는 값은 {"description", "cpe": [...], "refs": [...]}이고 목록이 넘치면 "truncated": True가 더해진다.
    refs는 Vendor Advisory나 Mitigation 표시가 있는 https 링크 {"url", "mitigation"}이고 Mitigation 표시가 있는 것을 앞에 두어 5개까지 담는다.
    cpe 항목은 criteria 전체 문자열과 있는 version 경계만 담는다. 200자를 넘는 문자열이 있으면 "bad": True로 표시한다.
    """
    if not CVE_RE.match(cve):
        raise ValueError("CVE 형식이 올바르지 않습니다")
    status, body = http(NVD_URL + cve)
    if status != 200:
        raise RuntimeError("NVD 응답 %d" % status)
    for v in json.loads(body.decode("utf-8")).get("vulnerabilities") or []:
        c = v.get("cve") if isinstance(v, dict) else None
        if not (isinstance(c, dict) and c.get("id") == cve):
            continue
        for d in c.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en" and isinstance(d.get("value"), str) and d["value"].strip():
                out = {"description": d["value"].strip()[:4000], "cpe": [], "refs": _collect_refs(c)}
                _collect_cpe(c, out)
                return out
    raise RuntimeError("NVD에 영어 설명이 없습니다")


def _collect_refs(cve_obj: dict) -> list:
    """references 가운데 Vendor Advisory나 Mitigation 표시가 있고 vendor_link를 통과한 것을 모은다. 같은 주소는 먼저 나온 것만 둔다."""
    out: list = []
    seen: set = set()
    for r in cve_obj.get("references") or []:
        if not isinstance(r, dict) or not isinstance(r.get("tags"), list):
            continue
        tags = r["tags"]
        if "Vendor Advisory" not in tags and "Mitigation" not in tags:
            continue
        url = vendor_link(r.get("url"))
        if url is None or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "mitigation": "Mitigation" in tags})
    out.sort(key=lambda x: not x["mitigation"])  # 안정 정렬이라 같은 쪽끼리는 NVD 순서를 지킨다.
    return out[:NVD_REFS_MAX]


def _collect_cpe(cve_obj: dict, out: dict) -> None:
    for conf in cve_obj.get("configurations") or []:
        for node in (conf.get("nodes") or []) if isinstance(conf, dict) else []:
            for m in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(m, dict) or m.get("vulnerable") is not True or not isinstance(m.get("criteria"), str):
                    continue
                if len(out["cpe"]) >= NVD_CPE_MAX:
                    out["truncated"] = True
                    return
                entry = {"criteria": m["criteria"][:NVD_STR_MAX]}
                bad = len(m["criteria"]) > NVD_STR_MAX
                for key in NVD_BOUNDS:
                    if key in m:
                        if isinstance(m[key], str) and len(m[key]) <= NVD_STR_MAX:
                            entry[key] = m[key]
                        else:
                            bad = True
                if bad:
                    entry["bad"] = True
                out["cpe"].append(entry)


def fetch_nvd(cve: str, http=nvd_http) -> str:
    """NVD에서 CVE의 영어 설명을 받는다. 보내는 값은 검증한 CVE id뿐이다."""
    return fetch_nvd_record(cve, http)["description"]


_nvd_last: list = [None]  # 마지막 NVD 요청 시각이다. 프로세스 안의 모든 NvdClient가 함께 쓴다.


def nvd_rate_reset() -> None:
    """마지막 요청 시각을 지운다. 테스트가 서로 영향을 주지 않게 setUp에서 부른다."""
    _nvd_last[0] = None


class NvdClient:
    """NVD 설명과 CPE 범위와 참고 링크를 state/nvd-cache.json에 7일 두고 쓴다. 요청 사이는 6초 띄우고 실패하면 옛 캐시를 쓴다.

    한 인스턴스 안에서는 같은 CVE를 한 번만 받으러 간다(성공이든 실패든). want_refs가 참이면 refs 키가 없는 옛 항목도 다시 받는다.
    """

    def __init__(self, state_dir: Path, http=nvd_http, now=time.time, sleep=time.sleep, *, want_refs: bool = False):
        self.state_dir, self.http, self.now, self.sleep = state_dir, http, now, sleep
        self.want_refs = want_refs
        self._tried: set = set()

    def entry(self, cve: str, need_cpe: bool = True) -> dict | None:
        """캐시 항목 {"description", "cpe"?, "truncated"?}를 돌려준다. 받지도 못하고 캐시도 없으면 None이다.

        need_cpe이면 cpe 키가 없는 옛 항목은 7일 안이어도 한 번 다시 받는다. want_refs이면 refs 키가 없는 옛 항목도 그렇다.
        받지 못하면 옛 항목을 그대로 돌려준다. 이 인스턴스에서 이미 받으려고 한 CVE는 다시 받지 않고 옛 항목이나 None을 돌려준다.
        """
        cache = read_json(self.state_dir / "nvd-cache.json").get("cves")
        old = cache.get(cve) if isinstance(cache, dict) else None
        old = old if isinstance(old, dict) and isinstance(old.get("description"), str) else None
        has_cpe = bool(old) and isinstance(old.get("cpe"), list)
        has_refs = bool(old) and isinstance(old.get("refs"), list)
        if old and self.now() - (old.get("fetched_at") or 0) < NVD_TTL and (has_cpe or not need_cpe) and (has_refs or not self.want_refs):
            return old
        if cve in self._tried:
            return old
        self._tried.add(cve)
        last = _nvd_last[0]
        if last is not None and 0 <= self.now() - last < NVD_INTERVAL:  # 시계가 거꾸로 간 경우는 기다리지 않는다.
            self.sleep(NVD_INTERVAL - (self.now() - last))
        try:
            rec = fetch_nvd_record(cve, self.http)
        except Exception as exc:
            _nvd_last[0] = self.now()
            print("[nvd] %s 설명을 받지 못했습니다 (%s)%s" % (cve, safe_error(exc), ", 캐시를 씁니다" if old else ""), flush=True)
            return old
        _nvd_last[0] = self.now()
        t = int(self.now())
        new = dict(rec, fetched_at=t)
        with state_lock(self.state_dir):
            cur = read_json(self.state_dir / "nvd-cache.json").get("cves")
            cur = cur if isinstance(cur, dict) else {}
            cur[cve] = new
            cur = {k: v for k, v in cur.items() if isinstance(v, dict) and t - (v.get("fetched_at") or 0) < NVD_KEEP}
            write_atomic(self.state_dir / "nvd-cache.json", {"cves": cur})
        return new

    def record(self, cve: str) -> tuple:
        """(설명, CPE 일치 목록) 쌍이다. 목록을 알 수 없으면 둘째 값이 None이다."""
        e = self.entry(cve, True)
        if e is None:
            return None, None
        return e["description"], e["cpe"] if isinstance(e.get("cpe"), list) else None

    def description(self, cve: str) -> str | None:
        e = self.entry(cve, False)
        return e["description"] if e else None


DSM_VERSION_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)+)-([0-9]+)(?:-([0-9]+))?$")


def dsm_fixed_versions(description: str) -> list:
    """NVD 설명에서 DSM의 수정 버전 목록을 뽑는다. "DiskStation Manager (DSM)" 다음부터 allows나 다음 Synology 앞까지만 본다."""
    m = re.search(r"DiskStation Manager \(DSM\)", description or "")
    if not m:
        return []
    seg = description[m.end():]
    end = re.search(r"\ballows\b|Synology", seg)
    if end:
        seg = seg[:end.start()]
    out: list = []
    for v in re.findall(r"[0-9]+(?:\.[0-9]+)+-[0-9]+(?:-[0-9]+)?", seg):
        if v not in out:
            out.append(v)
    return out


def _dsm_parts(version: str) -> tuple | None:
    m = DSM_VERSION_RE.match(version or "")
    if not m:
        return None
    branch = [int(x) for x in m.group(1).split(".")]
    while len(branch) > 2 and branch[-1] == 0:
        branch.pop()
    return tuple(branch), int(m.group(2)), int(m.group(3) or 0)


def judge_dsm(device_version: str, fixed: list) -> tuple:
    """(patched, vulnerable, unknown 중 하나, 한 줄 이유)를 돌려준다.

    같은 갈래(productversion)의 수정 버전이 있으면 (build, smallfix)를 비교한다. 같은 갈래가 없으면
    장비 갈래가 모든 수정 갈래보다 높을 때만 patched이고 모두보다 낮을 때만 vulnerable이다.
    """
    dev = _dsm_parts(device_version)
    if dev is None:
        return "unknown", "장비 버전 형식을 알 수 없음"
    parsed = [(v, _dsm_parts(v)) for v in fixed]
    parsed = [(v, p) for v, p in parsed if p is not None]
    if not parsed:
        return "unknown", "수정 버전을 알 수 없음"
    same = [(v, p) for v, p in parsed if p[0] == dev[0]]
    if same:
        v, p = min(same, key=lambda x: (x[1][1], x[1][2]))
        if (dev[1], dev[2]) >= (p[1], p[2]):
            return "patched", "같은 갈래의 수정 버전 %s 이상" % v
        return "vulnerable", "수정 버전 %s보다 낮음" % v
    branches = [p[0] for _, p in parsed]
    if dev[0] > max(branches):
        return "patched", "모든 수정 갈래보다 높은 버전"
    if dev[0] < min(branches):
        return "vulnerable", "모든 수정 갈래보다 낮은 버전"
    return "unknown", "수정 갈래 사이의 버전이라 판단할 수 없음"


# ---------------------------------------------------------------- 컨테이너 버전 판정(NVD CPE 범위)

TAG_VERSION_RE = re.compile(r"v?([0-9]+(?:\.[0-9]+){1,3})(.*)")
CPE_NUMBER_RE = re.compile(r"[0-9]+(?:\.[0-9]+){0,3}")
PLATFORM_SUFFIXES = ("-ubuntu", "-alpine", "-debian", "-slim")
SECURITY_TAG_RE = re.compile(r"-security-[0-9]+(?:-(?:ubuntu|alpine|debian|slim))?")
CONTAINER_BASIS = " (컨테이너 기준)"


def tag_version(tag: str) -> tuple | None:
    """이미지 태그를 (숫자 튜플, suffix)로 나눈다. 점이 하나도 없거나 버전으로 시작하지 않으면 None이다."""
    m = TAG_VERSION_RE.fullmatch(tag or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split(".")), m.group(2)


def suffix_kind(suffix: str) -> str:
    """plain(릴리스나 플랫폼 표시)과 security(-security-NN)와 uncertain(그 밖)으로 나눈다."""
    if suffix == "" or suffix in PLATFORM_SUFFIXES:
        return "plain"
    if SECURITY_TAG_RE.fullmatch(suffix):
        return "security"
    return "uncertain"


def cpe_version(text) -> tuple | None:
    """CPE의 경계 값이나 개별 버전을 숫자 튜플로 읽는다. 숫자와 점 말고 다른 글자가 있으면 None이다."""
    if not isinstance(text, str) or not CPE_NUMBER_RE.fullmatch(text):
        return None
    return tuple(int(x) for x in text.split("."))


def _cmp(a: tuple, b: tuple) -> int:
    """짧은 쪽을 0으로 채워 비교한다."""
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _parse_cpe_match(m: dict) -> dict:
    """CPE 일치 항목 하나를 range(범위)와 indiv(개별 버전)와 bad(비교 불가) 가운데 하나로 풀어 둔다."""
    crit = m.get("criteria")
    if m.get("bad") or not isinstance(crit, str) or len(crit) > NVD_STR_MAX:
        return {"kind": "bad"}
    parts = re.split(r"(?<!\\):", crit)
    if len(parts) < 7 or parts[6] not in ("-", "*"):
        return {"kind": "bad"}
    bounds: dict = {}
    for key in NVD_BOUNDS:
        if m.get(key) is not None:
            t = cpe_version(m[key])
            if t is None:
                return {"kind": "bad"}
            bounds[key] = t
    if parts[5] in ("*", "-"):
        return {"kind": "range", "bounds": bounds}
    t = cpe_version(parts[5])
    if t is None:
        return {"kind": "bad"}
    return {"kind": "indiv", "ver": t, "text": parts[5], "update": parts[6]}


def _eval_item(item: dict, cv: tuple, kind: str) -> str:
    """in(영향 범위 안)과 out과 unsure(비교 불가) 가운데 하나를 돌려준다."""
    if item["kind"] == "bad":
        return "unsure"
    if item["kind"] == "indiv":
        if _cmp(cv, item["ver"]) != 0:
            return "out"
        if kind == "plain":
            return "in"
        # 보안판은 개별 버전(update -)과 일치하지 않는다. 그 밖의 경우는 알 수 없다.
        return "out" if kind == "security" and item["update"] == "-" else "unsure"
    bounds = item["bounds"]
    same = {k for k, t in bounds.items() if _cmp(cv, t) == 0}
    if same and (kind == "uncertain" or (kind == "security" and same & {"versionEndIncluding", "versionStartExcluding"})):
        return "unsure"
    for key, t in bounds.items():
        c = _cmp(cv, t)
        if (key == "versionStartIncluding" and c < 0) or (key == "versionStartExcluding" and c <= 0) \
                or (key == "versionEndIncluding" and c > 0) or (key == "versionEndExcluding" and c >= 0):
            return "out"
    return "in"


def _product_matches(matches: list, cpe: str) -> list:
    """NVD cpeMatch 가운데 이 제품(cpe)의 영향 항목만 남긴다."""
    prefix = "cpe:2.3:a:%s:" % cpe.lower()
    return [m for m in matches or [] if isinstance(m, dict) and m.get("vulnerable") is not False
            and isinstance(m.get("criteria"), str) and m["criteria"].lower().startswith(prefix)]


def _pinned_tag_parts(tag: str) -> tuple | None:
    """fix_base_tag와 next_fix_tag가 함께 쓰는 전처리다. (숫자 셋, suffix 종류, v 접두, 플랫폼 suffix)를 돌려준다.

    버전이 아니거나 숫자가 셋이 아니거나 suffix가 불확실이면 None이다.
    """
    tv = tag_version(tag)
    if tv is None:
        return None
    nums, suffix = tv
    kind = suffix_kind(suffix)
    if kind == "uncertain" or len(nums) != 3:
        return None
    return nums, kind, "v" if tag.startswith("v") else "", next((s for s in PLATFORM_SUFFIXES if suffix.endswith(s)), "")


def fix_base_tag(tag: str, matches: list, cpe: str) -> str | None:
    """vulnerable로 판정된 태그의 수정 기준 태그를 돌려준다. 없으면 None이다.

    걸린 범위의 같은 갈래(major.minor) versionEndExcluding 값 e마다 e와 e-security-01을, 개별 버전(update -)으로 걸리면
    그 버전의 -security-01을 후보로 둔다. 후보를 오름차순으로 judge_cpe에 다시 넣어 처음 patched가 되는 것이 답이다.
    현재 태그의 v 접두와 플랫폼 suffix는 유지한다(-security-01-ubuntu 순서). 레지스트리는 보지 않는다.
    """
    parts = _pinned_tag_parts(tag)
    if parts is None:
        return None
    nums, kind, prefix, platform = parts
    bases: set = set()  # (기준 버전, 기준 버전 자체도 후보인가)
    for it in (_parse_cpe_match(m) for m in _product_matches(matches, cpe)):
        if _eval_item(it, nums, kind) != "in":
            continue
        if it["kind"] == "range":
            e = it["bounds"].get("versionEndExcluding")
            if e is not None and len(e) == 3 and e[:2] == nums[:2] and _cmp(nums, e) < 0:
                bases.add((e, True))
        elif it["kind"] == "indiv" and it["update"] == "-":
            bases.add((nums, False))
    for base, plain in sorted(bases, key=lambda b: (b[0], not b[1])):
        for secure in ([False, True] if plain else [True]):
            cand = prefix + ".".join(str(x) for x in base) + ("-security-01" if secure else "") + platform
            if judge_cpe(cand, matches, cpe)[0] == "patched":
                return cand
    return None


def next_fix_tag(tag: str, matches: list, cpe: str) -> str | None:
    """같은 갈래에 수정 기준이 없을 때 NVD가 말하는 다음 수정 기준 태그를 돌려준다. 없으면 None이다.

    이 제품 범위 항목의 versionEndExcluding 값 가운데 숫자 셋이고 현재 버전보다 큰 것을 갈래와 상관없이 오름차순으로 본다.
    값 e마다 e와 e-security-01을 후보로 두고 judge_cpe가 처음 patched로 보는 것이 답이다(undecided나 unknown은 다음 후보로 넘어간다).
    현재 태그의 v 접두와 플랫폼 suffix는 유지한다. 레지스트리는 보지 않는다.
    """
    parts = _pinned_tag_parts(tag)
    if parts is None:
        return None
    nums, _kind, prefix, platform = parts
    ends: set = set()
    for it in (_parse_cpe_match(m) for m in _product_matches(matches, cpe)):
        e = it["bounds"].get("versionEndExcluding") if it["kind"] == "range" else None
        if e is not None and len(e) == 3 and _cmp(e, nums) > 0:
            ends.add(e)
    for e in sorted(ends):
        for secure in (False, True):
            cand = prefix + ".".join(str(x) for x in e) + ("-security-01" if secure else "") + platform
            if judge_cpe(cand, matches, cpe)[0] == "patched":
                return cand
    return None


def fix_note_for(tag: str, matches: list, cpe: str) -> str:
    """수정 기준을 찾지 못한 까닭을 나눈다. 현재 버전이 든 범위 가운데 끝 경계가 없는 것이 있으면 open_ended이고 그 밖은 unknown이다."""
    tv = tag_version(tag)
    if tv is None:
        return "unknown"
    kind = suffix_kind(tv[1])
    for it in (_parse_cpe_match(m) for m in _product_matches(matches, cpe)):
        if (it["kind"] == "range" and "versionEndExcluding" not in it["bounds"] and "versionEndIncluding" not in it["bounds"]
                and _eval_item(it, tv[0], kind) == "in"):
            return "open_ended"
    return "unknown"


def judge_cpe(version_text: str, matches: list, cpe: str, truncated: bool = False) -> tuple:
    """컨테이너 이미지 태그를 NVD CPE 범위와 비교한다.

    (state, reason, affected_max, info)를 돌려준다. info는 {"patched_by", "security_tag", "fix_base"}이고 fix_base는 branch_fix의 근거가 된 versionEndExcluding 값이다.
    patched_by는 above_max(영향 최대 버전보다 높음)와 branch_fix(같은 갈래의 수정 기준 이상)와 None 가운데 하나다.
    """
    info = {"patched_by": None, "security_tag": False, "fix_base": ""}
    if truncated:
        return "unknown", "NVD 범위 목록이 너무 길어 일부만 받음", None, info
    mine = _product_matches(matches, cpe)
    if not mine:
        if not matches:
            return "unknown", "NVD가 아직 영향 버전을 정하지 않음", None, info
        return "unknown", "NVD 범위에 이 제품이 없음", None, info
    parsed = [_parse_cpe_match(m) for m in mine]
    # 영향 최대 버전: 범위의 End 값과 개별 버전 가운데 최댓값이다.
    cands: list = []
    open_ended = has_end_excl = False
    for it in parsed:
        if it["kind"] == "indiv":
            cands.append((it["ver"], it["text"], "individual"))
        elif it["kind"] == "range":
            ends = [(it["bounds"][k], k) for k in ("versionEndExcluding", "versionEndIncluding") if k in it["bounds"]]
            open_ended = open_ended or not ends
            for t, k in ends:
                cands.append((t, ".".join(str(x) for x in t), "end_incl" if k == "versionEndIncluding" else "end_excl"))
                has_end_excl = has_end_excl or k == "versionEndExcluding"
    amax = amax_text = None
    from_incl = False
    for t, text, src in cands:
        if amax is None or _cmp(t, amax) > 0:
            amax, amax_text, from_incl = t, text, src == "end_incl"
        elif _cmp(t, amax) == 0:
            from_incl = from_incl or src == "end_incl"
    tv = tag_version(version_text)
    if tv is None:
        return "unknown", "태그가 버전이 아님", amax_text, info
    nums, suffix = tv
    kind = suffix_kind(suffix)
    info["security_tag"] = kind == "security"
    if len(nums) < 3:
        return "unknown", "움직이는 태그라 실제 버전을 알 수 없음", amax_text, info
    results = [_eval_item(it, nums, kind) for it in parsed]
    if "in" in results:
        return "vulnerable", "NVD 영향 범위에 듦", amax_text, info
    if "unsure" in results:
        if any(it["kind"] == "bad" for it in parsed):
            return "unknown", "NVD 범위 항목을 해석할 수 없음", amax_text, info
        return "unknown", "태그 표기(%s)로는 NVD 경계 버전과 비교할 수 없음" % (suffix or version_text), amax_text, info
    if kind == "uncertain":  # 범위 안이면 위에서 vulnerable로 끝났다. 사전 배포판은 수정 여부를 말할 수 없다.
        return "unknown", "사전 배포판 태그라 판단할 수 없음", amax_text, info
    if amax is not None and has_end_excl and not open_ended and not from_incl:
        c = _cmp(nums, amax)
        if c > 0 or (c == 0 and kind == "security"):
            info["patched_by"] = "above_max"
            return "patched", "NVD 영향 최대 버전 %s보다 높음" % amax_text, amax_text, info
    branch = (nums + (0, 0))[:2]
    in_branch = lambda t: (t + (0, 0))[:2] == branch
    undecided = False  # 같은 갈래에 수정 기준이 있어도 수정 여부가 정해지지 않은 범위가 남은 경우다.
    for it in parsed:
        e = it["bounds"].get("versionEndExcluding") if it["kind"] == "range" else None
        if e is None or not in_branch(e) or _cmp(nums, e) < 0:
            continue
        if (open_ended
                or any(o["kind"] == "range" and "versionEndIncluding" in o["bounds"] and in_branch(o["bounds"]["versionEndIncluding"])
                       and _cmp(o["bounds"]["versionEndIncluding"], e) >= 0 for o in parsed)
                or any(o["kind"] == "indiv" and in_branch(o["ver"]) and _cmp(o["ver"], nums) > 0 for o in parsed)):
            undecided = True
            continue
        info["patched_by"] = "branch_fix"
        info["fix_base"] = ".".join(str(x) for x in e)  # 근거가 된 versionEndExcluding 값이다.
        return "patched", "같은 갈래의 수정 기준 %s 이상" % info["fix_base"], amax_text, info
    if undecided:
        return "unknown", "같은 갈래에 수정 여부가 정해지지 않은 범위가 있음", amax_text, info
    if amax is not None and _cmp(nums, amax) < 0:
        return "unknown", "NVD 영향 범위 사이의 버전이라 판단할 수 없음", amax_text, info
    return "unknown", "NVD 영향 범위만으로는 수정 여부를 알 수 없음", amax_text, info


def split_image(image: str) -> tuple:
    """컨테이너 이미지를 (정규화한 이름, 태그, digest 여부)로 나눈다.

    태그는 마지막 /의 뒤쪽에 있는 :의 뒷부분이다(host:5000/x의 포트와 구분한다). 이름은 소문자로 바꾸고
    앞의 docker.io/와 library/를 지운다.
    """
    name, sep, _ = image.partition("@")
    tag = ""
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    name = name.lower()
    for pre in ("docker.io/", "library/"):
        if name.startswith(pre):
            name = name[len(pre):]
    return name, tag, bool(sep)


# 다른 갈래 태그 변경에서 뺄 데이터베이스 이미지 이름이다. 이미지 저장소 경로의 마지막 조각에 부분 문자열로 들어 있으면 뺀다.
# 화면 patch.py의 OFFICIAL_DB는 공식 이미지 안내에 쓰여 쓰임이 다르므로 이 목록과 맞추지 않는다.
# 데이터를 제자리에서 바꾸는 저장소류(검색, 시계열, 분산 저장소, 객체 저장소)도 같이 뺀다.
DB_IMAGE_WORDS = ("postgres", "mysql", "mariadb", "redis", "mongo", "valkey", "timescale", "percona", "postgis",
                  "elasticsearch", "opensearch", "influxdb", "clickhouse", "cassandra", "couchdb", "neo4j",
                  "cockroach", "etcd", "minio", "rabbitmq", "kafka", "zookeeper", "solr", "memcached")


def _probes_of(hits: list) -> list:
    """맞은 software 항목 가운데 images와 cpe가 모두 있는 것을 probes 모양으로 만든다."""
    out: list = []
    for sw in hits:
        imgs = [i for i in sw.get("images") or [] if isinstance(i, str) and i]
        cpe = sw.get("cpe")
        if imgs and isinstance(cpe, str) and cpe:
            out.append({"software": str(sw.get("name", ""))[:NAME_MAX], "images": imgs, "cpe": cpe,
                        "nodes": [n for n in sw.get("nodes") or [] if isinstance(n, str) and NODE_ID_RE.match(n)]})
    return out


def container_node_verdicts(it: dict, client: NvdClient, images: dict, software: list, skip=()) -> dict:
    """KEV 항목 하나의 노드별 컨테이너 판정을 만든다. images.json에서 scan_ok가 true인 노드만 본다."""
    probes = _probes_of(matched_software(it.get("vendor", ""), it.get("product", ""), software))
    out: dict = {}
    rec = [False, None]  # NVD는 맞는 컨테이너가 있을 때 한 번만 묻는다.
    for n in it.get("nodes") or []:
        nd = images.get(n)
        if n in skip or not (isinstance(nd, dict) and nd.get("scan_ok") is True):
            continue
        mine = [p for p in probes if n in p["nodes"]]
        rows: list = []
        for c in nd.get("containers") or []:
            if not isinstance(c, dict) or not isinstance(c.get("image"), str):
                continue
            name, tag, has_digest = split_image(c["image"])
            probe = next((p for p in mine if name in {split_image(i)[0] for i in p["images"]}), None)
            if probe is None:
                continue
            if not rec[0]:
                rec[0], rec[1] = True, client.entry(it["cve"], True)
            entry = rec[1]
            tv = tag_version(tag)
            version_text = "" if has_digest else tag
            if not entry or not isinstance(entry.get("cpe"), list):
                state, reason, amax, info = "unknown", "NVD 범위를 받지 못함", None, {"patched_by": None, "security_tag": False, "fix_base": ""}
            else:
                state, reason, amax, info = judge_cpe(version_text, entry["cpe"], probe["cpe"], bool(entry.get("truncated")))
            if state in ("patched", "vulnerable"):
                reason += CONTAINER_BASIS
            pinned = bool(tv and len(tv[0]) == 3 and not has_digest)
            fix = None
            if state == "vulnerable" and pinned and entry and isinstance(entry.get("cpe"), list):
                fix = fix_base_tag(version_text, entry["cpe"], probe["cpe"])
            fix_next = fix_scope = fix_note = None  # 수정판이 없을 때 공지 안내에 쓴다. 태그 변경 조건(retag)에는 쓰지 않는다.
            if state == "vulnerable" and pinned and entry and isinstance(entry.get("cpe"), list) and fix is None:
                fix_next = next_fix_tag(version_text, entry["cpe"], probe["cpe"])
                if fix_next:
                    cur_n, nxt_n = tv[0], tag_version(fix_next)[0]
                    fix_scope = "branch" if nxt_n[:2] == cur_n[:2] else ("minor" if nxt_n[:1] == cur_n[:1] else "major")
                else:
                    fix_note = fix_note_for(version_text, entry["cpe"], probe["cpe"])
            fix_tv = tag_version(fix) if fix else None
            retag = bool(fix_tv and tv and fix_tv[0][:2] == tv[0][:2] and n == SETTINGS["local_node"]
                         and c.get("status") in IMAGE_OK and c.get("project") and c.get("service"))
            # 수정판이 없고 다른 갈래의 다음 수정 버전만 있을 때 쓰는 태그 변경이다. 데이터베이스 이미지는 데이터 구조가 바뀔 수 있어 뺀다.
            retag_next = bool(fix is None and isinstance(fix_next, str) and fix_scope in ("minor", "major")
                              and n == SETTINGS["local_node"] and c.get("status") in IMAGE_OK
                              and c.get("project") and c.get("service")
                              and not any(w in name.rsplit("/", 1)[-1] for w in DB_IMAGE_WORDS))
            # 중지는 설정이 켜져 있고(null이 아님) project가 보호 목록에 없고 caution 대상이 아닐 때만 보인다.
            stop_protect = SETTINGS["stop_protect"]
            stoppable = bool(state == "vulnerable" and n == SETTINGS["local_node"] and c.get("project") and c.get("service")
                             and stop_protect is not None and c.get("project") not in stop_protect and not c.get("caution"))
            rows.append({"name": str(c.get("name", "")), "project": str(c.get("project", "")),
                         "service": str(c.get("service", "")), "image": c["image"], "version": version_text,
                         "state": state, "pinned": pinned,
                         "fix": fix, "retag": retag, "retag_next": retag_next, "stoppable": stoppable, "fix_next": fix_next, "fix_scope": fix_scope, "fix_note": fix_note,
                         "reason": reason, "affected_max": amax, "patched_by": info["patched_by"],
                         "security_tag": info["security_tag"], "product": probe["software"],
                         "fix_base": info["fix_base"]})
        if not rows:
            continue
        states = [r["state"] for r in rows]
        state = "vulnerable" if "vulnerable" in states else ("patched" if all(s == "patched" for s in states) else "unknown")
        rep = next((r for r in rows if r["state"] == state), rows[0]) if state != "patched" else rows[0]
        out[n] = {"state": state, "source": "container", "product": rep["product"], "version": rep["version"],
                  "fixed": [rep["fix_base"]] if state == "patched" and rep["patched_by"] == "branch_fix" else [],
                  "read_at": nd.get("scanned_at"), "reason": rep["reason"],
                  "affected_max": rep["affected_max"], "patched_by": rep["patched_by"] if state == "patched" else None,
                  "security_tag": rep["security_tag"],
                  "containers": [{k: v for k, v in r.items() if k not in ("product", "fix_base")} for r in rows]}
    return out


def apply_verdicts(items: list, versions: dict, client: NvdClient, images: dict | None = None,
                   software: list | None = None) -> None:
    """맞은 KEV 항목마다 버전을 읽은 노드의 판정(verdicts)을 붙인다. NVD는 그런 CVE에만 묻는다.

    DSM 판정이 먼저 돈다. 그 뒤 images(images.json의 nodes)와 software가 있으면 컨테이너 판정을 더한다.
    컨테이너 경로는 항목 단위로 예외를 가둬 DSM 판정을 지우지 않는다.
    client.want_refs가 참이면 맞은 항목마다 NVD 참고 링크를 advisories에 붙인다. 받지 못하면 [] 그대로이고 판정에는 영향이 없다.
    """
    for it in items:
        it["verdicts"] = {}
        it["advisories"] = []
        if not it.get("matched"):
            continue
        if getattr(client, "want_refs", False):
            try:
                e = client.entry(it["cve"], False)
                refs = e.get("refs") if isinstance(e, dict) else None
                if isinstance(refs, list):
                    it["advisories"] = copy.deepcopy(refs)
            except Exception as exc:
                print("[verdict] %s 참고 링크를 붙이지 못했습니다. %s" % (it.get("cve"), safe_error(exc)), file=sys.stderr, flush=True)
        read = [n for n in it.get("nodes") or []
                if isinstance(versions.get(n), dict) and versions[n].get("version") and versions[n].get("kind") in PROBE_KINDS]
        if read:
            desc = client.description(it["cve"])
            fixed = dsm_fixed_versions(desc or "")
            for n in read:
                v = versions[n]
                state, reason = judge_dsm(v["version"], fixed) if desc else ("unknown", "NVD 설명을 받지 못함")
                it["verdicts"][n] = {"state": state, "version": v["version"], "fixed": fixed,
                                     "read_at": v.get("read_at"), "reason": reason}
        if not images or not software:
            continue
        try:
            it["verdicts"].update(container_node_verdicts(it, client, images, software, skip=set(it["verdicts"])))
        except Exception as exc:
            print("[verdict] %s 컨테이너 판정을 붙이지 못했습니다. %s" % (it.get("cve"), safe_error(exc)), file=sys.stderr, flush=True)


def refresh_verdicts(state_dir: Path, software: list | None = None, http=nvd_http, now=time.time,
                     sleep=time.sleep) -> None:
    """장비 버전이나 컨테이너 조회 결과가 바뀌었을 때 받아 둔 kev.json의 판정만 다시 계산한다(KEV 목록은 다시 받지 않는다).

    NVD 조회는 잠금 밖에서 하고 쓰기 직전에 잠금 안에서 kev.json을 다시 읽어 cve별 verdicts만 바꿔 쓴다.
    want_refs를 켜지 않으므로 kev.json의 advisories는 그대로 남는다.
    """
    data = read_json(state_dir / "kev.json")
    if not isinstance(data.get("items"), list):
        return
    items = [dict(i) for i in data["items"] if isinstance(i, dict)]
    apply_verdicts(items, read_json(state_dir / "versions.json").get("nodes") or {}, NvdClient(state_dir, http, now, sleep),
                   read_json(state_dir / "images.json").get("nodes") or {}, software)
    fresh = {i.get("cve"): i["verdicts"] for i in items}
    with state_lock(state_dir):
        cur = read_json(state_dir / "kev.json")
        if not isinstance(cur.get("items"), list):
            return
        for i in cur["items"]:
            if isinstance(i, dict) and i.get("cve") in fresh:
                i["verdicts"] = fresh[i["cve"]]
        write_atomic(state_dir / "kev.json", cur)


def fetch_kev(url: str = KEV_URL, timeout: int = KEV_TIMEOUT) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def match_software(vendor: str, product: str, software: list) -> bool:
    return bool(matched_software(vendor, product, software))


def matched_software(vendor: str, product: str, software: list) -> list:
    """맞은 제품 항목 목록을 돌려준다. 화면이 취약점을 장비 카드에 붙일 때 nodes를 쓴다."""
    hay = (vendor + "\n" + product).lower()
    return [sw for sw in software if any(word and word in hay for word in sw.get("match") or [])]


def kev_vendor_links(notes) -> list:
    """KEV notes에서 제조사 공지 주소를 최대 3개 뽑는다.

    앞뒤 공백을 지우고 ;나 줄바꿈으로 나눈 조각 전체가 주소이거나 "이름표: 주소" 꼴일 때 주소만 꺼내 vendor_link로 거른다. 그 밖의 조각과 중복은 버린다.
    """
    out: list = []
    for piece in re.split(r"\s*[;\n]\s*", notes.strip()) if isinstance(notes, str) else []:
        if not piece:
            continue
        m = None if safe_url(piece) else re.fullmatch(r"[^:]+:\s*(\S+)", piece)
        url = vendor_link(m.group(1) if m else piece)
        if url and url not in out:
            out.append(url)
    return out[:KEV_LINKS_MAX]


def build_kev(catalog: dict, software: list, today: datetime, days: int = KEV_DAYS) -> list:
    """KEV 목록에서 최근 days일에 추가된 항목만 골라 우리 제품과 맞춘다."""
    cutoff = (today - timedelta(days=days)).strftime("%Y-%m-%d")
    items: list = []
    for v in catalog.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip()
        added = str(v.get("dateAdded") or "").strip()
        if not CVE_RE.match(cve) or not DATE_RE.match(added) or added < cutoff:
            continue
        vendor = " ".join(str(v.get("vendorProject") or "").split())[:NAME_MAX]
        product = " ".join(str(v.get("product") or "").split())[:NAME_MAX]
        name = " ".join(str(v.get("vulnerabilityName") or "").split())[:NAME_MAX]
        hits = matched_software(vendor, product, software)
        items.append({"cve": cve, "vendor": vendor, "product": product, "name": name,
                      "added": added, "matched": bool(hits), "probes": _probes_of(hits),
                      "required_action": " ".join(str(v.get("requiredAction") or "").split())[:KEV_ACTION_MAX],
                      "vendor_links": kev_vendor_links(v.get("notes")),
                      "os_package": any(sw.get("os_package") for sw in hits),
                      "nodes": sorted({n for sw in hits for n in sw.get("nodes") or [] if NODE_ID_RE.match(n)}),
                      "software": sorted({sw.get("name", "")[:NAME_MAX] for sw in hits})})
    items.sort(key=lambda i: (i["added"], i["cve"]), reverse=True)
    return items


def cmd_kev(state_dir: Path = STATE_DIR, input_path: str | None = None, assets: dict | None = None,
            fetch=fetch_kev, now=time.time, nvd=nvd_http, sleep=time.sleep) -> int:
    assets = assets if assets is not None else load_assets()
    try:
        if input_path:
            catalog = json.loads(Path(input_path).read_text(encoding="utf-8"))
        else:
            catalog = fetch()
        if not isinstance(catalog, dict) or not isinstance(catalog.get("vulnerabilities"), list):
            raise ValueError("vulnerabilities 목록이 없습니다")
    except Exception as exc:
        # 받지 못하면 기존 state/kev.json을 그대로 둔다.
        print("[kev] 목록을 받지 못했습니다. 기존 파일을 유지합니다. %s: %s" % (type(exc).__name__, exc),
              file=sys.stderr, flush=True)
        return 1
    today = datetime.fromtimestamp(now(), tz=timezone.utc)
    items = build_kev(catalog, assets["software"], today)
    try:
        apply_verdicts(items, read_json(state_dir / "versions.json").get("nodes") or {},
                       NvdClient(state_dir, nvd, now, sleep, want_refs=True), read_json(state_dir / "images.json").get("nodes") or {},
                       assets["software"])
    except Exception as exc:  # 판정을 못 붙여도 KEV 목록은 쓴다.
        print("[kev] 장비 버전 판정을 붙이지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
        for it in items:
            it.setdefault("verdicts", {})
            it.setdefault("advisories", [])
    with state_lock(state_dir):
        write_atomic(state_dir / "kev.json", {
            "generated_at": int(now()),
            "catalog_version": str(catalog.get("catalogVersion") or "")[:40],
            "days": KEV_DAYS,
            "items": items,
        })
    print("[kev] 최근 %d일 항목 %d개, 우리 시스템 해당 %d개" % (
        KEV_DAYS, len(items), sum(1 for i in items if i["matched"])), flush=True)
    return 0


# ---------------------------------------------------------------- 텔레그램 알림

# 봇 토큰과 대화방 번호를 담은 파일이다. 환경 변수, 설정의 telegram_env, 기본 경로 순으로 고른다.
TG_ENV_DEFAULT = Path.home() / ".config" / "patch-runner" / "telegram.env"
TG_TIMEOUT = 15
NOTIFY_REPEAT_SECONDS = 7 * 24 * 3600


class TelegramNotConfigured(Exception):
    """텔레그램 설정 파일을 어디에도 지정하지 않았고 기본 경로에도 없다. 선택 기능이라 오류가 아니다."""


def tg_env_path() -> Path:
    """텔레그램 설정 파일 경로를 돌려준다. 설정 값의 ~는 홈 폴더로 푼다."""
    chosen = os.environ.get("SECDASH_TG_ENV") or SETTINGS.get("telegram_env")
    return Path(os.path.expanduser(chosen)) if chosen else TG_ENV_DEFAULT


def load_tg_credentials(path: Path | None = None) -> tuple:
    """텔레그램 봇의 .env에서 봇 토큰과 대화방 번호를 읽는다. 값은 복사하거나 출력하지 않는다.

    경로를 하나도 지정하지 않았고 기본 경로에도 파일이 없으면 TelegramNotConfigured를 낸다.
    경로를 지정했는데 파일이 없으면 설정 실수이므로 FileNotFoundError를 그대로 낸다.
    """
    if path is None:
        if (not os.environ.get("SECDASH_TG_ENV") and not SETTINGS.get("telegram_env")
                and not TG_ENV_DEFAULT.exists()):
            raise TelegramNotConfigured("텔레그램 설정이 없습니다")
        path = tg_env_path()
    vals: dict = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, val = line.partition("=")
        if sep and key.strip() in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
            vals[key.strip()] = val.strip().strip("\"'")
    token, chat = vals.get("TELEGRAM_BOT_TOKEN", ""), vals.get("TELEGRAM_CHAT_ID", "")
    if not re.match(r"^\d+:[A-Za-z0-9_-]+$", token) or not re.match(r"^-?\d+$", chat):
        raise ValueError("봇 토큰이나 대화방 번호 형식이 맞지 않습니다")
    return token, chat


def send_telegram(text: str, creds: tuple, timeout: int = TG_TIMEOUT, buttons: list | None = None) -> None:
    token, chat = creds
    payload = {"chat_id": chat, "text": text[:3800], "disable_web_page_preview": True}
    if buttons:
        payload["reply_markup"] = {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in buttons]]}
    body = json.dumps(payload).encode()
    req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % token, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ok = json.loads(resp.read().decode("utf-8")).get("ok")
    except Exception as exc:
        # 오류 문구에 요청 주소(토큰)가 들어갈 수 있어 종류만 남긴다.
        raise RuntimeError("텔레그램 전송 실패: %s" % type(exc).__name__) from None
    if not ok:
        raise RuntimeError("텔레그램이 ok가 아닌 응답을 보냈습니다")


# ---- 컨테이너 중지 기록(container-stops.json)
# 화면에서 취약한 컨테이너를 멈추면 patchd만 이 파일에 쓴다. 쓰고 고치는 일은 모두 state_lock 안에서 한다.

STOPS_FILE = "container-stops.json"
STOP_ID_RE = re.compile(r"[0-9a-f]{64}")
STOP_RESTART_RE = re.compile(r"[a-z-]{0,20}")
STOP_JOB_RE = re.compile(r"[0-9a-f]{12}")  # 작업 번호(16진수 12자리, REQUEST_RE와 같음)다. 화면 서버와 화면의 검사와 같다.
STOP_CVES_MAX = 20


def stop_key(node: str, project: str, service: str) -> str:
    return "%s|%s|%s" % (node, project, service)


def stop_record_ok(key, rec) -> bool:
    """기록 하나가 약속한 형식인지 본다. 어긋나는 기록은 읽는 쪽이 버린다(화면 서버도 같은 검사를 한다)."""
    if not isinstance(key, str) or not isinstance(rec, dict):
        return False
    parts = key.split("|")
    if len(parts) != 3 or not NODE_ID_RE.fullmatch(parts[0]) or not NAME_RE.fullmatch(parts[1]) or not NAME_RE.fullmatch(parts[2]):
        return False
    cves = rec.get("cves")
    at = rec.get("at")
    checks = (
        isinstance(rec.get("name"), str) and CONTAINER_RE.fullmatch(rec["name"]),
        isinstance(rec.get("image"), str) and IMAGE_RE.fullmatch(rec["image"]),
        isinstance(rec.get("id"), str) and STOP_ID_RE.fullmatch(rec["id"]),
        isinstance(cves, list) and 1 <= len(cves) <= STOP_CVES_MAX
        and all(isinstance(c, str) and CVE_RE.fullmatch(c) for c in cves),
        isinstance(at, int) and not isinstance(at, bool),
        isinstance(rec.get("restart"), str) and STOP_RESTART_RE.fullmatch(rec["restart"]),
        isinstance(rec.get("job"), str) and STOP_JOB_RE.fullmatch(rec["job"]),
        "pending" not in rec or rec["pending"] is True,
    )
    return all(checks)


def load_stops(state_dir: Path) -> dict:
    """container-stops.json에서 검사를 통과한 기록만 돌려준다. 파일이 없거나 깨졌으면 빈 객체다."""
    raw = read_json(state_dir / STOPS_FILE).get("stops")
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if stop_record_ok(k, v)}


def save_stops(state_dir: Path, stops: dict) -> None:
    """state_lock 안에서만 부른다."""
    write_atomic(state_dir / STOPS_FILE, {"stops": stops})


def reconcile_stops(state_dir: Path, node: str, scan_started_at: float, running_keys, now=time.time) -> list:
    """컨테이너 조회 결과에 맞춰 그 장비의 중지 기록을 정리한다. 지우거나 확정한 기록마다 한 줄을 출력하고 그 줄 목록을 돌려준다.

    조회가 이번에 images.json에 반영된 관리 호스트의 scan_ok 결과로만 부른다. running_keys는 그 결과의 (project, service) 집합이다.
    조회가 시작된 뒤에 쓴 기록(at이 조회 시작 이후)은 조회가 보지 못했을 수 있어 건드리지 않는다.
    확정 기록은 서비스가 실행 중이면 지운다. pending 기록은 그 작업이 끝났을 때만 보고 실행 중이면 지우고 아니면 확정한다.
    state_lock은 다시 들어갈 수 없으므로 이 함수는 잠금을 쥔 채 부르지 않는다.
    """
    lines: list = []
    # at은 int(시각)이라 조회 시작 시각의 소수 부분은 버려 같은 초에 쓴 기록을 조회 뒤의 기록으로 본다.
    started = int(scan_started_at)
    with state_lock(state_dir):
        stops = load_stops(state_dir)
        active = {j.get("id") for j in load_jobs(state_dir) if j.get("status") in ("queued", "running")}
        t = int(now())
        changed = False
        for key, rec in list(stops.items()):
            n, project, service = key.split("|")
            if n != node or rec["at"] >= started:
                continue
            running = (project, service) in running_keys
            if rec.get("pending"):
                if rec["job"] in active:
                    continue
                if running:
                    del stops[key]
                    lines.append("%s %s/%s: 다시 떠서 중지 기록을 지웠습니다(중지가 끝나기 전에 작업이 멈춘 기록)" % (node, project, service))
                else:
                    rec.pop("pending")
                    rec["at"] = t
                    lines.append("%s %s/%s: 멈춘 것을 확인해 중지 기록을 확정했습니다" % (node, project, service))
                changed = True
            elif running:
                del stops[key]
                lines.append("%s %s/%s: 다시 떠서 중지 기록을 지웠습니다" % (node, project, service))
                changed = True
        if changed:
            save_stops(state_dir, stops)
    for line in lines:
        print("[stops] " + line, flush=True)
    return lines


def reconcile_images_entry(state_dir: Path, node_id: str, entry, scan_started_at: float, now=time.time) -> list:
    """반영된 images.json 노드 값으로 중지 기록을 맞춘다. 관리 호스트이고 scan_ok인 값에만 하고 실패해도 조회 결과에는 영향이 없다."""
    if node_id != SETTINGS["local_node"] or not isinstance(entry, dict) or entry.get("scan_ok") is not True:
        return []
    keys = {(c["project"], c["service"]) for c in entry.get("containers") or []
            if isinstance(c, dict) and c.get("project") and c.get("service")}
    try:
        return reconcile_stops(state_dir, node_id, scan_started_at, keys, now)
    except Exception as exc:
        print("[stops] 중지 기록을 맞추지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
        return []


def stop_mitigated(node: str, cve: str, item, stops) -> bool:
    """중지로 완화한 장비인지 판단한다. stops는 container-stops.json의 stops 객체이고 item은 kev 항목이다.

    참인 조건은 둘이다. 첫째 그 장비의 확정(pending이 아닌) 기록 가운데 cves에 이 CVE가 든 것이 있다.
    둘째 그 장비의 판정이 없거나 컨테이너 판정이고 판정과 모든 행이 patched다.
    화면 patch.html의 stopMitigated가 같은 규칙을 쓰며 docs/패치실행/homepage/stop-mitigated-cases.json이 두 쪽의 기대값을 맞춘다.
    """
    if not isinstance(stops, dict) or not isinstance(item, dict):
        return False
    prefix = node + "|"
    if not any(k.startswith(prefix) and stop_record_ok(k, r) and "pending" not in r and cve in r["cves"]
               for k, r in stops.items() if isinstance(k, str)):
        return False
    verdicts = item.get("verdicts")
    v = verdicts.get(node) if isinstance(verdicts, dict) else None
    if not isinstance(v, dict):
        return True
    rows = v.get("containers")
    return (v.get("source") == "container" and v.get("state") == "patched" and isinstance(rows, list)
            and all(isinstance(r, dict) and r.get("state") == "patched" for r in rows))


def build_alerts(patch: dict, kev: dict, now: float, stale_hours: int = 36, acks: dict | None = None,
                 stops: dict | None = None) -> list:
    """알릴 일을 (키, 문장) 목록으로 만든다. 키가 같으면 같은 일로 본다.

    acks는 vuln-acks.json의 acks다. KEV 항목의 장비가 모두 조치함이거나 버전 판정이 patched이거나 중지로 완화됐으면(stop_mitigated)
    그 항목은 알리지 않는다. stops는 container-stops.json의 stops다.
    """
    acks = acks or {}
    stops = stops or {}
    alerts: list = []
    generated = patch.get("generated_at") or 0
    if generated and now - generated > stale_hours * 3600:
        alerts.append(("stale", "패치 조회가 %d시간 넘게 멈춰 있습니다." % ((now - generated) // 3600)))
    for nid, n in sorted((patch.get("nodes") or {}).items()):
        if not n.get("scan_ok"):
            alerts.append(("scan_fail:" + nid, "%s: 조회 실패 (%s)" % (nid, str(n.get("error") or "")[:120])))
            continue
        if (n.get("pending") or {}).get("security"):
            alerts.append(("sec:%s:%s" % (nid, n["pending"]["security"]),
                           "%s: 보안 업데이트 %d건이 남아 있습니다" % (nid, n["pending"]["security"])))
    for it in (kev.get("items") or []):
        if it.get("matched"):
            nodes = [n for n in it.get("nodes") or [] if isinstance(n, str)]
            verdicts = it.get("verdicts") if isinstance(it.get("verdicts"), dict) else {}
            if nodes and all("%s|%s" % (n, it["cve"]) in acks
                             or (isinstance(verdicts.get(n), dict) and verdicts[n].get("state") == "patched")
                             or stop_mitigated(n, it["cve"], it, stops)
                             for n in nodes):
                continue
            alerts.append(("kev:" + it["cve"], "우리 제품 해당 취약점(CISA KEV) %s: %s %s" % (
                it["cve"], it.get("vendor", ""), it.get("product", ""))))
    return alerts


def cmd_notify(state_dir: Path = STATE_DIR, dry_run: bool = False, now=time.time,
               send=send_telegram, creds_loader=load_tg_credentials) -> int:
    def read(name: str) -> dict:
        try:
            return json.loads((state_dir / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
    t = now()
    patch = read("patch.json")
    acks = read("vuln-acks.json").get("acks")
    alerts = build_alerts(patch, read("kev.json"), t, acks=acks if isinstance(acks, dict) else {}, stops=load_stops(state_dir))
    sent = read("notified.json").get("sent") or {}
    # 사라진 일은 기록에서 빼서 다시 생기면 새로 알린다.
    sent = {k: v for k, v in sent.items() if k in {a[0] for a in alerts}}
    fresh = [a for a in alerts if a[0] not in sent or t - sent[a[0]] > NOTIFY_REPEAT_SECONDS]
    if not dry_run:
        rc_req = request_reboots(state_dir, patch, t, send, creds_loader)
    else:
        rc_req = 0
    if not fresh:
        print("[notify] 새로 알릴 일이 없습니다 (현재 %d건)" % len(alerts), flush=True)
        write_atomic(state_dir / "notified.json", {"sent": sent})
        return rc_req
    text = "[보안 대시보드] 확인이 필요한 일\n" + "\n".join("- " + a[1] for a in fresh)
    if dry_run:
        print("[notify] 보낼 내용(전송 안 함):\n" + text, flush=True)
        return 0
    try:
        send(text, creds_loader())
    except TelegramNotConfigured:
        print("[notify] 텔레그램 설정이 없어 알림을 보내지 않습니다 (알릴 일 %d건)" % len(fresh), flush=True)
        return rc_req
    except Exception as exc:
        print("[notify] %s: %s" % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    for k, _ in fresh:
        sent[k] = t
    write_atomic(state_dir / "notified.json", {"sent": sent})
    print("[notify] %d건을 보냈습니다" % len(fresh), flush=True)
    return rc_req


# ---------------------------------------------------------------- 재부팅 승인

REQUEST_RE = re.compile(r"^[0-9a-f]{12}$")
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
REQUEST_TTL = 24 * 3600
HELD_REPEAT = 7 * 24 * 3600
REBOOT_WAIT = 600
REBOOT_CMD = "sudo -n systemd-run --on-active=1m --unit=secdash-reboot systemctl reboot"
def health_script() -> str:
    """재부팅 전후 비교용 상태 조회 스크립트를 만든다. 점검할 유닛과 nft 표는 설정에서 읽는다."""
    units = SETTINGS.get("health_units") or []
    table = SETTINGS.get("health_nft_table")
    lines = ["export LC_ALL=C", 'echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"']
    if units:
        lines += [
            "for u in %s; do" % " ".join(shlex.quote(u) for u in units),
            '  st=$(systemctl is-active "$u" 2>/dev/null || true)',
            '  case "$st" in active|inactive|failed|activating) ;; *) st=absent ;; esac',
            '  echo "$u=$st"',
            "done",
        ]
    lines.append("if command -v docker >/dev/null 2>&1; then echo \"docker=$(sudo -n docker ps -q 2>/dev/null | wc -l | tr -d ' ')\"; else echo docker=absent; fi")
    if table:
        lines.append("if sudo -n nft list table inet %s >/dev/null 2>&1; then echo geo=yes; else echo geo=no; fi" % shlex.quote(table))
    return "\n" + "\n".join(lines) + "\n"


def health_summary(after: dict) -> str:
    """재부팅 뒤 상태를 설정된 유닛과 geo 순서로 한 줄에 적는다."""
    parts = ["docker %s" % after.get("docker")]
    parts += ["%s %s" % (u, after.get(u)) for u in SETTINGS.get("health_units") or []]
    if SETTINGS.get("health_nft_table"):
        parts.append("geo %s" % after.get("geo"))
    return ", ".join(parts)


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def request_reboots(state_dir: Path, patch: dict, t: float, send=send_telegram,
                    creds_loader=load_tg_credentials) -> int:
    """재부팅이 필요한 서버마다 승인 버튼이 달린 요청을 한 번 보낸다."""
    if (state_dir / "patch-paused").exists():
        return 0
    reqs = read_json(state_dir / "requests.json").get("requests") or {}
    rc = 0
    for nid, n in sorted((patch.get("nodes") or {}).items()):
        if not n.get("scan_ok") or not n.get("reboot_required") or not NODE_ID_RE.match(nid):
            continue
        mine = [r for r in reqs.values() if r.get("node") == nid]
        if any(r["status"] in ("pending", "approved") for r in mine):
            continue
        if any(r["status"] == "held" and t - r.get("decided", 0) < HELD_REPEAT for r in mine):
            continue
        if any(r["status"] in ("expired",) and t - r.get("created", 0) < HELD_REPEAT for r in mine):
            continue
        rid = secrets.token_hex(6)
        pkgs = ", ".join((n.get("reboot_pkgs") or [])[:5])
        text = "[보안 대시보드] %s 재부팅이 필요합니다%s\n승인하면 1분 안에 재부팅하고 돌아올 때까지 확인합니다. 24시간 안에 답이 없으면 보류됩니다." % (
            nid, " (" + pkgs + ")" if pkgs else "")
        try:
            creds = creds_loader()
        except TelegramNotConfigured:
            creds = None
        except Exception as exc:
            print("[request] %s 요청 전송 실패 %s: %s" % (nid, type(exc).__name__, exc), file=sys.stderr, flush=True)
            rc = 1
            continue
        if creds is not None:
            try:
                send(text, creds, buttons=[("재부팅 승인", "sd:ok:" + rid), ("보류", "sd:no:" + rid)])
            except Exception as exc:
                print("[request] %s 요청 전송 실패 %s: %s" % (nid, type(exc).__name__, exc), file=sys.stderr, flush=True)
                rc = 1
                continue
        reqs[rid] = {"node": nid, "status": "pending", "created": int(t)}
        try:
            with state_lock(state_dir):
                cur = read_json(state_dir / "requests.json").get("requests") or {}
                cur[rid] = reqs[rid]
                write_atomic(state_dir / "requests.json", {"requests": cur})
        except TimeoutError as exc:
            print("[request] %s 요청을 기록하지 못했습니다: %s" % (nid, exc), file=sys.stderr, flush=True)
            rc = 1
            continue
        if creds is None:
            print("[request] %s 재부팅이 필요합니다. 텔레그램 설정이 없어 승인 요청을 보내지 않았습니다. "
                  "승인하려면 state/approvals/%s.json에 {\"decision\": \"approve\"}를 쓰세요" % (nid, rid), flush=True)
        else:
            print("[request] %s 재부팅 승인 요청을 보냈습니다" % nid, flush=True)
    return rc


def parse_health(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.match(r"^[a-z0-9_]+$", k) and re.match(r"^[A-Za-z0-9_-]{1,64}$", v.strip()):
            out[k] = v.strip()
    return out


def health_diff(before: dict, after: dict) -> list:
    return ["%s: %s → %s" % (k, before.get(k), after.get(k))
            for k in sorted(before) if k != "boot_id" and before.get(k) != after.get(k)]


def ssh_run(alias: str, command: str, stdin: str | None = None, timeout: int = 60) -> str:
    proc = subprocess.run(["ssh", *SSH_OPTS, alias, command], input=stdin,
                          capture_output=True, text=True, errors="replace", timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError("ssh 종료 코드 %d" % proc.returncode)
    return proc.stdout


def _notify(progress, key: str, detail: str) -> None:
    """진행 콜백을 부른다. 콜백이 없거나 실패해도 재부팅 흐름에는 영향이 없다."""
    if progress is None:
        return
    try:
        progress(key, detail)
    except Exception:
        pass


def _verify_text(before: dict, after: dict) -> str:
    a, b = after.get("docker"), before.get("docker")
    if a and b and a.isdigit() and b.isdigit():
        return "서비스 확인 중: docker %s/%s" % (a, b)
    return "서비스 확인 중"


def do_reboot(alias: str, ssh=ssh_run, sleep=time.sleep, now=time.time, progress=None) -> tuple:
    """재부팅하고 돌아오기를 기다려 (성공 여부, 설명)을 돌려준다.

    progress는 (단계 키, 설명)을 받는 선택 콜백이다. 단계 키는 prepare, reboot, down, up, verify다.
    """
    _notify(progress, "prepare", "재부팅 전 상태를 읽는 중")
    before = parse_health(ssh(alias, "sh -s", health_script()))
    if not before.get("boot_id"):
        return False, "재부팅 전 상태를 읽지 못했습니다"
    _notify(progress, "reboot", "재부팅 명령을 보내는 중")
    ssh(alias, REBOOT_CMD)
    sent = now()
    _notify(progress, "down", "꺼지기를 기다리는 중(90초)")
    sleep(90)
    deadline = now() + REBOOT_WAIT
    after: dict = {}
    tries = 0
    while now() < deadline:
        tries += 1
        _notify(progress, "up", "다시 접속 시도 %d회, 경과 %d초 / 최대 %d초" % (tries, now() - sent, REBOOT_WAIT + 90))
        try:
            after = parse_health(ssh(alias, "sh -s", health_script(), 30))
        except Exception:
            after = {}
        if after.get("boot_id") and after["boot_id"] != before["boot_id"]:
            break
        sleep(15)
    else:
        return False, "%d초 안에 다시 접속되지 않았습니다" % (REBOOT_WAIT + 90)
    for _ in range(8):  # 컨테이너가 다 올라올 때까지 2분쯤 기다린다.
        _notify(progress, "verify", _verify_text(before, after))
        diff = health_diff(before, after)
        if not diff:
            return True, "재부팅 전과 같은 상태입니다 (%s)" % health_summary(after)
        sleep(15)
        try:
            after = parse_health(ssh(alias, "sh -s", health_script(), 30))
        except Exception:
            pass
    return False, "재부팅 전과 다릅니다: " + "; ".join(diff)


UNITS_CMD = "systemctl list-units 'secdash-patch-*' --state=active,activating --no-legend --plain"
UNIT_RE = re.compile(r"^secdash-patch-[0-9a-f]{12}\.service$")


def active_patch_units(alias: str, ssh=ssh_run) -> list:
    """그 서버에서 진행 중인 패키지 적용 단위(secdash-patch-*)의 이름을 돌려준다."""
    out = ssh(alias, UNITS_CMD)
    names = [l.split()[0] for l in out.splitlines() if l.split()]
    return [n for n in names if UNIT_RE.match(n)]


def claim_reboot(state_dir: Path, node_id: str, t: float) -> bool:
    """노드별 마지막 재부팅 시작 시각(state/reboots.json)을 보고 1시간이 지났으면 지금으로 기록한다.

    화면 작업과 텔레그램 승인이 같은 파일로 제한을 판단한다. 제한에 걸리면 False를 돌려준다.
    """
    with state_lock(state_dir):
        data = read_json(state_dir / "reboots.json")
        nodes = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        last = nodes.get(node_id)
        if isinstance(last, (int, float)) and not isinstance(last, bool) and t - last < REBOOT_INTERVAL:
            return False
        nodes[node_id] = int(t)
        write_atomic(state_dir / "reboots.json", {"nodes": nodes})
        return True


def cmd_approvals(state_dir: Path = STATE_DIR, assets: dict | None = None, now=time.time,
                  send=send_telegram, creds_loader=load_tg_credentials, alias_of=admin_alias,
                  runner=run_remote, reboot=do_reboot, active_units=active_patch_units) -> int:
    state_dir.mkdir(parents=True, exist_ok=True)
    # 화면에서 시작한 작업(jobs)과 같은 실행 잠금을 쓴다. 둘이 같은 서버를 동시에 건드리지 않게 한다.
    with open(state_dir / ".actions.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("[approvals] 다른 처리가 돌고 있어 건너뜁니다", flush=True)
            return 0
        return _approvals_locked(state_dir, assets, now, send, creds_loader, alias_of, runner, reboot, active_units)


def _approvals_locked(state_dir, assets, now, send, creds_loader, alias_of, runner, reboot, active_units) -> int:
    reqs = read_json(state_dir / "requests.json").get("requests") or {}
    if not reqs:
        return 0
    t = now()
    snapshot = copy.deepcopy(reqs)

    def save():
        # notify가 새 요청을 쓸 수 있으므로 읽어 둔 전체가 아니라 바꾼 항목만 잠금 안에서 합친다.
        nonlocal snapshot
        changed = {k: v for k, v in reqs.items() if snapshot.get(k) != v}
        if not changed:
            return
        with state_lock(state_dir):
            cur = read_json(state_dir / "requests.json").get("requests") or {}
            cur.update(changed)
            write_atomic(state_dir / "requests.json", {"requests": cur})
        snapshot = copy.deepcopy(reqs)

    def tell(text: str):
        try:
            send(text, creds_loader())
        except TelegramNotConfigured:
            pass  # 텔레그램은 선택 기능이라 설정이 없으면 조용히 넘어간다.
        except Exception as exc:
            print("[approvals] 알림 전송 실패 %s: %s" % (type(exc).__name__, exc), file=sys.stderr, flush=True)

    for rid, r in reqs.items():
        if r["status"] != "pending" or not REQUEST_RE.match(rid):
            continue
        dec = read_json(state_dir / "approvals" / (rid + ".json"))
        if dec.get("decision") == "approve":
            r["status"], r["decided"] = "approved", int(t)
        elif dec.get("decision") == "hold":
            r["status"], r["decided"] = "held", int(t)
            tell("[보안 대시보드] %s 재부팅을 보류했습니다. 7일 뒤 다시 묻습니다." % r["node"])
        elif t - r.get("created", 0) > REQUEST_TTL:
            r["status"] = "expired"
    save()
    approved = [(rid, r) for rid, r in sorted(reqs.items(), key=lambda kv: kv[1].get("created", 0))
                if r["status"] == "approved"]
    if not approved:
        return 0
    assets = assets if assets is not None else load_assets()
    nodes = {n["id"]: n for n in assets["ssh_nodes"]}
    failed = False
    for rid, r in approved:
        nid = r["node"]
        if failed:
            r["status"], r["result"] = "cancelled", "앞 서버에서 문제가 나서 멈췄습니다"
            save()
            continue
        if nid not in nodes:
            r["status"], r["result"] = "failed", "assets.yml에 없는 서버입니다"
            save()
            continue
        alias = alias_of(nid, nodes[nid]["ssh"])
        try:
            busy = active_units(alias)
        except Exception as exc:
            busy = ["확인 실패 " + type(exc).__name__]
        if busy:
            # 패키지 적용 중에 재부팅하면 설치가 반쯤에서 끊긴다. 결정 파일이 남아 있으므로 다음 처리 때 다시 본다.
            r["status"] = "pending"
            r.pop("decided", None)
            save()
            print("[approvals] %s 진행 중인 패치 작업이 있어 재부팅을 미룹니다" % nid, flush=True)
            continue
        fresh = scan_node(nodes[nid], runner, alias_of)
        if not fresh.get("scan_ok") or not fresh.get("reboot_required"):
            r["status"], r["result"] = "cancelled", "승인 뒤 다시 조회하니 재부팅이 필요하지 않거나 조회에 실패했습니다"
            save()
            tell("[보안 대시보드] %s 재부팅을 취소했습니다. %s" % (nid, r["result"]))
            continue
        if not claim_reboot(state_dir, nid, t):
            # 1시간 안에 이미 재부팅했다. 결정 파일이 남아 있으므로 pending으로 두고 시간이 지나면 다시 본다.
            r["status"] = "pending"
            r.pop("decided", None)
            save()
            print("[approvals] %s 1시간 안에 이미 재부팅해 승인된 재부팅을 미룹니다" % nid, flush=True)
            continue
        r["status"], r["started"] = "running", int(t)
        save()
        tell("[보안 대시보드] %s 재부팅을 시작합니다." % nid)
        try:
            ok, msg = reboot(alias)
        except Exception as exc:
            ok, msg = False, "%s: %s" % (type(exc).__name__, str(exc)[:200])
        r["status"], r["result"] = ("done" if ok else "failed"), msg
        save()
        tell("[보안 대시보드] %s 재부팅 %s. %s" % (nid, "완료" if ok else "실패", msg))
        failed = not ok
    return 1 if failed else 0


# ---------------------------------------------------------------- 컨테이너 이미지 조회

DOCKER_BIN = os.environ.get("SECDASH_DOCKER") or "/usr/local/bin/docker"
# compose를 관리 호스트의 컨테이너 안에서 돌릴 때 쓰는 이미지다. 태그는 바뀔 수 있어 digest로 고정한다.
# compose 버전이 다르면 config --hash 값이 달라진다. 호스트의 compose와 같은 해시를 내는 버전을 골라야 하고
# 호스트 Docker를 올린 뒤에는 다시 맞춰 본다. 설정 파일의 cli_image가 있으면 이 상수 대신 그 값을 쓴다.
CLI_IMAGE = "docker:29.10.1-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25"
REGISTRY_TIMEOUT = 15
MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./_:@-]{0,254}$")
IMAGE_OK = ("update_available", "up_to_date", "unknown", "rate_limited")  # 화면 patch.py의 IMAGE_OK와 같다.
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_RE = IMAGE_ID_RE
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
CONFIG_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
WORD_RE = re.compile(r"^[a-z]{1,20}$")
PORTAINER_DIRS = ("/data/compose/", "/data/portainer/compose/")

# 원격에서 실행하는 고정 본문이다. 읽기 전용 명령만 있고 앞에 D(docker 명령)와 have_docker 정의가 붙는다.
# 컨테이너 환경 변수는 읽지 않고 필요한 필드만 템플릿으로 뽑는다.
IMAGES_SCRIPT = r"""
export LC_ALL=C
if ! have_docker; then
  echo "@@BEGIN docker"; echo absent
elif ids=$($D ps -q 2>/dev/null); then
  echo "@@BEGIN docker"; echo yes
  echo "@@BEGIN containers"
  if [ -n "$ids" ]; then
    $D inspect --format '{{.Name}}|{{.Config.Image}}|{{.Image}}|{{.State.Status}}|{{.RestartCount}}|{{with .State.Health}}{{.Status}}{{else}}none{{end}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.config-hash"}}' $ids 2>/dev/null
  fi
  echo "@@BEGIN images"
  if [ -n "$ids" ]; then
    imgs=$($D inspect --format '{{.Image}}' $ids 2>/dev/null | sort -u)
    $D image inspect --format '{{.Id}}|{{json .RepoDigests}}' $imgs 2>/dev/null
  fi
  # Portainer 스택의 compose 파일이 호스트의 같은 경로에 실제로 있는지 본다(있으면 화면에서 갱신할 수 있다).
  echo "@@BEGIN host_files"
  if [ -n "$ids" ]; then
    $D inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' $ids 2>/dev/null \
      | tr ',' '\n' | sort -u | while IFS= read -r f; do
        case "$f" in
          /data/compose/*|/data/portainer/compose/*)
            if sudo -n test -f "$f" 2>/dev/null || test -f "$f"; then echo "$f"; fi ;;
        esac
      done
  fi
else
  echo "@@BEGIN docker"; echo error
fi
echo "@@END"
exit 0
"""


def images_script(local: bool) -> str:
    if local:
        head = "D=%s\nhave_docker() { [ -x %s ]; }\n" % (shlex.quote(DOCKER_BIN), shlex.quote(DOCKER_BIN))
    else:
        head = 'D="sudo -n docker"\nhave_docker() { command -v docker >/dev/null 2>&1; }\n'
    return head + IMAGES_SCRIPT


def run_images_script(node_id: str, alias: str | None, timeout: int = IMAGES_TIMEOUT) -> str:
    """alias가 None이면 관리 호스트 로컬에서 돌리고 아니면 ssh로 돌린다."""
    if alias is None:
        cmd = ["/bin/sh", "-s"]
    else:
        cmd = ["ssh", *SSH_OPTS, alias, "sh -s"]
    proc = subprocess.run(cmd, input=images_script(alias is None), capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        log_stderr("images", alias or node_id, proc.stderr)
        raise RuntimeError("종료 코드 %d" % proc.returncode)
    return proc.stdout


def parse_container_line(line: str) -> dict | None:
    """컨테이너 한 줄을 읽는다. 값 하나라도 형식에 맞지 않으면 그 컨테이너를 버린다."""
    f = [x.strip() for x in line.strip().split("|")]
    if len(f) != 11:
        return None
    name, image, image_id, state, restarts, health, project, service, wdir, cfiles, chash = f
    name = name.lstrip("/")
    if not (CONTAINER_RE.match(name) and IMAGE_RE.match(image) and IMAGE_ID_RE.match(image_id)):
        return None
    files = [x for x in cfiles.split(",") if x]
    compose = bool(NAME_RE.match(project) and NAME_RE.match(service) and PATH_RE.match(wdir)
                   and files and all(PATH_RE.match(x) for x in files))
    return {
        "name": name, "image": image, "image_id": image_id,
        "state": state if WORD_RE.match(state) else "unknown",
        "restarts": int(restarts) if restarts.isdigit() else 0,
        "health": health if WORD_RE.match(health) else "none",
        "project": project if compose else "", "service": service if compose else "",
        "working_dir": wdir if compose else "", "config_files": files if compose else [],
        "config_hash": chash if CONFIG_HASH_RE.match(chash) else "", "compose": compose,
    }


def parse_images_output(text: str) -> tuple:
    """(docker 상태, 컨테이너 목록, 이미지 id별 RepoDigests)를 돌려준다. 상태는 yes, absent, error 중 하나다."""
    sections = split_sections(text)
    state = first(sections, "docker")
    if state != "yes":
        return ("absent" if state == "absent" else "error"), [], {}
    containers = [c for c in (parse_container_line(l) for l in sections.get("containers") or [] if l.strip()) if c]
    digests: dict = {}
    for line in sections.get("images") or []:
        iid, _, raw = line.strip().partition("|")
        if not IMAGE_ID_RE.match(iid):
            continue
        try:
            items = json.loads(raw)
        except ValueError:
            continue
        digests[iid] = [d for d in items if isinstance(d, str) and re.match(r"^[A-Za-z0-9./_:-]+@sha256:[0-9a-f]{64}$", d)] \
            if isinstance(items, list) else []
    host_files = {l.strip() for l in sections.get("host_files") or [] if PATH_RE.match(l.strip())}
    for c in containers:
        c["on_host"] = bool(c["config_files"]) and all(f in host_files for f in c["config_files"])
    return "yes", containers, digests


def parse_image_ref(ref: str) -> tuple | None:
    """이미지 참조를 (레지스트리, 저장소, 태그, 고정 digest)로 나눈다. Docker Hub는 library/ 정규화를 한다."""
    if not IMAGE_RE.match(ref):
        return None
    name, _, digest = ref.partition("@")
    if digest and not DIGEST_RE.match(digest):
        return None
    tag = "latest"
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repo = parts[0], "/".join(parts[1:])
    else:
        registry, repo = "registry-1.docker.io", name
    if registry in ("docker.io", "index.docker.io"):
        registry = "registry-1.docker.io"
    if registry == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo
    return registry, repo, tag, digest


# 레지스트리 허용 목록이다. 토큰을 받을 수 있는 realm 호스트도 레지스트리마다 고정한다.
REGISTRY_REALMS = {
    "registry-1.docker.io": ("auth.docker.io",),
    "ghcr.io": ("ghcr.io",),
    "quay.io": ("quay.io",),
    "lscr.io": ("ghcr.io",),
}


class RateLimited(Exception):
    pass


class NotInRegistry(Exception):
    """레지스트리에 그 이미지가 없다. 404이거나 토큰을 받은 뒤에도 401과 403이 온 경우다."""


class Disallowed(ValueError):
    """허용 목록 밖의 레지스트리나 realm이다. 이 경우 요청을 보내지 않는다."""


class RegistryError(Exception):
    def __init__(self, note: str):
        super().__init__(note)
        self.note = note


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def registry_http(method: str, url: str, headers: dict, timeout: int = REGISTRY_TIMEOUT) -> tuple:
    """(상태 코드, 소문자 헤더 사전, 본문)을 돌려준다. 리다이렉트는 따라가지 않고 오류 응답도 예외 없이 돌려준다."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method=method, headers=dict(headers, **{"User-Agent": USER_AGENT}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = b"" if method == "HEAD" else resp.read(65536)
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, b""


def fetch_token(http, challenge: str, repo: str, registry: str) -> str:
    """WWW-Authenticate의 Bearer realm에서 익명 토큰을 받는다. realm 호스트는 레지스트리별 허용 목록과 맞아야 한다."""
    if not challenge.lower().startswith("bearer"):
        raise RegistryError("Bearer 인증이 아닌 응답")
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    parts = urllib.parse.urlparse(params.get("realm", ""))
    if (parts.scheme != "https" or parts.hostname not in REGISTRY_REALMS[registry]
            or parts.username or parts.port not in (None, 443)):
        raise Disallowed("허용 목록 밖 realm")
    query = {"scope": params.get("scope") or "repository:%s:pull" % repo}
    if params.get("service"):
        query["service"] = params["service"]
    url = params["realm"] + ("&" if "?" in params["realm"] else "?") + urllib.parse.urlencode(query)
    status, _, body = http("GET", url, {})
    if status == 429:
        raise RateLimited()
    if status in (401, 403, 404):
        raise NotInRegistry()
    if status != 200:
        raise RegistryError("토큰 응답 오류 %d" % status)
    token = json.loads(body.decode("utf-8")).get("token") or ""
    if not re.match(r"^[A-Za-z0-9._~+/=-]{1,8192}$", token):
        raise RegistryError("토큰 형식 오류")
    return token


def fetch_digest(http, registry: str, repo: str, tag: str) -> str:
    """HEAD 요청으로 Docker-Content-Digest를 얻는다. 401이 오면 익명 토큰을 붙여 한 번 더 보낸다."""
    if registry not in REGISTRY_REALMS:
        raise Disallowed("허용 목록 밖 레지스트리")
    url = "https://%s/v2/%s/manifests/%s" % (registry, repo, tag)
    headers = {"Accept": MANIFEST_ACCEPT}
    for attempt in (0, 1):
        status, hdrs, _ = http("HEAD", url, headers)
        if status == 429:
            raise RateLimited()
        if status == 404:
            raise NotInRegistry()
        if status == 401 and attempt == 0:
            token = fetch_token(http, hdrs.get("www-authenticate", ""), repo, registry)
            headers = dict(headers, Authorization="Bearer " + token)
            continue
        if status in (401, 403) and attempt == 1:
            raise NotInRegistry()
        if status == 200:
            digest = hdrs.get("docker-content-digest", "")
            if DIGEST_RE.match(digest):
                return digest
            raise RegistryError("digest 헤더 없음")
        raise RegistryError("레지스트리 응답 오류 %d" % status)
    raise RegistryError("인증 실패")


def make_lookup(http):
    """(레지스트리, 저장소, 태그)별 조회 함수를 만든다. 결과는 (종류, digest, note)이고 이번 실행 동안 다시 쓴다."""
    cache: dict = {}
    limited: set = set()

    def lookup(registry: str, repo: str, tag: str) -> tuple:
        key = (registry, repo, tag)
        if key in cache:
            return cache[key]
        if registry in limited:
            res = ("rate_limited", "", "요청 제한(429)")
        else:
            try:
                res = ("ok", fetch_digest(http, registry, repo, tag), "")
            except RateLimited:
                limited.add(registry)
                res = ("rate_limited", "", "요청 제한(429)")
            except NotInRegistry:
                res = ("local_build", "", "레지스트리에 없음")
            except Disallowed:
                res = ("unknown", "", "허용 목록 밖 레지스트리")
            except RegistryError as exc:
                res = ("unknown", "", exc.note)
            except ValueError:
                res = ("unknown", "", "레지스트리 응답 형식 오류")
            except Exception:
                res = ("unknown", "", "연결 실패")
        cache[key] = res
        return res
    return lookup


def digest_matches(repo_digests: list, registry: str, repo: str, remote: str) -> bool:
    for rd in repo_digests:
        name, _, dg = rd.partition("@")
        p = parse_image_ref(name)
        if p and p[0] == registry and p[1] == repo and dg == remote:
            return True
    return False


def classify_containers(containers: list, digests: dict, lookup) -> list:
    """컨테이너마다 status, caution, note를 더한 목록을 이름순으로 돌려준다."""
    out: list = []
    caution = SETTINGS["caution"]
    for c in sorted(containers, key=lambda x: x["name"]):
        e = dict(c)
        e["caution"] = (any(w in c["image"] for w in caution["image_contains"])
                        or any(c["name"].startswith(w) for w in caution["name_prefixes"]))
        e["note"] = ""
        repo_digests = digests.get(c["image_id"]) or []
        if not repo_digests:
            e["status"] = "local_build"
        elif not c["compose"]:
            e["status"] = "no_compose"
        elif any(f.startswith(PORTAINER_DIRS) for f in c["config_files"]) and not c.get("on_host"):
            # compose 파일이 Portainer 안에만 있으면 호스트의 compose로 다시 만들 수 없다.
            e["status"], e["note"] = "portainer_stack", "Portainer에서 갱신"
        else:
            if any(f.startswith(PORTAINER_DIRS) for f in c["config_files"]):
                e["note"] = "Portainer 스택(호스트의 compose 파일로 갱신)"
            ref = parse_image_ref(c["image"])
            if ref is None:
                e["status"], e["note"] = "unknown", "이미지 참조 형식 오류"
            elif ref[3]:
                e["status"], e["note"] = "pinned", "digest로 고정된 이미지"
            else:
                kind, remote, why = lookup(ref[0], ref[1], ref[2])
                if kind == "ok":
                    e["status"] = "up_to_date" if digest_matches(repo_digests, ref[0], ref[1], remote) else "update_available"
                else:
                    e["status"], e["note"] = kind, why
        out.append(e)
    return out


def public_container(e: dict) -> dict:
    """images.json에 넣을 필드만 남긴다. working_dir와 config_files는 넣지 않는다."""
    return {k: e[k] for k in ("name", "image", "image_id", "project", "service", "status", "caution", "note")}


def scan_images_node(node_id: str, alias: str | None, images_runner, lookup) -> tuple:
    """(images.json의 노드 항목, 전체 컨테이너 목록)을 돌려준다. Docker가 없는 노드는 (None, [])다."""
    try:
        state, containers, digests = parse_images_output(images_runner(node_id, alias))
    except subprocess.TimeoutExpired:
        return {"scan_ok": False, "error": "시간 제한 %d초를 넘었습니다" % IMAGES_TIMEOUT, "containers": []}, []
    except Exception as exc:
        return {"scan_ok": False, "error": safe_error(exc), "containers": []}, []
    if state == "absent":
        return None, []
    if state != "yes":
        return {"scan_ok": False, "error": "docker 조회에 실패했습니다", "containers": []}, []
    full = classify_containers(containers, digests, lookup)
    return {"scan_ok": True, "error": "", "containers": [public_container(e) for e in full]}, full


def images_nodes(assets: dict) -> list:
    """(노드 id, ssh 대상) 목록이다. 설정의 local_node는 ssh 없이 로컬로 다루고 null이면 목록에 넣지 않는다."""
    local = SETTINGS["local_node"]
    return ([(local, None)] if local else []) + [(n["id"], n["ssh"]) for n in assets["ssh_nodes"]]


def cmd_images(state_dir: Path = STATE_DIR, assets: dict | None = None, images_runner=run_images_script,
               alias_of=admin_alias, http=registry_http, now=time.time, progress=None, nvd=nvd_http,
               sleep=time.sleep) -> int:
    assets = assets if assets is not None else load_assets()
    lookup = make_lookup(http)
    t0 = now()
    nodes: dict = {}
    for node_id, ssh in images_nodes(assets):
        started = time.time()
        if progress:
            progress(node_id)
        alias = None if ssh is None else alias_of(node_id, ssh)
        pub, _ = scan_images_node(node_id, alias, images_runner, lookup)
        if pub is None:
            print("[images] %s: docker가 없어 건너뜁니다" % node_id, flush=True)
            continue
        pub["scanned_at"] = int(now())
        nodes[node_id] = pub
        counts: dict = {}
        for c in pub["containers"]:
            counts[c["status"]] = counts.get(c["status"], 0) + 1
        print("[images] %s: scan_ok=%s 컨테이너 %d개 %s (%.1f초)%s" % (
            node_id, pub["scan_ok"], len(pub["containers"]), counts or "", time.time() - started,
            " 오류: " + pub["error"] if pub["error"] else ""), flush=True)
    applied = merge_nodes(state_dir, "images.json", nodes, t0, now)
    for node_id in sorted(applied):  # 이번 조회가 반영된 관리 호스트만 중지 기록을 맞춘다.
        reconcile_images_entry(state_dir, node_id, nodes[node_id], t0, now)
    try:  # 컨테이너 이미지 버전이 바뀌었을 수 있어 KEV 판정을 다시 계산한다. 실패해도 조회 결과에는 영향이 없다.
        refresh_verdicts(state_dir, assets.get("software") or [], nvd, now, sleep)
    except Exception as exc:
        print("[verdict] 컨테이너 판정을 다시 계산하지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
    return 0 if all(n["scan_ok"] for n in nodes.values()) else 1


def rescan_images_node(state_dir: Path, node_id: str, assets: dict, images_runner=run_images_script,
                       alias_of=admin_alias, http=registry_http, now=time.time) -> dict | None:
    """장비 하나의 컨테이너만 다시 조회해 images.json에 합친다."""
    ssh = dict(images_nodes(assets)).get(node_id)
    if node_id != SETTINGS["local_node"] and ssh is None:
        return None
    alias = None if ssh is None else alias_of(node_id, ssh)
    t0 = now()
    pub, _ = scan_images_node(node_id, alias, images_runner, make_lookup(http))
    if pub is not None:
        pub["scanned_at"] = int(now())
    if merge_node(state_dir, "images.json", node_id, pub, now, started=t0):
        reconcile_images_entry(state_dir, node_id, pub, t0, now)
    return pub


# ---------------------------------------------------------------- 설치 패키지(관리 호스트의 Homebrew와 macOS)
# 화면에는 목록과 명령만 보인다. 실행 환경이 바뀌면 돌고 있는 작업이 깨질 수 있어 설치는 하지 않는다.
# patch.json에 넣지 않는 까닭은 그 파일의 노드가 곧 OS 작업 버튼과 요청 허용 목록이 되기 때문이다.

BREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")
SOFTWAREUPDATE = "/usr/sbin/softwareupdate"
BREW_TIMEOUT = 300
# brew는 목록을 받거나 확인하는 데 성공했을 때만 목록 파일의 수정 시각을 고친다. 이 시각이 오래됐으면 outdated의 결과를 믿지 않는다.
BREW_LIST_MAX_AGE = 36 * 3600
# 자동 갱신 간격을 1시간으로 줄이고 안내 글을 끈다. 환경 변수를 바꾸는 일은 /usr/bin/env가 맡는다(cron의 환경에 기대지 않는다).
BREW_ENV = ["/usr/bin/env", "HOMEBREW_AUTO_UPDATE_SECS=3600", "HOMEBREW_NO_ENV_HINTS=1"]
SOFTWAREUPDATE_TIMEOUT = 180
PKG_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._@-]*(/[A-Za-z0-9][A-Za-z0-9+._@-]*){0,2}")
PKG_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._:~,-]*")  # fullmatch로 쓴다. $는 끝의 줄바꿈 앞에서도 맞는다.
MACOS_NONE_RE = re.compile(r"No new software available|No updates are available")
MACOS_TITLE_RE = re.compile(r"^Title:\s*(.+?),\s*Version:\s*([^,\s]*)")
MACOS_TITLE_MAX = 80


def find_brew(paths=BREW_PATHS, exists=os.path.isfile) -> str | None:
    return next((p for p in paths if exists(p)), None)


def brew_list_mtime(environ: dict | None = None, home: str | None = None) -> int | None:
    """Homebrew 목록 파일의 가장 새 수정 시각을 돌려준다. 읽지 못하면 None이다.

    api/internal/packages.*.jws.json 가운데 가장 새것을 보고 하나도 없으면 api/formula.jws.json을 본다.
    환경 변수 HOMEBREW_CACHE가 있으면 그 폴더를 쓴다.
    """
    env = os.environ if environ is None else environ
    cache = Path(env.get("HOMEBREW_CACHE") or (Path(home) if home else Path.home()) / "Library" / "Caches" / "Homebrew")
    files = sorted((cache / "api" / "internal").glob("packages.*.jws.json")) or [cache / "api" / "formula.jws.json"]
    times = []
    for f in files:
        try:
            times.append(f.stat().st_mtime)
        except OSError:
            pass
    return int(max(times)) if times else None


def run_packages_cmd(argv: list, timeout: int) -> tuple:
    """(종료 코드, stdout, stderr)를 돌려준다. 시간 초과는 124이고 실행 실패는 127이다."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", ""
    except OSError:
        return 127, "", ""
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _pkg_source(ok: bool, error: str = "", count: int | None = None, dropped: int = 0) -> dict:
    return {"ok": ok, "error": error, "count": count, "dropped": dropped}


def _pkg_item(source: str, name, old, new) -> dict | None:
    """이름과 버전이 규칙에 맞는 항목만 돌려준다. old가 빈 값이면 from은 빈 문자열이다."""
    def good(value, pattern) -> bool:
        return isinstance(value, str) and len(value) <= NAME_MAX and pattern.fullmatch(value) is not None
    if not (good(name, PKG_NAME_RE) and good(new, PKG_VERSION_RE) and (old == "" or good(old, PKG_VERSION_RE))):
        return None
    return {"source": source, "name": name, "from": old, "to": new}


def parse_brew_outdated(text: str) -> tuple | None:
    """brew outdated --json=v2의 출력을 (항목 목록, 거르기 전 건수, 버린 수)로 읽는다. JSON이 아니면 None이다.

    brew는 JSON 앞에 안내 글을 붙일 수 있어 첫 {부터 읽는다. pinned는 업데이트 대상이 아니므로 세지 않는다.
    """
    start = (text or "").find("{")
    if start < 0:
        return None
    try:
        data, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("formulae"), list) or not isinstance(data.get("casks"), list):
        return None
    items: list = []
    count = dropped = 0
    for source, entries in (("brew", data["formulae"]), ("cask", data["casks"])):
        for e in entries:
            if isinstance(e, dict) and e.get("pinned") is True:
                continue
            count += 1
            item = None
            if isinstance(e, dict):
                installed = e.get("installed_versions")
                if isinstance(installed, list):
                    installed = installed[-1] if installed else ""
                item = _pkg_item(source, e.get("name"), installed if isinstance(installed, str) else "",
                                 e.get("current_version"))
            if item is None:
                dropped += 1
            else:
                items.append(item)
    items.sort(key=lambda i: (i["source"], i["name"]))
    return items[:MAX_PACKAGES], count, dropped


def parse_softwareupdate(rc: int, stdout: str, stderr: str) -> tuple | None:
    """softwareupdate -l의 출력을 (항목 목록, 거르기 전 건수, 버린 수)로 읽는다. 0건은 종료 코드 0과 없음 문구가 함께 있을 때만 인정한다.

    항목도 없음 문구도 없으면 None이다(조회가 끝났는지 알 수 없다).
    """
    if rc != 0:
        return None
    text = (stdout or "") + "\n" + (stderr or "")
    labels = len(re.findall(r"^\s*\* Label:", text, re.M))
    items: list = []
    for line in text.splitlines():
        m = MACOS_TITLE_RE.match(line.strip())
        if not m:
            continue
        title = CTRL_RE.sub("", m.group(1)).strip()[:MACOS_TITLE_MAX]
        if title:
            version = m.group(2)
            items.append({"source": "macos", "name": title, "from": "",
                          "to": version if len(version) <= NAME_MAX and PKG_VERSION_RE.fullmatch(version) else ""})
    if not labels and not items:
        return ([], 0, 0) if MACOS_NONE_RE.search(text) else None
    count = max(labels, len(items))
    return items[:MAX_PACKAGES], count, count - len(items)


def collect_packages(runner, brew: str | None, progress=None, list_time=brew_list_mtime, now=time.time) -> tuple:
    """(항목 목록, 출처별 결과)를 돌려준다. 한쪽이 실패해도 다른 쪽 결과는 남긴다.

    brew가 성공해도 목록 파일의 수정 시각이 BREW_LIST_MAX_AGE보다 오래됐거나 읽지 못하면 건수를 모르는 것으로 둔다.
    목록을 받지 못한 채 낡은 목록으로 계산한 outdated가 0건으로 보이면 안 된다.
    """
    items: list = []
    sources: dict = {}
    if brew:
        rc, out, err = runner([*BREW_ENV, brew, "outdated", "--json=v2"], BREW_TIMEOUT)
        log_stderr("packages", "brew", err)  # 성공해도 안내 글의 끝 줄은 로그에 남긴다.
        parsed = parse_brew_outdated(out) if rc == 0 else None
        listed = list_time() if rc == 0 and parsed is not None else None
        if rc != 0:
            sources["brew"] = _pkg_source(False, "brew 종료 코드 %d" % rc)
        elif parsed is None:
            sources["brew"] = _pkg_source(False, "brew 출력을 읽지 못했습니다")
        elif listed is None:
            sources["brew"] = _pkg_source(False, "Homebrew 목록의 시각을 알 수 없습니다")
        elif now() - listed > BREW_LIST_MAX_AGE:
            sources["brew"] = _pkg_source(False, "Homebrew 목록이 오래돼 건수를 알 수 없습니다")
        else:
            items += parsed[0]
            sources["brew"] = _pkg_source(True, "", parsed[1], parsed[2])
    if progress:
        progress("macOS 업데이트를 조회하는 중")
    rc, out, err = runner([SOFTWAREUPDATE, "-l"], SOFTWAREUPDATE_TIMEOUT)
    if rc != 0:
        log_stderr("packages", "softwareupdate", err)
        sources["macos"] = _pkg_source(False, "softwareupdate 종료 코드 %d" % rc)
    else:
        parsed = parse_softwareupdate(rc, out, err)
        if parsed is None:
            sources["macos"] = _pkg_source(False, "softwareupdate 출력을 읽지 못했습니다")
        else:
            items += parsed[0]
            sources["macos"] = _pkg_source(True, "", parsed[1], parsed[2])
    return items, sources


def cmd_packages(state_dir: Path = STATE_DIR, runner=run_packages_cmd, platform: str | None = None,
                 brew_finder=find_brew, progress=None, now=time.time, list_time=brew_list_mtime) -> int:
    """관리 호스트에 설치된 Homebrew와 macOS의 업데이트 목록을 state/packages.json에 쓴다. 설치하지 않는다.

    local_node가 있고 macOS일 때만 돈다. 아니면 파일을 건드리지 않고 0을 돌려준다.
    한 출처라도 실패하면 1이다. 성공한 출처의 항목은 남긴다.
    """
    node_id = SETTINGS["local_node"]
    if not node_id or (platform or sys.platform) != "darwin":
        return 0
    t0 = now()
    items, sources = collect_packages(runner, brew_finder(), progress, list_time, now)
    entry = {"scanned_at": int(now()), "sources": sources, "items": items}
    merge_nodes(state_dir, "packages.json", {node_id: entry}, t0, now)
    ok = all(v["ok"] for v in sources.values())
    print("[packages] %s: %s (항목 %d개)" % (node_id, ", ".join(
        "%s %s" % (k, v["count"] if v["ok"] else "실패") for k, v in sorted(sources.items())), len(items)), flush=True)
    return 0 if ok else 1


# ---------------------------------------------------------------- 화면 요청과 작업 큐

REQ_DIR = "web-requests"
VULN_ACTIONS = ("vuln_ack", "vuln_unack")
STOP_ACTIONS = ("container_stop", "container_start")
ACTIONS = ("rescan", "os_security", "os_all", "reboot", "image_update", "image_retag") + STOP_ACTIONS + VULN_ACTIONS
OS_ACTIONS = ("os_security", "os_all", "reboot")
# 같은 서비스에는 이 동작 가운데 하나만 대기하거나 실행할 수 있다(화면 서버도 같은 규칙으로 막는다).
SERVICE_ACTIONS = ("container_stop", "container_start", "image_retag", "image_update")
DOCKER_ACTIONS = ("image_update", "image_retag") + STOP_ACTIONS  # 관리 호스트의 Docker가 떠 있어야 하는 동작이다.
REQUEST_MAX_BYTES = 4096
REQUEST_MAX_PER_RUN = 20
JOB_TTL = 3600
JOBS_KEEP = 50
JOBS_BUDGET = 50 * 60
HEARTBEAT = 300
LOG_LINES = 40
LOG_WIDTH = 200
REBOOT_INTERVAL = 3600
PATCH_TIMEOUT = 45 * 60
PATCH_TIMEOUT_DNF = 120 * 60
POLL_SECONDS = 15
DOMAIN_TIMEOUT = 10
DOMAIN_RETRIES = 4
DOMAIN_RETRY_WAIT = 15
HEALTHY_WINDOW = 120
HEALTHY_STEP = 5
HEALTH_STABLE = 3
NOHEALTH_OBSERVE = 45
REJECTED_KEEP = 10
LOCAL_HOME = os.environ.get("SECDASH_LOCAL_HOME") or str(Path.home())
RETAG_BACKUP_DIR = Path.home() / ".local" / "share" / "secdash-patchd" / "retag-backup"  # state 밖이다. 시험이 바꾼다.
RETAG_BACKUP_KEEP = 20
RETAG_FIX_RE = re.compile(r"^v?[0-9]+(\.[0-9]+){2}(-security-[0-9]+)?(-(ubuntu|alpine|debian|slim))?$")
RETAG_WRITE_SCRIPT = 'printf "%s  %s\\n" "$2" "$1" | sha256sum -c - >/dev/null || exit 3; cat > "$1"'

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
ROLLBACK_TAG_RE = re.compile(r"^secdash-rollback-[0-9]{12}$")

# 거절 사유는 이 문구만 쓴다. 요청 파일의 글을 그대로 옮기지 않는다.
REASONS = {
    "unreadable": "요청 파일을 읽을 수 없습니다",
    "name": "파일 이름과 요청 번호가 다릅니다",
    "format": "요청 형식이 올바르지 않습니다",
    "action": "알 수 없는 동작입니다",
    "target": "이 동작을 받을 수 없는 대상입니다",
    "expired": "요청이 만료되었습니다",
}
LABELS = {
    "rescan": "전체 다시 조회", "os_security": "보안 업데이트 적용", "os_all": "전체 업데이트 적용",
    "reboot": "재부팅", "image_update": "컨테이너 이미지 갱신", "image_retag": "컨테이너 태그 변경",
    "container_stop": "컨테이너 중지", "container_start": "컨테이너 다시 시작", "vuln_ack": "조치함 표시", "vuln_unack": "조치함 취소",
}
STATUS_WORDS = {"done": "완료", "warning": "주의", "failed": "실패", "rejected": "거절", "interrupted": "중단"}


def clean_line(text) -> str:
    """원격 출력 한 줄에서 제어 문자를 지우고 길이를 자른다."""
    return CTRL_RE.sub("", str(text))[:LOG_WIDTH]


# 동작별 단계(키, 화면에 보일 이름)다.
STEPS = {
    "os_security": [("prepare", "사전 확인"), ("install", "패키지 설치"), ("verify", "상태 확인"), ("rescan", "다시 조회")],
    "os_all": [("prepare", "사전 확인"), ("install", "패키지 설치"), ("verify", "상태 확인"), ("rescan", "다시 조회")],
    "reboot": [("prepare", "상태 기록"), ("reboot", "재부팅 명령"), ("down", "꺼지기 기다림"),
               ("up", "다시 켜지기 기다림"), ("verify", "서비스 확인"), ("rescan", "다시 조회")],
    "image_update": [("prepare", "사전 확인"), ("backup", "롤백 태그"), ("pull", "새 이미지 받기"),
                     ("up", "다시 띄우기"), ("verify", "상태와 도메인 확인"), ("rollback", "되돌리기"),
                     ("rescan", "다시 조회")],
    "image_retag": [("prepare", "사전 확인"), ("pull", "새 이미지 받기"), ("backup", "롤백 태그"),
                    ("edit", "compose 태그 변경"), ("up", "다시 띄우기"), ("verify", "상태와 도메인 확인"),
                    ("rollback", "되돌리기"), ("rescan", "다시 조회")],
    "container_stop": [("prepare", "사전 확인"), ("stop", "컨테이너 중지"), ("verify", "상태 확인"), ("rescan", "다시 조회")],
    "container_start": [("prepare", "사전 확인"), ("start", "컨테이너 시작"), ("verify", "상태 확인"), ("rescan", "다시 조회")],
    "rescan": [("scan", "서버 조회"), ("images", "컨테이너 조회"), ("packages", "설치 패키지 조회")],
}
PROGRESS_INTERVAL = 5
REMOTE_TAIL_LINES = 8


class Progress:
    """실행 중인 job의 단계와 진척과 최근 로그를 jobs.json에 계속 기록한다.

    note(line)은 로그를 쌓고 step, detail, fail_step, done_step, skip, tail이 단계 상태를 바꾼다.
    단계가 바뀔 때는 바로 쓰고 그 밖의 변경은 마지막 기록 뒤 5초가 지났을 때만 쓴다(시각은 env.now).
    """

    def __init__(self, env, state_dir: Path, job: dict):
        self.env = env
        self.state_dir = state_dir
        self.job_id = job["id"]
        self.steps = [{"key": k, "label": l, "state": "pending"} for k, l in STEPS.get(job.get("action"), [])]
        self.log: list = []
        self.remote_tail: list = []
        self.step_detail = None
        self.progress = None
        self.last_write = None

    def snapshot(self) -> dict:
        room = LOG_LINES - len(self.remote_tail)
        log = (self.log[-room:] if room > 0 else []) + self.remote_tail
        return {"steps": copy.deepcopy(self.steps), "step_detail": self.step_detail, "progress": self.progress,
                "log": log[-LOG_LINES:], "heartbeat": int(self.env.now())}

    def flush(self) -> None:
        try:
            update_job(self.state_dir, self.job_id, self.env.now(), **self.snapshot())
        except TimeoutError:
            return  # 잠금이 길게 잡혀 있으면 이번 기록은 건너뛰고 다음 기회에 쓴다.
        self.last_write = self.env.now()

    def _throttled(self) -> None:
        if self.last_write is None or self.env.now() - self.last_write >= PROGRESS_INTERVAL:
            self.flush()

    def __call__(self, line) -> None:
        self.log.append(clean_line(line))
        self._throttled()

    def step(self, key: str, detail: str | None = None) -> None:
        idx = next((i for i, s in enumerate(self.steps) if s["key"] == key), None)
        if idx is None:
            return
        for s in self.steps[:idx]:
            if s["state"] == "active":
                s["state"] = "done"
        self.steps[idx]["state"] = "active"
        self.step_detail = clean_line(detail) if detail else None
        self.progress = None
        self.flush()

    def detail(self, text: str, progress=None) -> None:
        self.step_detail = clean_line(text)
        self.progress = None if progress is None else max(0, min(100, int(progress)))
        self._throttled()

    def tail(self, lines: list) -> None:
        self.remote_tail = [clean_line(l) for l in lines][-REMOTE_TAIL_LINES:]

    def _finish_active(self, state: str) -> None:
        for s in self.steps:
            if s["state"] == "active":
                s["state"] = state
        self.flush()

    def fail_step(self) -> None:
        self._finish_active("failed")

    def done_step(self) -> None:
        self._finish_active("done")

    def skip(self, key: str) -> None:
        for s in self.steps:
            if s["key"] == key and s["state"] == "pending":
                s["state"] = "skipped"
        self._throttled()

    def settle(self, status: str) -> None:
        """실행기가 끝났을 때 active 단계를 결과에 따라 done이나 failed로 정리한다. 안 쓴 rollback은 skipped가 된다."""
        state = "done" if status in ("done", "warning") else "failed"
        for s in self.steps:
            if s["state"] == "active":
                s["state"] = state
            elif s["key"] == "rollback" and s["state"] == "pending":
                s["state"] = "skipped"
        self.step_detail = None
        self.progress = None
        self.remote_tail = []
        self.flush()


# 실행기는 note가 평범한 함수(테스트의 list.append 등)일 수도 있다고 보고 아래 도우미로만 단계를 바꾼다.
def _step(note, key: str, detail: str | None = None) -> None:
    fn = getattr(note, "step", None)
    if fn:
        fn(key, detail)


def _detail(note, text: str, progress=None) -> None:
    fn = getattr(note, "detail", None)
    if fn:
        fn(text, progress)


def _tail(note, lines: list) -> None:
    fn = getattr(note, "tail", None)
    if fn:
        fn(lines)


def _fail_step(note) -> None:
    fn = getattr(note, "fail_step", None)
    if fn:
        fn()


def _done_step(note) -> None:
    fn = getattr(note, "done_step", None)
    if fn:
        fn()


def _skip(note, key: str) -> None:
    fn = getattr(note, "skip", None)
    if fn:
        fn(key)


def bind_mount(path: str, readonly: bool = True) -> list:
    """docker run에 붙일 같은 경로 bind 마운트 인자다.

    `-v 경로:경로:ro`는 OrbStack(2.2.5, 2026-12-18 확인)에서 /Users 아래 폴더를 빈 채로 보여 주므로 --mount를 쓴다.
    --mount 값은 쉼표로 나뉘므로 경로에 쉼표나 =가 있으면 ValueError를 올린다.
    """
    if not path.startswith("/") or "," in path or "=" in path:
        raise ValueError("마운트할 수 없는 경로입니다")
    return ["--mount", "type=bind,src=%s,dst=%s%s" % (path, path, ",readonly" if readonly else "")]


def run_local(argv: list, timeout: int = 120, stdin: str | None = None) -> tuple:
    """관리 호스트에서 명령을 직접 돌려 (종료 코드, 출력)을 돌려준다. 실패하면 오류 출력도 함께 담는다."""
    try:
        proc = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "시간 제한 %d초를 넘었습니다" % timeout
    except OSError as exc:
        return 127, "%s: %s" % (type(exc).__name__, exc)
    out = proc.stdout or ""
    if proc.returncode != 0:
        out += proc.stderr or ""
    return proc.returncode, out


def run_local_bytes(argv: list, timeout: int = 120, stdin: bytes | None = None) -> tuple:
    """관리 호스트에서 명령을 직접 실행해 (종료 코드, 표준 출력 바이트, 오류 출력 글) 묶음을 얻는다. 시간이 넘으면 종료 코드는 124다."""
    try:
        proc = subprocess.run(argv, input=stdin, capture_output=True, text=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, b"", "시간 제한 %d초를 넘었습니다" % timeout
    except OSError as exc:
        return 127, b"", "%s: %s" % (type(exc).__name__, exc)
    return proc.returncode, proc.stdout or b"", (proc.stderr or b"").decode("utf-8", "replace")


def local_docker_ready() -> bool:
    """관리 호스트의 Docker가 응답하는지 본다."""
    rc, _ = run_local([DOCKER_BIN, "version", "--format", "{{.Server.Version}}"], 20)
    return rc == 0


def http_status(url: str, timeout: int = DOMAIN_TIMEOUT) -> int:
    """리다이렉트를 따라가지 않고 상태 코드를 얻는다. 연결에 실패하면 예외가 난다."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


class Env:
    """작업 실행에 쓰는 바깥 세계(시각, sleep, ssh, 로컬 명령, HTTP, 텔레그램)다. 테스트가 가짜로 바꾼다."""

    def __init__(self, **kw):
        self.now = time.time
        self.sleep = time.sleep
        self.ssh = ssh_run
        self.local = run_local
        self.local_bytes = run_local_bytes
        self.http_status = http_status
        self.http = registry_http
        self.send = send_telegram
        self.creds_loader = load_tg_credentials
        self.alias_of = admin_alias
        self.runner = run_remote
        self.images_runner = run_images_script
        self.packages_runner = run_packages_cmd
        self.packages_platform = None  # None이면 sys.platform이다. 테스트가 고정한다.
        self.brew_finder = find_brew
        self.brew_list_time = brew_list_mtime
        self.docker_ready = local_docker_ready
        self.realpath = os.path.realpath
        self.new_id = lambda: secrets.token_hex(6)
        self.version_runner = run_version_probe
        self.nvd_http = nvd_http
        self.setup_runner = setup_runner
        self.resolve = resolve_ipv4
        self.active_units = lambda alias: active_patch_units(alias, self.ssh)
        for k, v in kw.items():
            if not hasattr(self, k):
                raise TypeError("알 수 없는 인자: " + k)
            setattr(self, k, v)


def tell(env: Env, text: str) -> None:
    try:
        env.send(text, env.creds_loader())
    except TelegramNotConfigured:
        pass  # 텔레그램은 선택 기능이라 설정이 없으면 조용히 넘어간다.
    except Exception as exc:  # 알림이 실패해도 작업은 계속한다.
        print("[jobs] 알림 전송 실패 %s: %s" % (type(exc).__name__, exc), file=sys.stderr, flush=True)


# ---- 작업 기록(jobs.json)

def load_jobs(state_dir: Path) -> list:
    jobs = read_json(state_dir / "jobs.json").get("jobs")
    return [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else []


def trim_jobs(jobs: list, t: float = 0) -> list:
    """최신이 앞이다. 거절 기록은 최근 10개만 남기고 전체는 50개로 줄인다(대기와 실행 중, 최근 1시간 안의 재부팅은 지우지 않는다)."""
    def protected(j: dict) -> bool:
        return bool(t) and j.get("action") == "reboot" and (j.get("started") or j.get("created") or 0) > t - REBOOT_INTERVAL
    out: list = []
    rejected = 0
    for j in jobs:
        if j.get("status") == "rejected" and not protected(j):
            rejected += 1
            if rejected > REJECTED_KEEP:
                continue
        out.append(j)
    i = len(out) - 1
    while len(out) > JOBS_KEEP and i >= 0:
        if out[i].get("status") not in ("queued", "running") and not protected(out[i]):
            del out[i]
        i -= 1
    return out


def save_jobs(state_dir: Path, jobs: list, t: float) -> None:
    write_atomic(state_dir / "jobs.json", {
        "updated_at": int(t), "paused": (state_dir / "patch-paused").exists(), "jobs": trim_jobs(jobs, t)})


def update_job(state_dir: Path, job_id: str, t: float, **fields) -> None:
    with state_lock(state_dir):
        jobs = load_jobs(state_dir)
        for j in jobs:
            if j.get("id") == job_id:
                j.update(fields)
        save_jobs(state_dir, jobs, t)


def sync_meta(state_dir: Path, t: float) -> None:
    """patch-paused 여부가 바뀌었거나 기록이 5분 넘게 갱신되지 않았으면 jobs.json을 다시 쓴다."""
    with state_lock(state_dir):
        data = read_json(state_dir / "jobs.json")
        paused = (state_dir / "patch-paused").exists()
        if data.get("paused") is paused and t - (data.get("updated_at") or 0) < HEARTBEAT:
            return
        save_jobs(state_dir, load_jobs(state_dir), t)


def make_job(rid: str, fields: dict, status: str, t: float, result: str, new_id) -> dict:
    return {
        "id": new_id(), "request_id": rid, "action": fields.get("action", ""), "target": fields.get("target", ""),
        "project": fields.get("project", ""), "service": fields.get("service", ""), "email": fields.get("email", ""),
        "requested": fields.get("requested"), "status": status, "created": int(t), "started": None, "finished": None, "result": result, "log": [],
        "cve": fields.get("cve", ""), "mode": fields.get("mode", ""), "steps": [], "step_detail": None, "progress": None, "heartbeat": None,
        "backup": "", "edited": False,
    }


# ---- 요청 받기

def read_request_file(path: str) -> tuple:
    """요청 파일을 O_NOFOLLOW로 열어 일반 파일인지 확인하고 읽는다. (데이터, 거절 사유 키)를 돌려준다."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > REQUEST_MAX_BYTES:
            return None, "unreadable"
        raw = os.read(fd, REQUEST_MAX_BYTES + 1)
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)
    if len(raw) > REQUEST_MAX_BYTES:
        return None, "unreadable"
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return None, "format"
    if not isinstance(data, dict):
        return None, "format"
    return data, ""


def validate_request(data: dict, stem: str, t: float, patch_ids: set, image_ids: set,
                     kev_index: dict | None = None, stops: dict | None = None) -> tuple:
    """(job에 쓸 값, 거절 사유 키)를 돌려준다. 값은 검증을 거친 것만 담는다.

    kev_index는 kev.json의 CVE별 장비 집합이다. 조치함 요청은 CVE가 거기 있고 대상이 그 장비 가운데 하나여야 한다.
    stops는 load_stops가 돌려준 중지 기록이다. 다시 시작 요청은 kev.json이 아니라 이 기록으로 받는다.
    kev.json은 최근 30일 KEV만 담아 CVE가 빠져도 이미 멈춘 컨테이너는 되살릴 수 있어야 하기 때문이다.
    """
    rid = data.get("id")
    if not isinstance(rid, str) or not REQUEST_RE.match(rid) or rid != stem:
        return None, "name"
    action, target = data.get("action"), data.get("target")
    if not isinstance(action, str) or action not in ACTIONS:
        return None, "action"
    if not isinstance(target, str):
        return None, "format"
    created = data.get("created")
    if isinstance(created, bool) or not isinstance(created, (int, float)) or not abs(created) < 1e12:
        return None, "format"
    # 파일의 created는 기록용이다. 만료는 patchd가 처음 본 시각(job의 created)으로만 판단한다.
    fields = {"id": rid, "action": action, "target": target, "project": "", "service": "", "email": "",
              "requested": int(created), "cve": "", "mode": ""}
    if "mode" in data:  # 선택 키다. image_retag만 받고 값은 "next"뿐이다.
        if action != "image_retag" or data["mode"] != "next":
            return None, "format"
        fields["mode"] = "next"
    if action == "rescan":
        if target != "all":
            return None, "target"
    elif action in OS_ACTIONS:
        if target not in patch_ids:
            return None, "target"
    elif action in VULN_ACTIONS:
        cve = data.get("cve")
        if not (isinstance(cve, str) and CVE_RE.match(cve)):
            return None, "format"
        if target not in (kev_index or {}).get(cve, ()):
            return None, "target"
        fields["cve"] = cve
    elif action == "image_retag" or action in STOP_ACTIONS:
        cve = data.get("cve")
        if not (isinstance(cve, str) and CVE_RE.match(cve)):
            return None, "format"
        if target != SETTINGS["local_node"] or target not in image_ids:
            return None, "target"
        if action != "container_start" and target not in (kev_index or {}).get(cve, ()):
            return None, "target"
        project, service = data.get("project"), data.get("service")
        if not (isinstance(project, str) and isinstance(service, str)
                and NAME_RE.match(project) and NAME_RE.match(service)):
            return None, "format"
        if action == "container_start":
            rec = (stops or {}).get(stop_key(target, project, service))
            if not isinstance(rec, dict) or rec.get("pending") or cve not in rec.get("cves", ()):
                return None, "target"
        fields["project"], fields["service"], fields["cve"] = project, service, cve
    else:
        if target not in image_ids:
            return None, "target"
        project, service = data.get("project"), data.get("service")
        if not (isinstance(project, str) and isinstance(service, str)
                and NAME_RE.match(project) and NAME_RE.match(service)):
            return None, "format"
        fields["project"], fields["service"] = project, service
    email = data.get("email")
    if isinstance(email, str) and EMAIL_RE.match(email):
        fields["email"] = email
    return fields, ""


def ingest_requests(state_dir: Path, assets: dict, t: float, new_id=lambda: secrets.token_hex(6)) -> list:
    """web-requests의 요청을 검증해 jobs.json의 큐로 옮기고 요청 파일을 지운다. 로그 줄 목록을 돌려준다."""
    try:
        entries = [e for e in os.scandir(state_dir / REQ_DIR) if e.name.endswith(".json") and not e.name.startswith(".")]
    except OSError:
        return []
    if not entries:
        return []

    def mtime(e):
        try:
            return e.stat(follow_symlinks=False).st_mtime
        except OSError:
            return 0
    entries.sort(key=lambda e: (mtime(e), e.name))
    entries = entries[:REQUEST_MAX_PER_RUN]
    lines: list = []
    with state_lock(state_dir):
        jobs = load_jobs(state_dir)
        ssh_ids = {n["id"] for n in assets["ssh_nodes"]}
        patch_ids = set(read_json(state_dir / "patch.json").get("nodes") or {}) & ssh_ids
        image_ids = set(read_json(state_dir / "images.json").get("nodes") or {})
        seen = {j.get("request_id") for j in jobs}
        setup_items = load_setup_items(state_dir)
        seen |= {it.get("id") for it in setup_items}
        setup_touched = False
        kev_index: dict = {}
        items = read_json(state_dir / "kev.json").get("items")
        for it in items if isinstance(items, list) else []:
            if isinstance(it, dict) and isinstance(it.get("cve"), str):
                kev_index[it["cve"]] = {n for n in it.get("nodes") or [] if isinstance(n, str)}
        stops = load_stops(state_dir)
        acks = None
        batch: set = set()
        batch_services: set = set()  # 이번에 받은 서비스 단위 동작의 (대상, project, service)다.
        for e in entries:
            stem = e.name[:-5]
            rid = stem if REQUEST_RE.match(stem) else ""
            data, reason = read_request_file(e.path)
            if not reason and data.get("action") == "setup_check":
                if rid and rid in seen:  # 이미 받은 요청이다(지우기 전에 죽었다 다시 본 파일). 기록 없이 버린다.
                    lines.append("요청 %s 같은 요청이 이미 있어 버렸습니다" % rid)
                    continue
                item = ingest_setup_item(data, stem, rid or new_id(), t, setup_items)
                setup_items.insert(0, item)
                seen.add(item["id"])
                setup_touched = True
                lines.append("요청 %s 점검 %s: %s" % (item["id"], SETUP_STATUS_WORDS[item["status"]], item["input"]["target"]))
                continue
            fields: dict = {}
            if not reason:
                fields, reason = validate_request(data, stem, t, patch_ids, image_ids, kev_index, stops)
            if reason:
                jobs.insert(0, make_job(rid, {}, "rejected", t, REASONS[reason], new_id))
                lines.append("요청 %s 거절: %s" % (rid or "-", REASONS[reason]))
                continue
            key = (fields["action"], fields["target"], fields["project"], fields["service"], fields["cve"])
            svc = (fields["target"], fields["project"], fields["service"])
            svc_busy = fields["action"] in SERVICE_ACTIONS and (svc in batch_services or any(
                j.get("status") in ("queued", "running") and j.get("action") in SERVICE_ACTIONS and (
                    j.get("target"), j.get("project"), j.get("service")) == svc for j in jobs))
            if rid in seen or key in batch or svc_busy or any(
                    j.get("status") in ("queued", "running") and (
                        j.get("action"), j.get("target"), j.get("project"), j.get("service"), j.get("cve", "")) == key
                    for j in jobs):
                lines.append("요청 %s 같은 요청이 이미 있어 버렸습니다" % rid)
                continue
            seen.add(rid)
            batch.add(key)
            if fields["action"] in SERVICE_ACTIONS:
                batch_services.add(svc)
            if fields["action"] in VULN_ACTIONS:
                # 원격 명령이 없는 동작이라 큐를 거치지 않고 상태 잠금 안에서 바로 처리한다.
                if acks is None:
                    raw = read_json(state_dir / "vuln-acks.json").get("acks")
                    acks = dict(raw) if isinstance(raw, dict) else {}
                ack_key = "%s|%s" % (fields["target"], fields["cve"])
                if fields["action"] == "vuln_ack":
                    acks[ack_key] = {"at": int(t), "email": fields["email"]}
                    result = "%s 조치함으로 표시했습니다" % fields["cve"]
                else:
                    acks.pop(ack_key, None)
                    result = "조치함 표시를 취소했습니다"
                job = make_job(rid, fields, "done", t, result, new_id)
                job["started"] = job["finished"] = int(t)
                jobs.insert(0, job)
                lines.append("요청 %s 처리: %s %s %s" % (rid, fields["action"], fields["target"], fields["cve"]))
                continue
            jobs.insert(0, make_job(rid, fields, "queued", t, "", new_id))
            lines.append("요청 %s 접수: %s %s" % (rid, fields["action"], fields["target"]))
        if acks is not None:
            write_atomic(state_dir / "vuln-acks.json", {"acks": acks})
        if setup_touched:
            save_setup_items(state_dir, setup_items, t)
        save_jobs(state_dir, jobs, t)
    for e in entries:  # 기록을 저장한 다음 파일을 없앤다. 중간에 죽어도 request_id가 같으면 중복으로 걸러진다.
        try:
            os.unlink(e.path)
        except OSError:
            lines.append("요청 파일 %s을 지우지 못했습니다" % clean_line(e.name)[:40])
    return lines


# ---- 도메인 점검

def domain_names(assets: dict, node_id: str) -> list:
    """그 장비를 바꿀 때 응답을 볼 도메인이다. schedule이 있거나 꺼 둔 장비의 도메인은 뺀다."""
    skip = {n["id"] for n in assets.get("nodes") or [] if n.get("schedule") or n.get("powered") is False}
    out: list = []
    proxy = SETTINGS["proxy_node"]
    for d in assets.get("domains") or []:
        if d["node"] in skip:
            continue
        if proxy is not None and node_id == proxy:
            if d.get("upstream"):  # 업스트림이 있는 도메인은 모두 프록시 노드를 지난다.
                out.append(d["name"])
        elif d["node"] == node_id:
            out.append(d["name"])
    return out


def probe_domain(env: Env, name: str):
    try:
        return env.http_status("https://%s/" % name, DOMAIN_TIMEOUT)
    except Exception:
        return None


def measure_domains(env: Env, assets: dict, node_id: str) -> dict:
    return {n: probe_domain(env, n) for n in domain_names(assets, node_id)}


def failed_domains(env: Env, before: dict, progress=None) -> list:
    """적용 전에 2xx에서 4xx였던 도메인 가운데 지금 연결 실패나 5xx인 것을 돌려준다. 실패하면 15초 간격으로 4번 다시 잰다.

    progress는 (문구, 퍼센트)를 받는 선택 콜백이다.
    """
    pending = [n for n, st in before.items() if st is not None and 200 <= st < 500]
    for attempt in range(1 + DOMAIN_RETRIES):
        if progress is not None:
            progress("도메인 확인 %d개" % len(pending) if attempt == 0 else
                     "도메인 %d개 다시 확인 중(%d/%d회)" % (len(pending), attempt, DOMAIN_RETRIES))
        pending = [n for n in pending if (lambda st: st is None or st >= 500)(probe_domain(env, n))]
        if not pending:
            break
        if attempt < DOMAIN_RETRIES:
            env.sleep(DOMAIN_RETRY_WAIT)
    return pending


# ---- 패키지 적용(os_security, os_all)

# 원격에서 systemd 단위로 떼어 실행하는 고정 본문이다. 들어가는 값은 작업 id 하나다.
APPLY_HEAD = r"""
JOB=@JOB@
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 LC_ALL=C
umask 022
mkdir -p /var/log/secdash
exec >> "/var/log/secdash/patch-$JOB.log" 2>&1
echo "== start $(date)"
rc=0
"""
APPLY_APT_UPDATE = r"""
apt-get -o DPkg::Lock::Timeout=600 update || rc=$?
"""
APPLY_APT_SECURITY = APPLY_APT_UPDATE + r"""
if [ "$rc" = 0 ]; then
  ul=/var/log/unattended-upgrades/unattended-upgrades.log
  n0=$(wc -l < "$ul" 2>/dev/null || echo 0)
  unattended-upgrade -v || rc=$?
  if [ "$rc" = 0 ] && tail -n +$((n0 + 1)) "$ul" 2>/dev/null | grep -q ' ERROR '; then
    echo "unattended-upgrade log has ERROR lines"
    rc=1
  fi
fi
"""
APPLY_APT_ALL = APPLY_APT_UPDATE + r"""
if [ "$rc" = 0 ]; then
  apt-get -o DPkg::Lock::Timeout=600 -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade || rc=$?
fi
"""
# 메모리가 작은 서버는 스왑이 없거나 여유가 1GB보다 작으면 시작하지 않는다(종료 코드 75).
APPLY_DNF_GUARD = r"""
swap_mb=$(awk '/^SwapTotal:/ {print int($2/1024)}' /proc/meminfo)
free_mb=$(awk '/^MemAvailable:/ {a=$2} /^SwapFree:/ {s=$2} END {print int((a+s)/1024)}' /proc/meminfo)
if [ "${swap_mb:-0}" -le 0 ] || [ "${free_mb:-0}" -lt 1024 ]; then
  echo "not enough swap or memory: swap=${swap_mb}MB free=${free_mb}MB"
  rc=75
fi
"""
APPLY_DNF_SECURITY = APPLY_DNF_GUARD + r"""
if [ "$rc" = 0 ]; then dnf -y --setopt=install_weak_deps=False upgrade --security || rc=$?; fi
"""
APPLY_DNF_ALL = APPLY_DNF_GUARD + r"""
if [ "$rc" = 0 ]; then dnf -y --setopt=install_weak_deps=False upgrade || rc=$?; fi
"""
APPLY_TAIL = r"""
echo "== end rc=$rc"
echo "$rc" > "/var/log/secdash/patch-$JOB.rc"
exit "$rc"
"""
APPLY_BODIES = {
    ("apt", "security"): APPLY_APT_SECURITY, ("apt", "all"): APPLY_APT_ALL,
    ("dnf", "security"): APPLY_DNF_SECURITY, ("dnf", "all"): APPLY_DNF_ALL,
}
# 적용 전후 비교에는 재부팅 확인용 상태에 sshd 설정 검사를 더해 쓴다.
def patch_health_script() -> str:
    return health_script() + "if sudo -n sshd -t >/dev/null 2>&1; then echo sshd=ok; else echo sshd=bad; fi\n"


def build_apply_script(os_kind: str, scope: str, job_id: str) -> str:
    if (os_kind, scope) not in APPLY_BODIES or not REQUEST_RE.match(job_id):
        raise ValueError("적용 본문을 만들 수 없습니다")
    return APPLY_HEAD.replace("@JOB@", shlex.quote(job_id)) + APPLY_BODIES[(os_kind, scope)] + APPLY_TAIL


POLL_MARKER_RE = re.compile(r"^@@(UNIT|TAIL|SETUP|TOTAL|UU|DNF)[ \t]*$", re.M)
PROGRESS_MAX = 5000
# 진행 로그에서 뺄 소음 줄이다. 원격에서 grep -aE로 거르고(-a가 없으면 NUL이나 깨진 글자가 든 로그를 이진 파일로 보고 줄을 내지 않는다) 받은 뒤에도 같은 식으로 한 번 더 거른다.
# 설치 결과(ERROR 줄과 == end rc=)는 이 식에 걸리지 않는다.
LOG_NOISE = r"^(\(Reading database|Get:|Hit:|Ign:)|packages have been installed but needrestart is suspended"
LOG_NOISE_RE = re.compile(LOG_NOISE)


def quiet_lines(text: str) -> list:
    """원격 로그 본문을 줄로 나누고 소음 줄을 뺀다."""
    return [l for l in (text or "").splitlines() if not LOG_NOISE_RE.search(l)]


def poll_command(job_id: str) -> str:
    """15초마다 ssh 한 번으로 종료 코드와 단위 상태와 로그 진척을 읽는 고정 명령이다. 들어가는 값은 작업 id 하나다."""
    log = shlex.quote("/var/log/secdash/patch-%s.log" % job_id)
    return ("sudo -n cat %s 2>/dev/null; echo; echo @@UNIT; systemctl show -p ActiveState %s; "
            "echo; echo @@TAIL; sudo -n grep -avE %s %s 2>/dev/null | tail -n %d; "
            "echo; echo @@SETUP; sudo -n grep -c '^Setting up ' %s 2>/dev/null; "
            "echo; echo @@TOTAL; sudo -n grep -E ' upgraded, [0-9]+ newly installed' %s 2>/dev/null | tail -n 1; "
            "echo; echo @@UU; sudo -n grep 'Packages that will be upgraded:' %s 2>/dev/null | tail -n 1; "
            "echo; echo @@DNF; sudo -n grep -E ' [0-9]+/[0-9]+$' %s 2>/dev/null | tail -n 1" % (
                shlex.quote("/var/log/secdash/patch-%s.rc" % job_id),
                shlex.quote("secdash-patch-%s.service" % job_id), shlex.quote(LOG_NOISE), log, REMOTE_TAIL_LINES,
                log, log, log, log))


def parse_poll(text: str) -> dict:
    """poll_command의 출력을 읽는다. 원격 값은 정규식으로 거르고 로그 줄은 clean_line을 거친다."""
    parts = POLL_MARKER_RE.split(text or "")
    sections = {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}
    rc_m = re.match(r"^\s*([0-9]{1,3})\s*$", parts[0])
    st = re.search(r"ActiveState=(\w+)", sections.get("UNIT", ""))
    setup_m = re.match(r"^\s*([0-9]{1,5})\s*$", sections.get("SETUP", ""))
    return {
        "rc": int(rc_m.group(1)) if rc_m else None,
        "state": st.group(1) if st else None,
        "tail": [clean_line(l) for l in quiet_lines(sections.get("TAIL", "")) if l.strip()][-REMOTE_TAIL_LINES:],
        "setup": int(setup_m.group(1)) if setup_m else 0,
        "total_line": sections.get("TOTAL", "").strip()[:300],
        "uu_line": sections.get("UU", "").strip()[:4000],
        "dnf_line": sections.get("DNF", "").strip()[:300],
    }


def parse_apply_progress(setup: int, total_line: str = "", uu_line: str = "", dnf_line: str = "") -> tuple | None:
    """원격 로그에서 읽은 값을 (설치한 수, 전체 수)로 바꾼다. 전체 수를 모르면 (설치한 수, None)이 되고 전혀 모르면 None이다.

    dnf는 마지막 n/m 표기를 쓰고 apt는 'N upgraded, M newly installed' 줄의 N+M을 쓴다.
    unattended-upgrade는 'Packages that will be upgraded:' 줄의 단어 수를 전체로 본다.
    """
    m = re.search(r"([0-9]{1,5})/([0-9]{1,5})\s*$", dnf_line or "")
    if m and 0 < int(m.group(2)) <= PROGRESS_MAX and int(m.group(1)) <= int(m.group(2)):
        return int(m.group(1)), int(m.group(2))
    total = None
    m = re.search(r"([0-9]{1,5}) upgraded, ([0-9]{1,5}) newly installed", total_line or "")
    if m:
        total = int(m.group(1)) + int(m.group(2))
    else:
        _, sep, rest = (uu_line or "").partition("Packages that will be upgraded:")
        words = [w for w in rest.split() if TOKEN_RE.match(w)] if sep else []
        if words:
            total = len(words)
    if total is None or total <= 0 or total > PROGRESS_MAX:
        return (setup, None) if setup > 0 else None
    return min(setup, total), total


def apply_progress_text(result: tuple | None) -> tuple:
    """parse_apply_progress의 결과를 (화면 문구, 퍼센트 또는 None)으로 바꾼다."""
    if result is None:
        return "설치 진행 중", None
    done, total = result
    if total is None:
        return "설치한 패키지 %d개" % done, None
    return "패키지 %d/%d개 설치" % (done, total), done * 100 // total


def wait_unit(env: Env, alias: str, job_id: str, timeout: int, note=None) -> tuple:
    """종료 코드 파일을 15초마다 본다. 결과는 (종료 코드 또는 None, finished/ended/timeout)이다.

    note가 진행 기록 객체이면 같은 ssh 호출에서 읽은 로그 진척을 함께 기록한다.
    """
    deadline = env.now() + timeout
    cmd = poll_command(job_id)

    def read() -> dict | None:
        try:
            return parse_poll(env.ssh(alias, cmd, None, 60))
        except Exception:
            return None  # 연결이 잠깐 끊겨도 원격 단위는 계속 돈다. 다음 확인 때 다시 본다.

    while True:
        p = read()
        if p is not None:
            if p["rc"] is not None:
                return p["rc"], "finished"
            if p["state"] in ("inactive", "failed"):
                env.sleep(2)  # 단위가 막 끝난 때는 종료 코드 파일이 한 박자 늦게 보일 수 있어 한 번 더 읽는다.
                p = read()
                return (p["rc"], "finished") if p is not None and p["rc"] is not None else (None, "ended")
            _tail(note, p["tail"])
            text, pct = apply_progress_text(parse_apply_progress(p["setup"], p["total_line"], p["uu_line"], p["dnf_line"]))
            _detail(note, text, pct)
        if env.now() >= deadline:
            return None, "timeout"
        env.sleep(POLL_SECONDS)


def find_ssh_node(assets: dict, node_id: str) -> dict | None:
    return next((n for n in assets["ssh_nodes"] if n["id"] == node_id), None)


def act_packages(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    scope = "security" if job["action"] == "os_security" else "all"
    _step(note, "prepare", "서버 상태를 확인하는 중")
    node = find_ssh_node(assets, job["target"])
    if node is None:
        return "failed", "assets.yml에 없는 서버입니다"
    alias = env.alias_of(node["id"], node["ssh"])
    if env.active_units(alias):
        return "rejected", "이 서버에서 다른 패치 작업이 진행 중이라 시작하지 않았습니다"
    _step(note, "prepare", "보류 업데이트를 조회하는 중(dnf 서버는 몇 분 걸립니다)")
    fresh = scan_node(node, env.runner, env.alias_of)
    if not fresh.get("scan_ok"):
        return "failed", "서버 조회에 실패해 시작하지 않았습니다"
    os_kind = fresh["os"]
    if scope == "security" and os_kind == "apt" and (not fresh.get("uu_installed") or fresh.get("auto_reboot")):
        return "failed", "unattended-upgrades가 없거나 자동 재부팅이 켜져 있어 보안 적용을 쓸 수 없습니다"
    before = parse_health(env.ssh(alias, "sh -s", patch_health_script(), 60))
    if not before.get("boot_id"):
        return "failed", "적용 전 상태를 읽지 못해 시작하지 않았습니다"
    dom_before = measure_domains(env, assets, node["id"]) if scope == "all" else {}
    _step(note, "install", "패키지 설치를 시작하는 중")
    body = build_apply_script(os_kind, scope, job["id"])
    script = "/var/lib/secdash/patch-%s.sh" % job["id"]
    env.ssh(alias, "sudo -n sh -c " + shlex.quote("mkdir -p /var/lib/secdash /var/log/secdash && cat > " + shlex.quote(script)),
            body, 60)
    env.ssh(alias, "sudo -n systemd-run --unit=%s /bin/sh %s" % (
        shlex.quote("secdash-patch-" + job["id"]), shlex.quote(script)), None, 60)
    note("원격 단위 secdash-patch-%s를 시작했습니다" % job["id"])
    timeout = PATCH_TIMEOUT_DNF if os_kind == "dnf" else PATCH_TIMEOUT
    rc, how = wait_unit(env, alias, job["id"], timeout, note)
    _tail(note, [])
    tail_lines: list = []
    try:
        tail = env.ssh(alias, "sudo -n grep -avE %s %s | tail -n %d" % (
            shlex.quote(LOG_NOISE), shlex.quote("/var/log/secdash/patch-%s.log" % job["id"]), LOG_LINES), None, 60)
        tail_lines = quiet_lines(tail)[-LOG_LINES:]
        for line in tail_lines:
            note(line)
        if not tail_lines:
            note("원격 로그를 읽지 못했습니다")
    except Exception as exc:
        note("원격 로그를 읽지 못했습니다: " + type(exc).__name__)
    if how == "timeout":
        return "warning", "%d분이 지나도 끝나지 않았습니다. 원격에서 계속 실행 중일 수 있습니다" % (timeout // 60)
    if how == "ended":
        return "warning", "단위는 끝났지만 종료 코드 파일이 없어 결과를 알 수 없습니다"
    if rc == 75:
        return "failed", "메모리나 스왑이 부족해 시작하지 않았습니다"
    if rc != 0:
        return "failed", "적용이 종료 코드 %d로 끝났습니다" % rc
    _step(note, "verify", "적용 전후 상태를 비교하는 중")
    if scope == "security" and os_kind == "apt" and any(" ERROR " in l for l in tail_lines):
        return "failed", "unattended-upgrade 로그에 ERROR 줄이 있습니다"
    problems: list = []
    try:
        after = parse_health(env.ssh(alias, "sh -s", patch_health_script(), 60))
        problems += health_diff(before, after)
    except Exception as exc:
        problems.append("적용 뒤 상태를 읽지 못했습니다(%s)" % type(exc).__name__)
    if scope == "all":
        bad = failed_domains(env, dom_before, lambda text, pct=None: _detail(note, text, pct))
        if bad:
            problems.append("도메인 응답이 나빠졌습니다: " + ", ".join(bad[:5]))
    if problems:
        return "warning", "적용은 끝났지만 확인할 일이 있습니다: " + "; ".join(problems)[:300]
    return "done", "적용을 마쳤습니다"


# ---- 재부팅, 전체 조회

def act_reboot(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    _step(note, "prepare", "진행 중인 작업과 재부팅 제한을 확인하는 중")
    node = find_ssh_node(assets, job["target"])
    if node is None:
        return "failed", "assets.yml에 없는 서버입니다"
    alias = env.alias_of(node["id"], node["ssh"])
    if env.active_units(alias):
        return "rejected", "이 서버에서 패치 작업이 진행 중이라 재부팅하지 않았습니다"
    if not claim_reboot(state_dir, node["id"], env.now()):
        return "rejected", "1시간 안에 이 서버를 이미 재부팅해 거절했습니다"
    current = {"key": "prepare"}

    def on_progress(key: str, detail: str) -> None:
        if key != current["key"]:
            current["key"] = key
            _step(note, key, detail)
        else:
            _detail(note, detail)
    ok, msg = do_reboot(alias, env.ssh, env.sleep, env.now, on_progress)
    return ("done" if ok else "failed"), msg


def act_rescan(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    _step(note, "scan", "서버 패치 상태를 조회하는 중")
    rc_scan = cmd_scan(state_dir, assets, env.runner, env.alias_of, env.now, env.version_runner,
                       lambda: refresh_verdicts(state_dir, assets.get("software") or [], env.nvd_http, env.now, env.sleep),
                       progress=lambda name: _step(note, "scan", "서버 조회 중: %s" % name))
    _step(note, "images", "컨테이너 이미지를 조회하는 중")
    rc_images = cmd_images(state_dir, assets, env.images_runner, env.alias_of, env.http, env.now,
                           progress=lambda name: _step(note, "images", "컨테이너 조회 중: %s" % name),
                           nvd=env.nvd_http, sleep=env.sleep)
    _step(note, "packages", "설치 패키지를 조회하는 중")
    try:
        rc_packages = cmd_packages(state_dir, env.packages_runner, env.packages_platform, env.brew_finder,
                                   lambda text: _step(note, "packages", text), env.now, env.brew_list_time)
    except Exception as exc:  # 설치 패키지 조회가 실패해도 다른 조회 결과는 이미 파일에 있다.
        print("[packages] 조회하지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
        rc_packages = 1
    note("패치 조회 종료 코드 %d, 이미지 조회 종료 코드 %d, 설치 패키지 조회 종료 코드 %d" % (rc_scan, rc_images, rc_packages))
    if rc_scan == 0 and rc_images == 0 and rc_packages == 0:
        return "done", "전체 조회를 마쳤습니다"
    if rc_scan == 0 and rc_images == 0:
        return "warning", "설치 패키지 조회에 실패했습니다"
    return "warning", "일부 서버 조회에 실패했습니다"


# ---- 컨테이너 이미지 갱신

def short_id(image_id: str) -> str:
    return image_id[len("sha256:"):len("sha256:") + 12]


def parse_docker_time(text: str) -> int | None:
    """docker inspect의 Created(예: 2024-01-01T00:00:00.123456789Z)를 epoch 초로 바꾼다."""
    m = re.match(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$", text or "")
    if not m:
        return None
    tz = timezone.utc if m.group(3) == "Z" else tz_offset(m.group(3).replace(":", ""))
    return int(datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=tz).timestamp())


def parse_config_hash(out: str, service: str) -> str:
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == service and CONFIG_HASH_RE.match(parts[1]):
            return parts[1]
    return ""


def wait_container(env: Env, plain, project: str, service: str, progress=None) -> tuple:
    """서비스 컨테이너를 5초마다 보고 안정됐는지 판단한다. 결과는 (성공 여부, 설명, 컨테이너의 이미지 id)이다.

    healthcheck가 없으면 running이 45초 이어지고 RestartCount가 그대로여야 한다.
    healthcheck가 있으면 healthy를 3번 연속 봐야 한다. 제한 시간은 120초다.
    progress는 (문구, 퍼센트)를 받는 선택 콜백이다.
    """
    deadline = env.now() + HEALTHY_WINDOW
    base = None
    healthy = 0
    running_since = None
    info, image = "컨테이너를 찾지 못했습니다", ""
    fmt = "{{.State.Status}}|{{.RestartCount}}|{{with .State.Health}}{{.Status}}{{else}}none{{end}}|{{.Image}}"
    while True:
        t = env.now()
        ok, out = plain(["ps", "-aq", "--filter", "label=com.docker.compose.project=" + project,
                         "--filter", "label=com.docker.compose.service=" + service], 60)
        ids = out.split()
        seen = False
        if ok and len(ids) == 1 and re.match(r"^[0-9a-f]{12,64}$", ids[0]):
            ok2, out2 = plain(["inspect", "--format", fmt, ids[0]], 60)
            parts = out2.strip().split("|")
            if ok2 and len(parts) == 4 and parts[1].isdigit():
                seen = True
                status, restarts, health, image = parts[0], int(parts[1]), parts[2], parts[3]
                if base is None:
                    base = restarts
                if restarts > base:
                    return False, "재시작 횟수가 늘었습니다", image
                if status == "running" and health == "none":
                    healthy = 0
                    if running_since is None:
                        running_since = t
                    if t - running_since >= NOHEALTH_OBSERVE:
                        return True, "정상입니다", image
                elif status == "running" and health == "healthy":
                    running_since = None
                    healthy += 1
                    if healthy >= HEALTH_STABLE:
                        return True, "정상입니다", image
                else:
                    healthy, running_since = 0, None
                    info = "상태 %s, 건강 %s" % (status[:20], health[:20])
        if not seen:
            healthy, running_since = 0, None
        if progress is not None:
            if running_since is not None:
                el = min(int(t - running_since), NOHEALTH_OBSERVE)
                progress("상태 확인 %d/%d초" % (el, NOHEALTH_OBSERVE), el * 100 // NOHEALTH_OBSERVE)
            elif healthy:
                progress("건강 확인 %d/%d회" % (healthy, HEALTH_STABLE), healthy * 100 // HEALTH_STABLE)
            else:
                progress("컨테이너 상태를 확인하는 중")
        if env.now() >= deadline:
            return False, info, image
        env.sleep(HEALTHY_STEP)


def _image_job_prepare(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    """image_update와 image_retag가 같이 쓰는 앞부분이다. 조회와 검사와 설정 해시 확인까지만 한다.

    (실패 결과, 문맥)을 돌려준다. 실패하면 실패 결과가 (상태, 문구)이고 문맥은 None이다.
    성공하면 실패 결과가 None이고 문맥은 c(컨테이너)와 plain과 compose와 alias와 wdir와 files와 image와 old_id를 담는다.
    """
    node_id, project, service = job["target"], job["project"], job["service"]
    _step(note, "prepare", "컨테이너 조회와 설정을 확인하는 중")
    if not (NAME_RE.match(project) and NAME_RE.match(service)):
        return ("failed", "project나 service 형식이 올바르지 않습니다"), None
    if not REQUEST_RE.match(str(job.get("id"))):
        return ("failed", "작업 번호 형식이 올바르지 않습니다"), None
    nodes = dict(images_nodes(assets))
    if node_id not in nodes:
        return ("failed", "갱신할 수 있는 장비가 아닙니다"), None
    alias = None if nodes[node_id] is None else env.alias_of(node_id, nodes[node_id])
    if alias is not None:
        try:
            busy = env.active_units(alias)
        except Exception:
            return ("failed", "진행 중인 패치 작업을 확인하지 못해 시작하지 않았습니다"), None
        if busy:
            return ("rejected", "이 서버에서 패치 작업이 진행 중이라 시작하지 않았습니다"), None
    # 요청이 아니라 지금 조회한 결과에서 경로와 이미지를 가져온다.
    pub, full = scan_images_node(node_id, alias, env.images_runner, make_lookup(env.http))
    if pub is None or not pub["scan_ok"]:
        return ("failed", "컨테이너 조회에 실패했습니다"), None
    found = [c for c in full if c["project"] == project and c["service"] == service]
    if not found:
        return ("failed", "해당 서비스의 컨테이너를 찾지 못했습니다"), None
    if len(found) > 1:
        return ("failed", "같은 서비스의 컨테이너가 여러 개라 갱신하지 않습니다"), None
    c = found[0]
    if c["status"] in ("local_build", "no_compose", "portainer_stack"):
        return ("failed", "화면에서 갱신할 수 없는 컨테이너입니다(%s)" % c["status"]), None
    if "@" in c["image"]:
        return ("failed", "digest로 고정된 이미지는 갱신하지 않습니다"), None
    wdir, files, image, old_id = c["working_dir"], c["config_files"], c["image"], c["image_id"]
    if alias is None:
        home = LOCAL_HOME.rstrip("/") + "/"
        if not all(env.realpath(p).startswith(home) for p in [wdir] + files):
            return ("failed", "compose 파일이 허용된 폴더 밖에 있습니다"), None

    def plain(args: list, timeout: int = 120) -> tuple:
        if alias is None:
            rc, out = env.local([DOCKER_BIN] + list(args), timeout)
            return rc == 0, out
        try:
            return True, env.ssh(alias, "sudo -n docker " + " ".join(shlex.quote(a) for a in args), None, timeout)
        except Exception as exc:
            return False, str(exc)

    def compose(args: list, timeout: int, stage: str) -> tuple:
        """compose를 실행한다. 시간이 넘으면 (False, 'TIMEOUT:confirmed')나 'TIMEOUT:unconfirmed'를 돌려준다.

        confirmed는 실행하던 프로세스를 끊은 것을 확인했다는 뜻이다.
        """
        base = ["compose", "-p", project, "--project-directory", wdir]
        for f in files:
            base += ["-f", f]
        base += list(args)
        if alias is not None:
            cmd = "sudo -n timeout %d docker " % timeout + " ".join(shlex.quote(a) for a in base)
            try:
                return True, env.ssh(alias, cmd, None, timeout + 30)
            except subprocess.TimeoutExpired:
                return False, "TIMEOUT:unconfirmed"
            except Exception as exc:
                return False, ("TIMEOUT:confirmed" if str(exc).endswith(" 124") else str(exc))
        name = "secdash-compose-%s-%s" % (job["id"], stage)
        argv = [DOCKER_BIN, "run", "--rm", "--name", name, "-v", "/var/run/docker.sock:/var/run/docker.sock",
                "-e", "HOME=" + LOCAL_HOME]
        try:
            for d in sorted({wdir} | {os.path.dirname(f) for f in files}):
                argv += bind_mount(d)
        except ValueError as exc:
            return False, str(exc)
        rc, out = env.local(argv + ["-w", wdir, SETTINGS["cli_image"] or CLI_IMAGE, "docker"] + base, timeout)
        if rc == 124:
            rc2, _ = env.local([DOCKER_BIN, "rm", "-f", name], 60)
            return False, "TIMEOUT:" + ("confirmed" if rc2 == 0 else "unconfirmed")
        return rc == 0, out

    def files_older_than_container() -> bool:
        ok, out = plain(["inspect", "-f", "{{.Created}}", c["name"]])
        created = parse_docker_time(out.strip()) if ok else None
        if created is None:
            return False
        targets = list(files) + [wdir.rstrip("/") + "/.env"]
        if alias is None:
            argv = [DOCKER_BIN, "run", "--rm", "--entrypoint", "stat"]
            try:
                for d in sorted({wdir} | {os.path.dirname(f) for f in files}):
                    argv += bind_mount(d)
            except ValueError:
                return False
            _rc, out = env.local(argv + [SETTINGS["cli_image"] or CLI_IMAGE, "-c", "%Y %n"] + targets, 60)
        else:
            try:
                out = env.ssh(alias, "sudo -n stat -c '%Y %n' " + " ".join(shlex.quote(t) for t in targets)
                              + " 2>/dev/null; true", None, 60)
            except Exception:
                return False
        mtimes: dict = {}
        for line in (out or "").splitlines():
            m = re.match(r"^([0-9]{9,11}) (/\S+)$", line.strip())
            if m:
                mtimes[m.group(2)] = int(m.group(1))
        # compose 파일은 모두 있어야 하고 .env는 있을 때만 본다.
        if not all(f in mtimes for f in files):
            return False
        return all(t <= created for t in mtimes.values())

    ok, out = compose(["config", "--hash", service], 120, "config")
    if not ok and out.startswith("TIMEOUT:"):
        return ("failed", "compose 설정 확인이 시간 초과됐습니다"), None
    current = parse_config_hash(out, service) if ok else ""
    if not current:
        return ("failed", "compose 설정을 읽지 못했습니다"), None
    if current != c["config_hash"]:
        # compose 버전이 다르면(docker:cli 이미지와 호스트 Docker의 버전 차이나 원격 플러그인 업데이트) 같은 파일도 해시가 달라진다.
        # 그때는 compose 파일과 .env가 컨테이너를 만든 뒤에 바뀌지 않았는지로 다시 판단한다.
        if not files_older_than_container():
            return ("failed", "compose 파일이 바뀌어 화면에서 갱신하지 않음"), None
        note("compose 버전 차이로 해시 대신 파일 수정 시각으로 확인했습니다")
    return None, {"c": c, "plain": plain, "compose": compose, "alias": alias, "wdir": wdir, "files": files,
                  "image": image, "old_id": old_id}


def act_image_update(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    fail, ctx = _image_job_prepare(env, state_dir, assets, job, note)
    if fail:
        return fail
    node_id, project, service = job["target"], job["project"], job["service"]
    plain, compose, image, old_id = ctx["plain"], ctx["compose"], ctx["image"], ctx["old_id"]

    def pcb(text: str, pct=None) -> None:
        _detail(note, text, pct)
    before = measure_domains(env, assets, node_id)
    _step(note, "backup", "롤백 태그를 붙이는 중")
    repo_name = image.rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else image
    stamp = datetime.fromtimestamp(env.now(), tz=timezone.utc).strftime("%Y%m%d%H%M")
    ok, out = plain(["tag", old_id, "%s:secdash-rollback-%s" % (repo_name, stamp)])
    if not ok:
        return "failed", "롤백용 태그를 만들지 못해 시작하지 않았습니다"
    ok, out = plain(["images", "--format", "{{.Tag}}", repo_name])
    tags = sorted(t for t in out.split() if ROLLBACK_TAG_RE.match(t)) if ok else []
    for t in tags[:-2]:
        plain(["rmi", "%s:%s" % (repo_name, t)])
    note("롤백 태그를 붙였습니다(%s)" % short_id(old_id))
    _step(note, "pull", "새 이미지를 받는 중")
    ok, out = compose(["pull", service], 900, "pull")
    if not ok:
        if out.startswith("TIMEOUT:"):
            return "failed", "새 이미지 받기가 시간 초과됐습니다. 컨테이너는 바꾸지 않았습니다"
        return "failed", "새 이미지를 받지 못했습니다"
    ok, out = plain(["image", "inspect", "--format", "{{.Id}}", image])
    new_id = out.strip() if ok else ""
    if not IMAGE_ID_RE.match(new_id):
        return "failed", "받은 이미지의 id를 읽지 못했습니다"
    if new_id == old_id:
        _skip(note, "up")
        _skip(note, "verify")
        return "done", "이미 최신입니다"
    note("새 이미지 %s를 받았습니다" % short_id(new_id))

    def rollback(reason: str) -> tuple:
        _fail_step(note)  # 되돌리기에 들어오게 만든 단계(up이나 verify)는 실패로 남긴다.
        _step(note, "rollback", "이전 이미지로 되돌리는 중")
        note("롤백합니다: " + reason)
        okt, _o = plain(["tag", old_id, image])
        okc = False
        if okt:
            okc, _o = compose(["up", "-d", "--no-deps", "--pull", "never", "--force-recreate", service], 300, "rollback")
        if okt and okc:
            okh, info, img = wait_container(env, plain, project, service, pcb)
            if okh and img == old_id:
                _done_step(note)
                return "failed", "갱신 실패, 롤백함: " + reason
            note("롤백 뒤 확인 실패: " + info)
        _fail_step(note)
        return "failed", "갱신 실패, 롤백도 실패: " + reason

    _step(note, "up", "컨테이너를 다시 띄우는 중")
    ok, out = compose(["up", "-d", "--no-deps", service], 300, "up")
    if not ok:
        if out == "TIMEOUT:unconfirmed":
            # 끊은 것을 확인하지 못했으므로 진행 중일 수 있는 compose와 롤백이 부딪치지 않게 여기서 멈춘다.
            return "failed", "컨테이너 재생성이 시간 초과됐고 중단을 확인하지 못해 롤백하지 않았습니다. 직접 확인이 필요합니다"
        return rollback("컨테이너 재생성이 시간 초과됐습니다" if out.startswith("TIMEOUT:") else "컨테이너를 다시 만들지 못했습니다")
    _step(note, "verify", "컨테이너 상태를 확인하는 중")
    okh, info, img = wait_container(env, plain, project, service, pcb)
    if not okh:
        return rollback(info)
    bad = failed_domains(env, before, pcb)
    if bad:
        return rollback("도메인 응답이 나빠졌습니다: " + ", ".join(bad[:5]))
    return "done", "이미지를 갱신했습니다(%s에서 %s로)" % (short_id(old_id), short_id(new_id))


def _tilde(path) -> str:
    """홈 폴더 아래 경로를 ~/ 표기로 바꾼다."""
    p, home = str(path), str(Path.home())
    return "~" + p[len(home):] if p.startswith(home + "/") else p


def _write_retag_backup(job_id: str, filename: str, data: bytes) -> Path:
    """원본 compose 파일을 백업 폴더에 쓴다(폴더 0700, 파일 0600). 최근 RETAG_BACKUP_KEEP개만 남긴다."""
    d = RETAG_BACKUP_DIR
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    path = d / ("%s-%s" % (job_id, filename))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)
    old = sorted((p for p in d.iterdir() if p.is_file() and not p.is_symlink()), key=lambda p: p.stat().st_mtime)
    for p in old[:-RETAG_BACKUP_KEEP]:
        try:
            p.unlink()
        except OSError:
            pass
    return path


def _tag_rank(tag: str) -> tuple | None:
    """태그의 버전 순서 키다: (숫자 튜플, 보안판 번호). 보안판이 아니면 번호는 0이다."""
    tv = tag_version(tag)
    if tv is None:
        return None
    m = re.search(r"-security-([0-9]+)", tv[1])
    return tv[0], int(m.group(1)) if m else 0


NEXT_ROLLBACK_WARN = ". 새 버전이 데이터를 바꿨으면 옛 버전이 정상 동작하지 않을 수 있습니다. 로그를 확인하세요"


def act_image_retag(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    """KEV로 vulnerable 판정된 버전 고정 컨테이너의 compose 이미지 태그를 한 줄 고치고 다시 띄운다(설계 B3, B7, B8).

    edit 이후에 실패하면 compose 파일을 원본으로 되돌리고 컨테이너도 되돌린다. 파일은 patchd가 직접 쓰지 않고
    CLI 이미지 컨테이너에서 sha 확인과 함께 쓴다. 원본은 RETAG_BACKUP_DIR에 남긴다.
    """
    node_id, project, service, cve = job["target"], job["project"], job["service"], job.get("cve") or ""
    mode = job.get("mode") or ""
    nxt = mode == "next"  # next는 수정판이 없을 때 NVD 기준 다음 수정 버전(다른 갈래)으로 바꾸는 모드다. mode가 없으면 fix만 쓴다.
    if mode not in ("", "next"):
        return "failed", "알 수 없는 태그 변경 방식입니다"
    if node_id != SETTINGS["local_node"]:
        return "failed", "태그 변경은 관리 호스트의 compose 파일만 할 수 있습니다"
    if not CVE_RE.match(cve):
        return "failed", "CVE 번호 형식이 올바르지 않습니다"
    fail, ctx = _image_job_prepare(env, state_dir, assets, job, note)
    if fail:
        return fail
    if ctx["alias"] is not None:  # 설정의 로컬 노드가 ssh 대상으로도 등록된 경우 등: 원격 장비의 파일은 바꾸지 않는다.
        return "failed", "태그 변경은 관리 호스트의 compose 파일만 할 수 있습니다"
    plain, compose, files, image, old_id = ctx["plain"], ctx["compose"], ctx["files"], ctx["image"], ctx["old_id"]
    cli = SETTINGS["cli_image"] or CLI_IMAGE

    def pcb(text: str, pct=None) -> None:
        _detail(note, text, pct)

    # 판정을 잠금 안에서 다시 읽어 요청 조건을 확인한다.
    with state_lock(state_dir):
        kev = read_json(state_dir / "kev.json")
    judged: list = []
    for it in kev.get("items") if isinstance(kev.get("items"), list) else []:
        if isinstance(it, dict) and it.get("cve") == cve and isinstance(it.get("verdicts"), dict):
            v = it["verdicts"].get(node_id)
            for ct in (v.get("containers") if isinstance(v, dict) and isinstance(v.get("containers"), list) else []):
                if isinstance(ct, dict) and ct.get("project") == project and ct.get("service") == service:
                    judged.append(ct)
    if len(judged) > 1:  # 화면 서버와 같은 규칙이다: 판정 행이 정확히 하나일 때만 진행한다.
        return "failed", "판정 행이 여럿이라 바꾸지 않습니다"
    entry = judged[0] if judged else None
    if nxt:
        usable = (isinstance(entry, dict) and entry.get("state") == "vulnerable" and entry.get("pinned") is True
                  and entry.get("retag_next") is True and isinstance(entry.get("fix_next"), str) and entry.get("fix") is None)
    else:
        usable = (isinstance(entry, dict) and entry.get("state") == "vulnerable" and entry.get("pinned") is True
                  and entry.get("retag") is True and isinstance(entry.get("fix"), str))
    if not usable:
        return "failed", "지금 판정으로는 태그를 바꿀 수 있는 컨테이너가 아닙니다"
    if entry.get("image") != image:
        return "failed", "판정을 낸 뒤 컨테이너의 이미지가 바뀌어 태그를 바꾸지 않았습니다"
    fix = entry["fix_next"] if nxt else entry["fix"]
    last = image.rsplit("/", 1)[-1]
    repo_name, cur_tag = (image.rsplit(":", 1) if ":" in last else (image, ""))
    cur, fx = tag_version(cur_tag), tag_version(fix)
    if not RETAG_FIX_RE.match(fix) or not cur or not fx or len(cur[0]) != 3:
        return "failed", "수정 기준 태그가 현재 태그와 같은 갈래의 버전이 아닙니다" if not nxt else \
            "수정 기준 태그가 현재 태그보다 높은 다른 갈래의 버전이 아닙니다"
    if nxt:
        if fx[0][:2] == cur[0][:2] or not fx[0] > cur[0]:
            return "failed", "수정 기준 태그가 현재 태그보다 높은 다른 갈래의 버전이 아닙니다"
    elif fx[0][:2] != cur[0][:2]:
        return "failed", "수정 기준 태그가 현재 태그와 같은 갈래의 버전이 아닙니다"
    ref = parse_image_ref("%s:%s" % (repo_name, fix))
    if ref is None or ref[3]:
        return "failed", "이미지 참조 형식이 올바르지 않습니다"
    # 레지스트리에서 실제 태그를 정한다. 보안판은 01~09를 모두 조회해 가장 높은 번호를 쓴다.
    lookup = make_lookup(env.http)
    sec = re.search(r"-security-([0-9]+)", fix)
    if sec:
        found = []
        for n in range(1, 10):
            tag = fix[:sec.start(1)] + "%02d" % n + fix[sec.end(1):]
            kind = lookup(ref[0], ref[1], tag)[0]
            if kind == "ok":
                found.append(tag)
            elif kind != "local_build":  # 요청 제한 같은 불완전한 결과로 낮은 판을 고르지 않는다.
                return "failed", "레지스트리 조회가 완전하지 않아 보안판 번호를 정하지 못했습니다(%s)" % kind
        if not found:
            return "failed", "레지스트리에 %s 보안판이 없습니다" % fix
        new_tag = found[-1]
    else:
        if lookup(ref[0], ref[1], fix)[0] != "ok":
            return "failed", "레지스트리에서 %s 태그를 확인하지 못했습니다" % fix
        new_tag = fix
    new_image = "%s:%s" % (repo_name, new_tag)
    new_ref = parse_image_ref(new_image)
    if not IMAGE_RE.match(new_image) or new_ref is None or new_ref[3] or not (_tag_rank(new_tag) > _tag_rank(cur_tag)):
        return "failed", "새 태그가 현재 버전보다 높지 않아 바꾸지 않았습니다"
    note("새 이미지: %s" % new_image)
    if nxt:
        note("다른 갈래로 바꿉니다")

    def read_file(path: str, stage: str):
        name = "secdash-compose-%s-%s" % (job["id"], stage)
        try:
            argv = [DOCKER_BIN, "run", "--rm", "--name", name] + bind_mount(os.path.dirname(path)) \
                + ["--entrypoint", "cat", cli, path]
        except ValueError:
            return None
        rc, out, _err = env.local_bytes(argv, 60, None)
        if rc == 124:
            env.local([DOCKER_BIN, "rm", "-f", name], 60)
        return out if rc == 0 else None

    def write_file(path: str, stage: str, expected_sha: str, data: bytes) -> str:
        """sha가 맞을 때만 쓴다. ok와 changed(sha 불일치, rc 3)와 failed와 timeout(끊음 확인)과 unconfirmed를 돌려준다."""
        name = "secdash-compose-%s-%s" % (job["id"], stage)
        try:
            argv = [DOCKER_BIN, "run", "-i", "--rm", "--name", name] + bind_mount(os.path.dirname(path), False) \
                + ["--entrypoint", "sh", cli, "-c", RETAG_WRITE_SCRIPT, "sh", path, expected_sha]
        except ValueError:
            return "failed"
        rc, _out, _err = env.local_bytes(argv, 60, data)
        if rc == 124:
            rc2, _o = env.local([DOCKER_BIN, "rm", "-f", name], 60)
            return "timeout" if rc2 == 0 else "unconfirmed"
        return "ok" if rc == 0 else ("changed" if rc == 3 else "failed")

    # compose 파일을 읽어 image 줄이 정확히 하나인지 본다.
    line_re = re.compile(r"""^(\s*image:\s*)(["']?)%s\2(\s*(#.*)?)$""" % re.escape(image))
    hits: list = []
    texts: dict = {}
    for f in files:
        data = read_file(f, "read")
        if data is None:
            return "failed", "compose 파일을 읽지 못했습니다"
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return "failed", "화면에서 바꿀 수 없는 compose 파일 형식입니다"
        if "\r" in text:
            return "failed", "화면에서 바꿀 수 없는 compose 파일 형식입니다"
        texts[f] = (data, text)
        hits += [(f, i) for i, ln in enumerate(text.split("\n")) if line_re.match(ln)]
    if len(hits) != 1:
        return "failed", "compose 파일에서 image 줄을 하나로 정하지 못했습니다(%d줄)" % len(hits)
    target_file, idx = hits[0]
    orig, orig_text = texts[target_file]
    lines = orig_text.split("\n")
    m = line_re.match(lines[idx])
    lines[idx] = m.group(1) + m.group(2) + new_image + m.group(2) + m.group(3)
    new_bytes = "\n".join(lines).encode("utf-8")
    orig_sha, new_sha = hashlib.sha256(orig).hexdigest(), hashlib.sha256(new_bytes).hexdigest()
    fname = os.path.basename(target_file)

    def read_config(stage: str):
        ok, out = compose(["config", "--format", "json"], 120, stage)  # .env 값이 풀려 있으므로 출력은 어디에도 남기지 않는다.
        if not ok:
            return None
        try:
            cfg = json.loads(out)
        except ValueError:
            return None
        return cfg if isinstance(cfg, dict) and isinstance((cfg.get("services") or {}).get(service), dict) else None
    cfg_before = read_config("config0")
    if cfg_before is None or cfg_before["services"][service].get("image") != image:
        return "failed", "compose 설정을 확인하지 못해 시작하지 않았습니다"
    before = measure_domains(env, assets, node_id)

    _step(note, "pull", "새 이미지를 받는 중")
    ok, out = plain(["pull", new_image], 900)
    if not ok:
        return "failed", "새 이미지를 받지 못했습니다. 아무것도 바꾸지 않았습니다"
    ok, out = plain(["image", "inspect", "--format", "{{.Id}}", new_image])
    new_id = out.strip() if ok else ""
    if not IMAGE_ID_RE.match(new_id):
        return "failed", "받은 이미지의 id를 읽지 못했습니다"
    note("새 이미지 %s를 받았습니다" % short_id(new_id))
    _step(note, "backup", "롤백 태그를 붙이는 중")
    stamp = datetime.fromtimestamp(env.now(), tz=timezone.utc).strftime("%Y%m%d%H%M")
    ok, out = plain(["tag", old_id, "%s:secdash-rollback-%s" % (repo_name, stamp)])
    if not ok:
        return "failed", "롤백용 태그를 만들지 못해 시작하지 않았습니다"
    ok, out = plain(["images", "--format", "{{.Tag}}", repo_name])
    tags = sorted(t for t in out.split() if ROLLBACK_TAG_RE.match(t)) if ok else []
    for t in tags[:-2]:
        plain(["rmi", "%s:%s" % (repo_name, t)])
    note("롤백 태그를 붙였습니다(%s)" % short_id(old_id))

    _step(note, "edit", "compose 파일의 태그를 바꾸는 중")
    bak_path = RETAG_BACKUP_DIR / ("%s-%s" % (job["id"], fname))
    update_job(state_dir, job["id"], env.now(), backup=_tilde(bak_path))
    try:
        _write_retag_backup(job["id"], fname, orig)
    except OSError:
        return "failed", "백업을 쓰지 못해 compose 파일을 바꾸지 않았습니다"
    note("원본을 백업했습니다: %s" % _tilde(bak_path))
    where = "백업: %s" % bak_path.name

    restored = "compose 파일을 원래대로 복원했습니다"

    def restore(expected_sha: str) -> str:
        """sha가 expected_sha인 파일을 원본으로 되돌린다. 문구 조각을 돌려준다."""
        res = write_file(target_file, "restore", expected_sha, orig)
        if res == "timeout":
            # 쓰던 프로세스는 끊었으니 파일을 다시 읽어 원본이면 끝이고 아니면 지금 sha로 한 번 더 되돌린다.
            cur = read_file(target_file, "recheck")
            if cur == orig:
                res = "ok"
            elif cur is not None:
                res = write_file(target_file, "restore", hashlib.sha256(cur).hexdigest(), orig)
        if res == "ok":
            flags["file_back"] = True
            note("compose 파일을 원본으로 복원했습니다")
            return restored
        note("복원하지 못했습니다(%s). 전체 백업 경로: %s" % (res, _tilde(bak_path)))
        if res == "changed":
            return "복원 중 파일이 다른 내용으로 바뀐 것을 발견해 복원하지 않았습니다. " + where
        return "compose 파일을 복원하지 못했습니다. " + where

    def reconcile_text() -> str:
        """쓰기 결과가 불확실할 때(B8) 파일을 다시 읽어 원본이면 그대로 두고 아니면 지금 sha를 기대값으로 복원한다."""
        cur = read_file(target_file, "recheck")
        if cur is None:
            return "파일 상태를 확인하지 못했습니다. " + where
        if cur == orig:
            return "파일은 원본 그대로입니다"
        return restore(hashlib.sha256(cur).hexdigest())

    def reconcile(reason: str) -> tuple:
        return "failed", "%s. %s" % (reason, reconcile_text())

    def fit(head: str, middle: str, tail: str) -> str:
        """결과 문구가 LOG_WIDTH에서 잘려도 뒤쪽(백업 이름)이 남도록 가운데 사유를 줄인다."""
        room = LOG_WIDTH - len(head) - len(tail)
        return head + (middle if len(middle) <= room else middle[:max(room - 1, 0)] + "…") + tail

    def container_back(reason: str) -> bool:
        """파일이 이미 원본일 때 컨테이너를 이전 이미지로 되돌린다. 되돌리고 확인까지 마치면 True다."""
        _step(note, "rollback", "이전 이미지로 되돌리는 중")
        note("롤백합니다: " + reason)
        flags["container_back"] = True
        okt, _o = plain(["tag", old_id, image])
        okc = False
        if okt:
            okc, _o = compose(["up", "-d", "--no-deps", "--pull", "never", "--force-recreate", service], 300, "rollback")
        if okt and okc:
            okh, info, img = wait_container(env, plain, project, service, pcb)
            if okh and img == old_id:
                _done_step(note)
                return True
            note("롤백 뒤 확인 실패: " + info)
        _fail_step(note)
        return False

    def rollback(reason: str) -> tuple:
        _fail_step(note)
        _step(note, "rollback", "이전 이미지로 되돌리는 중")
        r = restore(new_sha)
        if r != restored:
            _fail_step(note)
            return "failed", fit("갱신 실패, 컨테이너는 롤백하지 않음: ", reason, ". " + r)
        if container_back(reason):
            return "failed", fit("갱신 실패, 롤백함: ", reason, NEXT_ROLLBACK_WARN if nxt else "")
        return "failed", fit("갱신 실패, 롤백도 실패: ", reason, "")

    flags = {"file_back": False, "container_back": False}  # 파일을 원본으로 되돌렸는가, 컨테이너 롤백을 시작했는가.
    written = False   # 쓴 내용을 다시 읽어 확인했는가. 이 뒤의 예외는 우리가 쓴 내용 기준으로 복원한다.
    up_tried = False  # up을 시작했는가. 했다면 파일을 복원한 뒤 컨테이너도 되돌린다.
    try:
        update_job(state_dir, job["id"], env.now(), edited=True)
        res = write_file(target_file, "edit", orig_sha, new_bytes)
        if res == "changed":
            return "failed", "compose 파일이 그 사이 바뀌어 아무것도 바꾸지 않았습니다"
        if res == "unconfirmed":
            return "failed", "파일 쓰기가 시간 초과됐고 중단을 확인하지 못해 더 변경하지 않았습니다. 직접 확인이 필요합니다. " + where
        if res != "ok":
            return reconcile("compose 파일 쓰기에 실패했습니다" + ("(시간 초과)" if res == "timeout" else ""))
        if read_file(target_file, "verify-write") != new_bytes:
            return reconcile("쓴 내용이 읽은 내용과 다릅니다")
        written = True
        cfg_after = read_config("config1")
        expect = json.loads(json.dumps(cfg_before))
        expect["services"][service]["image"] = new_image
        if cfg_after != expect:
            return "failed", "compose 설정 확인이 어긋나 바꾸지 않았습니다. " + restore(new_sha)
        _step(note, "up", "컨테이너를 다시 띄우는 중")
        up_tried = True
        ok, out = compose(["up", "-d", "--no-deps", "--pull", "never", service], 300, "up")
        if not ok:
            if out == "TIMEOUT:unconfirmed":
                return "failed", "컨테이너 재생성이 시간 초과됐고 중단을 확인하지 못해 파일도 컨테이너도 건드리지 않았습니다. 직접 확인이 필요합니다. " + where
            return rollback("컨테이너 재생성이 시간 초과됐습니다" if out.startswith("TIMEOUT:") else "컨테이너를 다시 만들지 못했습니다")
        _step(note, "verify", "컨테이너 상태를 확인하는 중")
        okh, info, img = wait_container(env, plain, project, service, pcb)
        if not okh:
            return rollback(info)
        if img != new_id:
            return rollback("새 컨테이너의 이미지가 받은 이미지와 다릅니다")
        bad = failed_domains(env, before, pcb)
        if bad:
            return rollback("도메인 응답이 나빠졌습니다: " + ", ".join(bad[:5]))
    except Exception as exc:
        # 예외를 다시 올리지 않고 실패로 돌려준다. 원문은 note에만 남기고 결과 문구에는 예외 형 이름만 쓴다.
        kind = type(exc).__name__[:40]
        try:
            note("예외로 끝났습니다: %s: %s" % (kind, str(exc)[:80]))
        except Exception:
            pass
        head = "예외로 끝났습니다(%s). " % kind
        try:
            if flags["file_back"]:
                # 롤백 도중의 예외다. 파일은 이미 원본이므로 다시 복원하지 않고 컨테이너 롤백도 한 번 더 하지 않는다.
                frag = restored + (". 컨테이너 롤백 중 예외가 나서 컨테이너 상태는 직접 확인이 필요합니다"
                                   if flags["container_back"] else "")
            elif not written:
                frag = reconcile_text()
            else:
                frag = restore(new_sha)
                if up_tried and frag == restored:
                    _fail_step(note)
                    try:
                        back = container_back("예외로 끝났습니다(%s)" % kind)
                    except Exception:
                        back = False
                    frag += ". " + ("컨테이너를 이전 이미지로 롤백했습니다" + (NEXT_ROLLBACK_WARN if nxt else "")
                                    if back else "컨테이너 롤백은 실패했습니다")
        except Exception:
            frag = "파일 상태를 확인하지 못했습니다"
        return "failed", fit(head, frag, "" if where in frag else ". " + where)
    ro = "으로" if new_tag[-1:] in "036" else "로"  # 숫자 0, 3, 6은 받침이 ㄹ이 아니어서 '으로'를 쓴다.
    msg = "%s 태그를 %s에서 %s%s 바꾸고 갱신했습니다. %s의 %s이 바뀌었습니다." % (service, cur_tag, new_tag, ro, project, fname)
    if sec:
        msg += " 보안판 번호는 확인하지 않았습니다."
    note("바뀐 파일: %s" % target_file)
    return "done", msg + " Git 저장소라면 커밋하세요."


# ---- 컨테이너 중지와 다시 시작
# 취약한 컨테이너를 compose 파일은 건드리지 않고 멈춘다. 멈춘 사실은 container-stops.json에 남기고 화면에서 다시 시작할 수 있다.
# 두 동작 모두 관리 호스트의 컨테이너만 다루고 Docker 명령은 env.local과 DOCKER_BIN으로 실행한다.

STOP_INSPECT_FORMAT = ("{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|"
                       "{{index .Config.Labels \"com.docker.compose.project\"}}|"
                       "{{index .Config.Labels \"com.docker.compose.service\"}}|{{.HostConfig.RestartPolicy.Name}}")
START_INSPECT_FORMAT = ("{{.State.Status}}|{{index .Config.Labels \"com.docker.compose.project\"}}|"
                        "{{index .Config.Labels \"com.docker.compose.service\"}}")
STOP_TIMEOUT = 30
RESTART_ALWAYS_NOTE = "Docker를 다시 시작하면 이 컨테이너가 다시 뜹니다"


def _local_plain(env: Env):
    """관리 호스트에서 docker를 실행하는 plain(args, timeout)이다. 결과는 (성공 여부, 출력)이다."""
    def plain(args: list, timeout: int = 120) -> tuple:
        rc, out = env.local([DOCKER_BIN] + list(args), timeout)
        return rc == 0, out
    return plain


def _stop_job_check(job: dict) -> tuple:
    """두 동작이 같이 쓰는 요청 검사다. (실패 결과, None)이나 (None, (node, project, service, cve))를 돌려준다."""
    node_id, project, service, cve = job["target"], job["project"], job["service"], job.get("cve") or ""
    if node_id != SETTINGS["local_node"]:
        return ("failed", "컨테이너 중지와 시작은 관리 호스트의 컨테이너만 할 수 있습니다"), None
    if not (NAME_RE.fullmatch(project) and NAME_RE.fullmatch(service)):
        return ("failed", "project나 service 형식이 올바르지 않습니다"), None
    if not CVE_RE.fullmatch(cve):
        return ("failed", "CVE 번호 형식이 올바르지 않습니다"), None
    if not REQUEST_RE.fullmatch(str(job.get("id"))):
        return ("failed", "작업 번호 형식이 올바르지 않습니다"), None
    return None, (node_id, project, service, cve)


def _kev_stop_rows(kev: dict, node_id: str, project: str, service: str, cve: str) -> tuple:
    """kev.json에서 그 node의 project와 service 행을 찾는다. (요청 CVE의 행 목록, 그 서비스가 vulnerable인 CVE 목록)이다."""
    rows: list = []
    vulnerable: set = set()
    for it in kev.get("items") if isinstance(kev.get("items"), list) else []:
        if not (isinstance(it, dict) and isinstance(it.get("cve"), str) and isinstance(it.get("verdicts"), dict)):
            continue
        v = it["verdicts"].get(node_id)
        for ct in (v.get("containers") if isinstance(v, dict) and isinstance(v.get("containers"), list) else []):
            if isinstance(ct, dict) and ct.get("project") == project and ct.get("service") == service:
                if it["cve"] == cve:
                    rows.append(ct)
                if ct.get("state") == "vulnerable" and CVE_RE.fullmatch(it["cve"]):
                    vulnerable.add(it["cve"])
    return rows, vulnerable


def act_container_stop(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    """취약한 컨테이너 하나를 멈추고 중지 기록을 남긴다(설계 G2, G6, G8, G9)."""
    _step(note, "prepare", "컨테이너 조회와 중지 조건을 확인하는 중")
    fail, ids = _stop_job_check(job)
    if fail:
        return fail
    node_id, project, service, cve = ids
    protect = SETTINGS["stop_protect"]
    if protect is None:
        return "failed", "컨테이너 중지 기능이 꺼져 있습니다(설정 stop_protect가 null)"
    if project in protect:
        return "failed", "보호 대상 project라 중지하지 않습니다"
    plain = _local_plain(env)
    ok, out = plain(["ps", "-q", "--filter", "label=com.docker.compose.project=" + project,
                     "--filter", "label=com.docker.compose.service=" + service], 60)
    if not ok:
        return "failed", "실행 중인 컨테이너를 조회하지 못했습니다"
    cids = out.split()
    if not cids:
        return "failed", "해당 서비스의 실행 중인 컨테이너를 찾지 못했습니다"
    if len(cids) > 1 or not re.fullmatch(r"[0-9a-f]{12,64}", cids[0]):
        return "failed", "같은 서비스의 컨테이너가 여러 개라 중지하지 않습니다"
    ok, out = plain(["inspect", "--format", STOP_INSPECT_FORMAT, cids[0]], 60)
    parts = out.strip().split("|") if ok else []
    if len(parts) != 7:
        return "failed", "컨테이너 정보를 읽지 못했습니다"
    cid, name, image, status, lp, ls, restart = parts
    name = name.lstrip("/")
    if not (STOP_ID_RE.fullmatch(cid) and CONTAINER_RE.fullmatch(name) and IMAGE_RE.fullmatch(image)
            and STOP_RESTART_RE.fullmatch(restart)):
        return "failed", "컨테이너 정보의 형식이 올바르지 않습니다"
    if (lp, ls) != (project, service) or status != "running":
        return "failed", "조회한 컨테이너가 요청한 서비스의 실행 중인 컨테이너와 다릅니다"
    key = stop_key(node_id, project, service)
    # 판정 확인과 pending 기록을 한 번의 잠금 안에서 한다. 판정이 바뀐 뒤 멈추지 않게 하고 기록을 쓴 뒤 멈추게 하려는 것이다.
    with state_lock(state_dir):
        rows, vulnerable = _kev_stop_rows(read_json(state_dir / "kev.json"), node_id, project, service, cve)
        if len(rows) > 1:
            return "failed", "판정 행이 여럿이라 중지하지 않습니다"
        entry = rows[0] if rows else None
        if not (isinstance(entry, dict) and entry.get("state") == "vulnerable" and entry.get("stoppable") is True):
            return "failed", "지금 판정으로는 중지할 수 있는 컨테이너가 아닙니다"
        if entry.get("image") != image:
            return "failed", "판정을 낸 뒤 컨테이너의 이미지가 바뀌어 중지하지 않았습니다"
        cves = sorted(vulnerable | {cve})
        if len(cves) > STOP_CVES_MAX:  # 요청한 CVE는 반드시 넣는다.
            cves = sorted([cve] + [c for c in cves if c != cve][:STOP_CVES_MAX - 1])
        stops = load_stops(state_dir)
        stale = key in stops  # 컨테이너가 떠 있으므로 그 기록은 이미 맞지 않아 덮어쓴다.
        stops[key] = {"name": name, "image": image, "id": cid, "cves": cves, "at": int(env.now()), "email": job.get("email") or "",
                      "restart": restart, "job": job["id"], "pending": True}
        save_stops(state_dir, stops)
    if stale:  # note는 상태 파일 잠금을 잡으므로 잠금 밖에서 부른다.
        note("실행 중인 컨테이너에 낡은 중지 기록이 있어 덮어썼습니다")
    _step(note, "stop", "컨테이너를 멈추는 중(최대 %d초 기다림)" % STOP_TIMEOUT)
    ok, out = plain(["stop", "-t", str(STOP_TIMEOUT), name], STOP_TIMEOUT + 60)
    if not ok:
        with state_lock(state_dir):  # 멈추지 못했으면 이 작업이 쓴 기록만 골라 지운다.
            stops = load_stops(state_dir)
            if stops.get(key, {}).get("job") == job["id"]:
                del stops[key]
                save_stops(state_dir, stops)
        return "failed", "컨테이너를 멈추지 못했습니다: " + clean_line(out.strip())[:100]
    _step(note, "verify", "컨테이너 상태를 확인하는 중")
    ok, out = plain(["inspect", "--format", "{{.State.Status}}", cid], 60)
    actual = out.strip() if ok else ""
    if actual != "exited":
        # 자동으로 다시 시작하지 않는다. 기록은 pending으로 남겨 두고 다음 컨테이너 조회가 맞춘다.
        return "failed", "중지 명령은 끝났지만 컨테이너 상태가 exited가 아닙니다(상태 %s). 자동으로 시작하지 않았습니다" % (
            clean_line(actual)[:20] or "알 수 없음")
    with state_lock(state_dir):
        stops = load_stops(state_dir)
        rec = stops.get(key)
        if not (isinstance(rec, dict) and rec.get("job") == job["id"]):
            rec = {"name": name, "image": image, "id": cid, "cves": cves, "email": job.get("email") or "",
                   "restart": restart, "job": job["id"]}
        rec.pop("pending", None)
        rec["at"] = int(env.now())  # 확정한 시각이다. 맞춰 보기가 조회 시작 시각과 견준다.
        stops[key] = rec
        save_stops(state_dir, stops)
    msg = "%s/%s 컨테이너(%s)를 멈췄습니다" % (project, service, name)
    if restart == "always":
        msg += ". " + RESTART_ALWAYS_NOTE
    return "done", msg


def act_container_start(env: Env, state_dir: Path, assets: dict, job: dict, note) -> tuple:
    """중지 기록이 있는 컨테이너를 다시 시작하고 확인되면 기록을 지운다(설계 G2, G6, G8, G9)."""
    _step(note, "prepare", "중지 기록과 컨테이너 상태를 확인하는 중")
    fail, ids = _stop_job_check(job)
    if fail:
        return fail
    node_id, project, service, cve = ids
    key = stop_key(node_id, project, service)
    with state_lock(state_dir):
        rec = load_stops(state_dir).get(key)
    if rec is None:
        return "failed", "중지 기록이 없어 시작하지 않았습니다"
    if cve not in rec["cves"]:
        return "failed", "이 CVE로 멈춘 기록이 아니라 시작하지 않았습니다"
    plain = _local_plain(env)

    def drop_record() -> None:
        with state_lock(state_dir):
            stops = load_stops(state_dir)
            if key in stops:
                del stops[key]
                save_stops(state_dir, stops)
    ok, out = plain(["inspect", "--format", START_INSPECT_FORMAT, rec["id"]], 60)
    if not ok:
        if "no such object" in out.lower():
            drop_record()
            return "failed", "기록한 컨테이너가 없어(No such object) 중지 기록을 지웠습니다"
        return "failed", "컨테이너를 조회하지 못해 시작하지 않았습니다. 중지 기록은 그대로 둡니다"
    parts = out.strip().split("|")
    if len(parts) != 3:
        return "failed", "컨테이너 정보를 읽지 못해 시작하지 않았습니다. 중지 기록은 그대로 둡니다"
    status, lp, ls = parts
    if (lp, ls) != (project, service):
        drop_record()
        return "failed", "기록한 컨테이너의 서비스가 달라져(%s/%s) 중지 기록을 지웠습니다" % (clean_line(lp)[:30], clean_line(ls)[:30])
    if status != "exited":
        drop_record()
        return "failed", "컨테이너 상태가 exited가 아니라(상태 %s) 중지 기록을 지웠습니다" % (clean_line(status)[:20] or "알 수 없음")
    _step(note, "start", "컨테이너를 시작하는 중")
    ok, out = plain(["start", rec["id"]], 60)
    if not ok:
        return "failed", "컨테이너를 시작하지 못했습니다: %s. 중지 기록은 그대로 둡니다" % clean_line(out.strip())[:100]
    _step(note, "verify", "컨테이너 상태를 확인하는 중")

    def pcb(text: str, pct=None) -> None:
        _detail(note, text, pct)
    okh, info, _img = wait_container(env, plain, project, service, pcb)
    if not okh:
        return "failed", "시작했지만 상태 확인에 실패했습니다(%s). 다음 컨테이너 조회에서 떠 있으면 중지 기록을 지웁니다" % clean_line(info)[:80]
    drop_record()
    return "done", "%s/%s 컨테이너를 다시 시작했습니다" % (project, service)


EXECUTORS = {
    "rescan": act_rescan, "os_security": act_packages, "os_all": act_packages,
    "reboot": act_reboot, "image_update": act_image_update, "image_retag": act_image_retag,
    "container_stop": act_container_stop, "container_start": act_container_start,
}


# ---- 큐 실행

def job_label(job: dict) -> str:
    base = LABELS.get(job.get("action"), "알 수 없는 작업")
    if job.get("action") in DOCKER_ACTIONS:
        return "%s %s/%s" % (base, job.get("project"), job.get("service"))
    return base


def estimate_seconds(state_dir: Path, job: dict) -> int:
    a = job.get("action")
    if a in ("os_security", "os_all"):
        node = (read_json(state_dir / "patch.json").get("nodes") or {}).get(job.get("target")) or {}
        return PATCH_TIMEOUT_DNF if node.get("os") == "dnf" else PATCH_TIMEOUT
    return {"rescan": 1800, "reboot": 900, "image_retag": 1800, "container_stop": 300, "container_start": 600}.get(a, 1500)


def refresh_after(env: Env, state_dir: Path, assets: dict, job: dict, note) -> None:
    """작업이 끝난 장비만 다시 조회한다. 전체 조회(rescan)는 작업 안에서 이미 했다."""
    a = job["action"]
    if a in OS_ACTIONS:
        node = find_ssh_node(assets, job["target"])
        if node is not None:
            rescan_node(state_dir, node, env.runner, env.alias_of, env.now)
    elif a in DOCKER_ACTIONS:  # 중지와 시작도 컨테이너 조회와 판정을 다시 계산한다.
        rescan_images_node(state_dir, job["target"], assets, env.images_runner, env.alias_of, env.http, env.now)
        try:  # 갱신한 컨테이너의 버전으로 KEV 판정을 다시 계산한다. 실패해도 조회 결과에는 영향이 없다.
            refresh_verdicts(state_dir, assets.get("software") or [], env.nvd_http, env.now, env.sleep)
        except Exception as exc:
            print("[verdict] 컨테이너 판정을 다시 계산하지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)


def run_job(env: Env, state_dir: Path, assets: dict, job: dict) -> None:
    note = Progress(env, state_dir, job)
    update_job(state_dir, job["id"], env.now(), status="running", started=int(env.now()), **note.snapshot())
    note.last_write = env.now()
    who = " (요청: %s)" % job["email"] if job.get("email") else ""
    tell(env, "[보안 대시보드] 작업을 시작합니다: %s %s%s" % (job_label(job), job["target"] if job["action"] != "rescan" else "", who))
    try:
        status, result = EXECUTORS[job["action"]](env, state_dir, assets, job, note)
    except Exception as exc:
        status, result = "failed", "%s: %s" % (type(exc).__name__, str(exc)[:200])
    note.settle(status)
    try:
        if job["action"] != "rescan":
            note.step("rescan", "변경된 서버만 다시 조회하는 중")
        refresh_after(env, state_dir, assets, job, note)
        note.done_step()
    except Exception as exc:
        note.fail_step()
        note("작업 뒤 다시 조회하지 못했습니다: %s" % type(exc).__name__)
    result = clean_line(result)
    final = note.snapshot()
    final["step_detail"], final["progress"] = None, None
    update_job(state_dir, job["id"], env.now(), status=status, finished=int(env.now()), result=result, **final)
    tell(env, "[보안 대시보드] 작업 %s: %s %s. %s" % (
        STATUS_WORDS.get(status, status), job_label(job), job["target"] if job["action"] != "rescan" else "", result))
    print("[jobs] %s %s %s: %s %s" % (job["id"], job["action"], job["target"], status, result), flush=True)


def cmd_jobs(state_dir: Path = STATE_DIR, assets: dict | None = None, env: Env | None = None) -> int:
    env = env or Env()
    assets = assets if assets is not None else load_assets()
    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        for line in ingest_requests(state_dir, assets, env.now(), env.new_id):
            print("[jobs] " + line, flush=True)
    except TimeoutError as exc:
        print("[jobs] 요청을 받지 못했습니다: %s" % exc, file=sys.stderr, flush=True)
        return 1
    try:  # 화면의 서버 연동 점검 요청을 하나 실행한다. 실패해도 작업 처리는 계속한다.
        for line in run_setup_queue(state_dir, assets, env):
            print(line, flush=True)
    except Exception as exc:
        print("[setup] 점검을 처리하지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
    try:  # 실행 잠금과 무관하게 켜져 있을 시간의 장비 버전을 읽는다. 실패해도 작업 처리는 계속한다.
        probe_versions(state_dir, assets, env.version_runner, env.now, respect_interval=True,
                       after_change=lambda: refresh_verdicts(state_dir, assets.get("software") or [], env.nvd_http,
                                                             env.now, env.sleep))
    except Exception as exc:
        print("[version] 버전을 읽지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
    with open(state_dir / ".actions.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0  # 다른 작업이 돌고 있다. 다음 분에 다시 본다.
        try:
            return _jobs_locked(state_dir, assets, env)
        except TimeoutError as exc:
            print("[jobs] 상태 파일을 쓰지 못했습니다: %s" % exc, file=sys.stderr, flush=True)
            return 1


def _jobs_locked(state_dir: Path, assets: dict, env: Env) -> int:
    # 실행 잠금을 얻었으니 running으로 남은 작업은 프로세스가 죽은 것이다(관리 호스트 재부팅 등).
    with state_lock(state_dir):
        jobs = load_jobs(state_dir)
        dead = [j for j in jobs if j.get("status") == "running"]
        for j in dead:
            j["status"], j["finished"] = "interrupted", int(env.now())
            for st in j.get("steps") or []:
                if isinstance(st, dict) and st.get("state") == "active":
                    st["state"] = "failed"
            j["step_detail"], j["progress"] = None, None
            j["result"] = "프로세스가 중단돼 결과를 알 수 없습니다. 원격 작업은 끝까지 실행됐을 수 있습니다"
            if j.get("action") == "image_retag" and j.get("edited"):
                j["result"] += ". compose 파일이 바뀌었을 수 있음, 백업: %s" % (j.get("backup") or "알 수 없음")
            if j.get("action") == "container_stop":
                j["result"] += ". 컨테이너가 이미 멈췄을 수 있고 중지 기록은 다음 컨테이너 조회에서 맞춥니다"
            if j.get("action") == "container_start":
                j["result"] += ". 컨테이너가 이미 시작됐을 수 있으니 상태를 확인하세요"
        if dead:
            save_jobs(state_dir, jobs, env.now())
    for j in dead:
        tell(env, "[보안 대시보드] 작업이 중단돼 결과를 알 수 없습니다: %s %s" % (job_label(j), j.get("target", "")))
        print("[jobs] %s 중단된 작업으로 표시했습니다" % j.get("id"), flush=True)
    sync_meta(state_dir, env.now())
    if (state_dir / "patch-paused").exists():
        return 0
    started = env.now()
    skipped: set = set()
    ran = False
    while True:
        queued = [j for j in reversed(load_jobs(state_dir)) if j.get("status") == "queued" and j.get("id") not in skipped]
        if not queued:
            return 0
        job = queued[0]
        t = env.now()
        if t - (job.get("created") or 0) > JOB_TTL:
            update_job(state_dir, job["id"], t, status="rejected", finished=int(t), result=REASONS["expired"])
            print("[jobs] %s 만료돼 거절했습니다" % job["id"], flush=True)
            continue
        if job.get("action") not in ACTIONS:
            update_job(state_dir, job["id"], t, status="rejected", finished=int(t), result=REASONS["action"])
            continue
        local = SETTINGS["local_node"]
        if job["action"] in DOCKER_ACTIONS and local and job["target"] == local and not env.docker_ready():
            skipped.add(job["id"])  # 관리 호스트 Docker가 아직 안 떴다. 큐에 남기고 다음 분에 다시 본다.
            continue
        if ran and (t - started) + estimate_seconds(state_dir, job) > JOBS_BUDGET:
            return 0
        ran = True
        run_job(env, state_dir, assets, job)


# ---------------------------------------------------------------- setup(서버 연동 점검)
# 새 서버를 붙일 때 사람이 할 일을 점검하고 안내한다. 서버와 로컬 설정 파일에는 아무것도 쓰지 않는다.
# 외부 호출(ssh와 ssh-keygen)은 runner 하나로 모으고 나머지는 순수 함수로 둔다.

SETUP_TIMEOUT = 60
SETUP_PROBE_TIMEOUT = 30
SETUP_KEYGEN_TIMEOUT = 10
SETUP_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
SETUP_USER_RE = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")
SETUP_IPV4_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
SETUP_DNS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}(\.[A-Za-z0-9][A-Za-z0-9-]{0,62})*")
SETUP_KEY_PATH_RE = re.compile(r"[A-Za-z0-9_./+-]+")
SETUP_REMOTE_USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
SETUP_PUBKEY_RE = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/=]+( .*)?")
SETUP_TITLE_MAX = 40
SETUP_SERVER_CHECKS = ("connect", "user", "key_passphrase", "sudo", "systemd_run", "pkg", "docker", "scan", "alias")
SETUP_PROBE_CHECKS = ("key_file", "connect", "version")
SETUP_LABELS = {
    "connect": "SSH 접속", "user": "접속 계정", "key_passphrase": "키 암호", "sudo": "암호 없는 sudo",
    "systemd_run": "systemd-run", "pkg": "패키지 관리자", "docker": "Docker", "scan": "patchd 조회",
    "alias": "접속 별칭", "key_file": "읽기 전용 키", "version": "장비 버전",
}
SETUP_MARKS = {"pass": "✓", "fail": "✗", "skip": "-", "na": "-"}
WEB_SSH_OPTS = ["-o", "AddressFamily=inet", "-o", "StrictHostKeyChecking=yes"]
SUDOERS_FILE = "/etc/sudoers.d/secdash-patch"
PROBE_FORCED_COMMAND = ('command="cat /etc.defaults/VERSION",no-port-forwarding,no-X11-forwarding,'
                        'no-agent-forwarding,no-pty')

# 서버에서 실행하는 고정 본문이다. 읽기 전용 명령만 있고 서버에 파일을 남기지 않는다.
# 원격에서 온 글은 화면에 그대로 내지 않으므로 구역마다 정해진 값만 출력한다(os-release와 계정과 arch는 예외이고 소독해서 쓴다).
SETUP_MARKER = "@@SETUP"
SETUP_SCRIPT = r"""
echo "@@SETUP"
export LC_ALL=C
echo "@@BEGIN osrel"; grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' /etc/os-release 2>/dev/null
echo "@@BEGIN arch"; uname -m
echo "@@BEGIN user"; id -un
echo "@@BEGIN sudo"
if ! command -v sudo >/dev/null 2>&1; then echo missing
elif out=$(sudo -n true 2>&1); then echo ok
else case "$out" in
  *"password is required"*) echo password ;;
  *"must have a tty"*|*"requiretty"*) echo tty ;;
  *"not in the sudoers"*|*"not allowed"*) echo notsudoer ;;
  *) echo other ;;
esac; fi
echo "@@BEGIN systemd_run"; if command -v systemd-run >/dev/null 2>&1; then echo yes; else echo no; fi
echo "@@BEGIN pkg"; if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; else echo none; fi
echo "@@BEGIN docker"
if command -v docker >/dev/null 2>&1; then
  if n=$(sudo -n docker ps -q 2>/dev/null); then echo "ok $(printf '%s\n' "$n" | grep -c .)"
  elif sudo -n docker ps -q 2>&1 | grep -q "Cannot connect"; then echo down
  else echo denied; fi
else echo absent; fi
echo "@@END"
"""


class SetupInputError(ValueError):
    """setup 입력 검사에서 거절된 값이다. 메시지에는 사용자가 넣은 글을 되풀이하지 않는다."""


def _clean_text(text, limit: int = 200) -> str:
    """터미널에 내보낼 글에서 출력할 수 없는 문자(제어 문자와 방향 문자 포함)를 모두 지운다."""
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def _clean_osrel(value: str) -> str:
    v = (value or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return re.sub(r"[^A-Za-z0-9 ._()/+-]", "", v)[:40].strip()


def _valid_host(host: str) -> bool:
    if SETUP_IPV4_RE.fullmatch(host):
        # 앞자리 0은 inet_aton이 8진수로 읽을 수 있어 받지 않는다.
        return all(int(p) <= 255 and str(int(p)) == p for p in host.split("."))
    return (len(host) <= 253 and bool(SETUP_DNS_RE.fullmatch(host)) and not host.rsplit(".", 1)[-1].isdigit())


def validate_setup_input(id_: str, ssh: str, key: str | None = None, port=None, title: str | None = None,
                         kind: str = "server", version_probe: str | None = None) -> dict:
    """setup 입력을 SSH를 부르기 전에 검사한다. 어긋나면 SetupInputError를 올린다."""
    if not isinstance(id_, str) or not SETUP_ID_RE.fullmatch(id_):
        raise SetupInputError("--id는 영문 소문자나 숫자로 시작하고 소문자와 숫자와 하이픈만 쓰는 32자 이하여야 합니다")
    user, at, host = (ssh or "").partition("@")
    if not at or not SETUP_USER_RE.fullmatch(user):
        raise SetupInputError("--ssh는 계정@주소 형식이어야 하고 계정은 소문자로 시작하는 32자 이하여야 합니다")
    if not _valid_host(host):
        raise SetupInputError("--ssh의 주소는 올바른 IPv4 주소나 DNS 이름이어야 합니다")
    if kind not in ("server", "cloud"):
        raise SetupInputError("--kind는 server나 cloud여야 합니다")
    if version_probe is not None:
        if version_probe not in PROBE_KINDS:
            raise SetupInputError("--version-probe는 %s 중 하나여야 합니다" % ", ".join(PROBE_KINDS))
        if not PROBE_SSH_RE.fullmatch(ssh) or not SETUP_IPV4_RE.fullmatch(host):
            raise SetupInputError("--version-probe를 쓰면 --ssh의 주소는 IPv4여야 합니다")
        if key is not None:
            raise SetupInputError("--version-probe는 --key와 함께 쓸 수 없습니다(읽기 전용 키는 정해진 경로만 씁니다)")
    key_abs = None
    if key is not None:
        key_abs = os.path.abspath(key)
        if not SETUP_KEY_PATH_RE.fullmatch(key_abs):
            raise SetupInputError("--key 경로에는 영문자와 숫자와 _ . / + - 만 쓸 수 있습니다")
        if not os.path.isfile(key_abs):
            raise SetupInputError("--key 경로에 일반 파일이 없습니다")
        ssh_dir = os.path.realpath(str(Path.home() / ".ssh"))
        if not os.path.realpath(key_abs).startswith(ssh_dir + os.sep):
            raise SetupInputError("--key는 ~/.ssh 폴더 안의 파일이어야 합니다(링크를 따라간 실제 경로 기준)")
    port_num = None
    if port is not None:
        if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
            raise SetupInputError("--port는 1에서 65535 사이의 정수여야 합니다")
        port_num = int(port)
    title_text = id_
    if title:
        if (not title.isprintable() or any(ch in title for ch in '"\\#<>\'`$') or len(title) > SETUP_TITLE_MAX):
            raise SetupInputError("--title은 출력할 수 있는 문자로 40자 이하여야 하고 큰따옴표와 역슬래시와 # < > ' ` $는 쓸 수 없습니다")
        title_text = title
    return {"id": id_, "ssh": ssh, "user": user, "host": host, "key": key_abs, "port": port_num,
            "title": title_text, "kind": kind, "probe": version_probe}


def setup_runner(argv: list, stdin: str | None, timeout: int, env: dict) -> tuple:
    """ssh와 ssh-keygen을 실행한다. 시간 초과는 (None, "", "timeout")이고 실행 실패는 (None, "", "spawn")이다."""
    kwargs = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, env=env, **kwargs)
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except OSError:
        return None, "", "spawn"
    return proc.returncode, proc.stdout, proc.stderr


def setup_env(environ: dict | None = None) -> dict:
    """cron 줄에는 ssh-agent가 없으므로 그 변수를 뺀 환경을 돌려준다."""
    env = dict(os.environ if environ is None else environ)
    for name in ("SSH_AUTH_SOCK", "SSH_AGENT_PID"):
        env.pop(name, None)
    return env


def setup_server_argv(o: dict, alias: str, use_alias: bool = False) -> list:
    """ssh 인자를 patchd의 실제 접속 방식에 맞춰 짠다. --key나 --port가 있으면 직접 붙고 없으면 별칭으로 붙는다.

    use_alias가 참이면 --key와 --port가 있어도 별칭으로 붙는다(별칭 점검용). LogLevel=ERROR는 서버 배너가
    실패 분류를 흉내 내지 못하게 막는다. o에 web이 있으면 IPv4로만 붙고 호스트 키를 엄격히 확인한다.
    """
    argv = ["ssh", *SSH_OPTS, "-o", "LogLevel=ERROR"]
    if o.get("web"):
        argv += WEB_SSH_OPTS
    if (o["key"] or o["port"]) and not use_alias:
        argv += ["-o", "IdentitiesOnly=yes"]
        if o["key"]:
            argv += ["-i", o["key"]]
        if o["port"]:
            argv += ["-p", str(o["port"])]
        argv.append(o["ssh"])
    else:
        argv.append(alias)
    return argv + ["sh -s"]


UNKNOWN_SSH_MESSAGE = "알 수 없는 SSH 오류입니다(종료 코드 %s). ssh -v로 직접 접속해 원인을 확인하세요."


def classify_ssh_error(returncode, stderr: str | None) -> tuple:
    """ssh 실패를 (코드, 한 줄 설명)으로 나눈다. ssh 자신이 낸 줄만 보고 배너와 원격 stderr는 무시한다.

    설명은 모두 고정 문구다. 원격 stderr의 글은 화면에 내지 않는다.
    """
    if returncode is None:
        if stderr == "timeout":
            return "timeout", "연결 시간이 초과됐습니다"
        return "unknown", "명령을 실행하지 못했습니다"
    lines = [l.strip() for l in (stderr or "").splitlines() if l.strip()]
    if returncode != 255:
        return "unknown", UNKNOWN_SSH_MESSAGE % returncode
    own = [l for l in lines if l.startswith(("ssh: ", "@", "Host key verification failed", "Received disconnect from",
                                              "Disconnected from"))
           or re.match(r"^\S+@\S+: Permission denied", l) or l.startswith("Permission denied")]
    if any(l.startswith("Host key verification failed") or (l.startswith("@") and "REMOTE HOST IDENTIFICATION HAS CHANGED" in l)
           for l in own):
        return "hostkey", "서버의 호스트 키를 확인하지 못했습니다"
    if any("Permission denied" in l or "Too many authentication failures" in l for l in own):
        return "key", "공개 키 인증이 거절됐습니다"
    if any("Could not resolve hostname" in l for l in own):
        return "dns", "주소의 이름을 찾지 못했습니다"
    if any("Connection refused" in l for l in own):
        return "refused", "연결이 거절됐습니다"
    if any("timed out" in l or "No route to host" in l or "Network is unreachable" in l for l in own):
        return "timeout", "연결 시간이 초과됐거나 경로가 없습니다"
    return "unknown", UNKNOWN_SSH_MESSAGE % returncode


def classify_setup_failure(returncode, stdout: str | None, stderr: str | None) -> tuple:
    """SETUP_SCRIPT 호출의 실패를 나눈다. 표지가 stdout에 있으면 접속은 된 것이므로 SSH 실패로 분류하지 않는다."""
    if returncode is not None and any(l.strip() == SETUP_MARKER for l in (stdout or "").splitlines()):
        return "remote", "서버에서 점검 스크립트가 실패했습니다(종료 코드 %s)" % returncode
    return classify_ssh_error(returncode, stderr)


def _log_unknown(who: str, code: str, returncode, stderr: str | None) -> None:
    """알 수 없는 실패의 stderr 끝 줄은 로그(stderr)에만 남긴다. stdout은 --json 출력을 위해 비워 둔다."""
    if code == "unknown" and returncode is not None:
        with contextlib.redirect_stdout(sys.stderr):
            log_stderr("setup", who, stderr)


def parse_setup_output(text: str) -> dict:
    """SETUP_SCRIPT의 출력을 해석한다. 원격 글은 정해진 값이거나 소독한 값만 남긴다."""
    sec = split_sections(text)
    osrel: dict = {}
    for line in sec.get("osrel") or []:
        k, _, v = line.partition("=")
        if k in ("ID", "VERSION_ID", "PRETTY_NAME") and k not in osrel:
            osrel[k] = _clean_osrel(v)

    def pick(name: str, allowed: tuple) -> str:
        v = first(sec, name)
        return v if v in allowed else "unknown"

    docker_raw, containers = first(sec, "docker"), None
    m = re.fullmatch(r"ok ([0-9]{1,6})", docker_raw)
    if m:
        docker, containers = "ok", int(m.group(1))
    else:
        docker = docker_raw if docker_raw in ("absent", "denied", "down") else "unknown"
    user = first(sec, "user")
    return {
        "present": "user" in sec and any(l.strip() == SETUP_MARKER for l in (text or "").splitlines()),
        "os_id": osrel.get("ID", ""), "os_version": osrel.get("VERSION_ID", ""), "pretty": osrel.get("PRETTY_NAME", ""),
        "arch": _clean_osrel(first(sec, "arch")),
        "user": user if SETUP_REMOTE_USER_RE.fullmatch(user) else "",
        "sudo": pick("sudo", ("ok", "missing", "password", "tty", "notsudoer", "other")),
        "systemd_run": pick("systemd_run", ("yes", "no")),
        "pkg": pick("pkg", ("apt", "dnf", "none")),
        "docker": docker, "containers": containers,
    }


def _chk(status: str, detail: str = "") -> dict:
    return {"status": status, "detail": detail}


SUDO_DETAILS = {
    "missing": "sudo 명령이 없습니다", "password": "sudo가 암호를 물어봅니다", "tty": "sudo가 터미널(tty)을 요구합니다",
    "notsudoer": "이 계정은 sudo를 쓸 수 없습니다", "other": "sudo -n true가 실패했습니다", "unknown": "알 수 없음",
}


def server_checks(parsed: dict, user: str) -> dict:
    """SETUP_SCRIPT 해석 결과로 user, sudo, systemd_run, pkg, docker 점검을 만든다."""
    checks: dict = {}
    if parsed["user"] == user:
        checks["user"] = _chk("pass", user)
    else:
        checks["user"] = _chk("fail", "서버에서는 %s 계정으로 접속했습니다(요청한 계정은 %s)" % (parsed["user"] or "알 수 없음", user))
    checks["sudo"] = _chk("pass") if parsed["sudo"] == "ok" else _chk("fail", SUDO_DETAILS.get(parsed["sudo"], "알 수 없음"))
    sd = parsed["systemd_run"]
    checks["systemd_run"] = _chk("pass") if sd == "yes" else _chk("fail", "없습니다" if sd == "no" else "알 수 없음")
    pkg = parsed["pkg"]
    if pkg in ("apt", "dnf"):
        extra = ", ".join(p for p in (parsed["pretty"], parsed["arch"]) if p)
        checks["pkg"] = _chk("pass", "%s (%s)" % (pkg, extra) if extra else pkg)
    else:
        checks["pkg"] = _chk("fail", "apt-get과 dnf가 모두 없습니다" if pkg == "none" else "알 수 없음")
    dk = parsed["docker"]
    if dk == "absent":
        checks["docker"] = _chk("na", "없음(해당 없음)")
    elif dk == "ok":
        checks["docker"] = _chk("pass", "컨테이너 %d개" % parsed["containers"])
    elif dk == "denied":
        checks["docker"] = _chk("fail", "sudo -n docker를 쓸 수 없습니다")
    elif dk == "down":
        checks["docker"] = _chk("fail", "Docker 데몬이 응답하지 않습니다")
    else:
        checks["docker"] = _chk("fail", "알 수 없음")
    return checks


def _word(value, mapping: dict) -> str:
    return mapping.get(value, "알 수 없음")


def scan_check(node: dict) -> dict:
    """parse_remote의 결과를 scan 점검으로 바꾼다. 보안 수가 None이면 알 수 없음으로 보인다."""
    if not node.get("scan_ok"):
        return _chk("fail", node.get("error") or "조회에 실패했습니다")
    pend = node.get("pending") or {}
    sec, other = pend.get("security"), pend.get("other")
    detail = "보안 %s, 일반 %s, 자동 업데이트 %s, 재부팅 %s" % (
        "알 수 없음" if sec is None else sec, "알 수 없음" if other is None else other,
        _word(node.get("auto_engine"), {True: "켜짐", False: "꺼짐"}),
        _word(node.get("reboot_required"), {True: "필요함", False: "필요 없음"}))
    return _chk("pass", detail)


def sudoers_snippets(user: str, mode: str, pkg: str) -> tuple:
    """sudoers 줄과 그 줄을 넣는 명령을 만든다. user는 입력 검사를 거친 값이다."""
    lines = ["%s ALL=(root) NOPASSWD: ALL" % user]
    if mode == "tty":
        lines.append("Defaults:%s !requiretty" % user)
    text = "\n".join(lines)
    # 검사(visudo -cf)를 통과한 임시 파일만 옮긴다. 검사에 실패하면 /etc/sudoers.d에는 아무것도 남지 않는다.
    check_and_install = 'visudo -cf "$t" && install -m 440 -o root -g root "$t" %s' % SUDOERS_FILE
    if mode == "missing":
        install = {"apt": "apt-get install -y sudo", "dnf": "dnf install -y sudo"}.get(
            pkg, "(apt-get install -y sudo || dnf install -y sudo)")
        printer = 'printf "%s\\n" ' + " ".join('"%s"' % l for l in lines)
        cmd = "su -c '%s && t=$(mktemp) && %s > \"$t\" && %s; rm -f \"$t\"'" % (install, printer, check_and_install)
    else:
        if len(lines) == 1:
            printer = "echo '%s'" % lines[0]
        else:
            printer = "printf '%s\\n' " + " ".join("'%s'" % l for l in lines)
        cmd = ('t=$(mktemp) && %s > "$t" && sudo visudo -cf "$t" && sudo install -m 440 -o root -g root "$t" %s; rm -f "$t"'
               % (printer, SUDOERS_FILE))
    return text, cmd


def sudo_advice(mode: str, user: str) -> list:
    lines = ["patchd는 고정 스크립트를 systemd-run으로 root 권한에서 실행합니다. 그래서 허용 명령 목록을 좁혀도 root와 같은 권한이 됩니다.",
             "범위를 좁히는 대신 이 접속 키를 관리 호스트 한 대에만 두세요. 화면은 요청 파일만 쓰고 서버에서 실행하는 본문은 코드에 고정돼 있습니다."]
    if mode == "missing":
        lines.append("서버에 sudo가 없습니다. 아래 명령은 root 암호로 su를 거쳐 sudo를 설치하고 sudoers 줄을 넣습니다.")
    elif mode == "tty":
        lines.append("sudo가 터미널을 요구합니다. 아래 두 줄을 넣어 %s 계정의 requiretty를 끕니다." % user)
    else:
        lines.append("%s 계정이 암호 없이 sudo를 쓰도록 서버에서 아래 명령을 실행하세요." % user)
    return lines


def _shell_path(path: str) -> str:
    return shlex.quote(_clean_text(path, 400))


def hostkey_advice(o: dict, key: str | None = None) -> list:
    port = o.get("port")
    port_opt = "-p %d " % port if port and port != 22 else ""
    scan = "ssh-keyscan %s-t ed25519 %s | ssh-keygen -lf -" % (port_opt, o["host"])
    register = "ssh-keyscan %s-t ed25519 %s >> ~/.ssh/known_hosts" % (port_opt, o["host"])
    direct = "ssh %s%s%s" % ("-p %d " % port if port and port != 22 else "", "-i %s " % _shell_path(key) if key else "", o["ssh"])
    remove = "ssh-keygen -R %s" % ("'[%s]:%d'" % (o["host"], port) if port and port != 22 else o["host"])
    return ["서버 콘솔에서 확인한 호스트 키 지문을 아래 명령의 결과와 비교하세요.", "  " + scan,
            "지문이 같으면 아래 명령으로 한 번 직접 접속해 호스트 키를 등록하세요.", "  " + direct,
            "직접 접속할 수 없는 자동 환경이면 지문을 확인한 뒤 아래 명령으로 등록하세요.", "  " + register,
            "지문이 바뀐 경우는 서버를 다시 만든 것이 확실할 때만 아래 명령으로 옛 항목을 지우세요.", "  " + remove]


def read_pubkey_line(path: str) -> str | None:
    """공개 키 파일 첫 줄을 읽는다. 형식에 맞지 않으면 None이다. 출력할 수 없는 문자는 지운다."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            line = f.readline()
    except OSError:
        return None
    line = "".join(ch for ch in line.strip() if ch.isprintable())
    return line if SETUP_PUBKEY_RE.fullmatch(line) else None


def assets_snippet(o: dict, pretty: str) -> str:
    """assets.yml의 nodes에 넣을 조각이다. 버전 읽기 모드는 ssh 줄 없이 version_probe 줄을 둔다."""
    lines = ["  - id: %s" % o["id"], '    title: "%s"' % o["title"]]
    if pretty and not o["probe"]:
        lines.append('    subtitle: "%s"' % pretty)
    lines += ["    kind: %s" % o["kind"], "    address: %s" % o["host"]]
    if o["probe"]:
        port = ", port: %d" % o["port"] if o.get("port") else ""
        lines.append('    version_probe: {ssh: "%s", kind: %s%s}' % (o["ssh"], o["probe"], port))
    else:
        lines.append("    ssh: %s" % o["ssh"])
    return "\n".join(lines)


def ssh_config_snippet(o: dict) -> str:
    lines = ["Host %s" % o["id"], "  HostName %s" % o["host"], "  User %s" % o["user"]]
    if o["key"]:
        lines += ["  IdentityFile %s" % o["key"], "  IdentitiesOnly yes"]
    if o["port"]:
        lines.append("  Port %d" % o["port"])
    return "\n".join(lines)


def compare_existing(assets: dict | None, o: dict) -> str | None:
    """assets.yml에 같은 id가 이미 있으면 ssh 값을 비교한 문구를 돌려준다."""
    for n in (assets or {}).get("nodes") or []:
        if n.get("id") != o["id"]:
            continue
        if o["probe"]:
            have = (n.get("version_probe") or {}).get("ssh")
            if have is None:
                return "이미 있음(version_probe 줄이 없음)"
        else:
            have = n.get("ssh")
            if have is None:
                return "이미 있음(ssh 줄이 없음)"
        if have == o["ssh"]:
            return "이미 있음(같음)"
        return "이미 있음(ssh 값이 다름: %s)" % _clean_text(have, 80)
    return None


def _setup_facts() -> dict:
    return {"os_id": "", "os_version": "", "pretty": "", "arch": "", "pkg": "", "auto_engine": None, "docker": "unknown",
            "containers": None, "pending_security": None, "pending_other": None, "reboot_required": None, "version": None,
            "user": "", "sudo": "", "alias": None, "nas_key": None}


def _setup_snippets() -> dict:
    return {"assets": None, "authorized_key": None, "ssh_copy_id": None, "keygen": None, "sudoers": None,
            "sudoers_install": None, "ssh_config": None}


def _finish(o: dict, mode: str, order: tuple, checks: dict, facts: dict, error: dict | None, snippets: dict,
            advice: list, warnings: list, existing: str | None) -> dict:
    listed = [dict(key=k, **checks.get(k, _chk("skip", "건너뜀"))) for k in order]
    return {"id": o["id"], "ssh": o["ssh"], "mode": mode, "ok": not any(c["status"] == "fail" for c in listed),
            "checks": listed, "facts": facts, "error": error, "snippets": snippets, "advice": advice,
            "warnings": warnings, "existing": existing}


def _by_web(o: dict, cli: str, web: str) -> str:
    """o에 web이 있으면 화면 점검이라 화면 문구를 고르고 없으면 명령줄 문구를 고른다."""
    return web if o.get("web") else cli


def _connect_failure(o: dict, rc, stdout, stderr, checks: dict, advice: list, snippets: dict, nas_key=None) -> dict:
    """connect 실패를 분류해 점검과 안내와 조각에 반영하고 error 값을 돌려준다."""
    code, message = classify_setup_failure(rc, stdout, stderr)
    _log_unknown(o["ssh"], code, rc, stderr)
    checks["connect"] = _chk("fail", message)
    lines = {
        "dns": [_by_web(o, "--ssh의 주소 철자를 확인하고 이 호스트에서 그 이름이 풀리는지 확인하세요.",
                        "계정@주소의 주소 철자를 확인하고 이 호스트에서 그 이름이 풀리는지 확인하세요.")],
        "refused": ["서버에서 SSH 서비스가 켜져 있는지와 포트 번호를 확인하세요."],
        "timeout": ["방화벽과 클라우드 보안 목록과 서버 전원을 확인하세요."],
        "unknown": ["ssh -v %s 명령을 직접 실행해 오류를 확인하세요." % o["ssh"]],
        "remote": ["접속은 됐지만 서버에서 점검 스크립트가 실패했습니다. 서버의 셸과 디스크 상태를 확인하세요."],
    }.get(code, [])
    if code == "hostkey":
        lines = hostkey_advice(o, nas_key if o["probe"] else o["key"])
    elif code == "key":
        lines = key_advice(o, snippets, nas_key)
    advice.append({"check": "connect", "lines": lines})
    return {"code": code, "message": message}


def key_advice(o: dict, snippets: dict, nas_key=None) -> list:
    """key 실패일 때 공개 키 등록 안내와 조각을 만든다."""
    if o["probe"]:
        pub_path = str(nas_key) + ".pub"
        pub = read_pubkey_line(pub_path)
        if pub:
            snippets["authorized_key"] = "%s %s" % (PROBE_FORCED_COMMAND, pub)
            return ["서버의 ~/.ssh/authorized_keys에 아래 한 줄을 넣으세요. 이 키는 VERSION 파일을 읽는 명령 하나만 실행할 수 있습니다."]
        snippets["keygen"] = 'ssh-keygen -t ed25519 -f %s -N "" -C secdash-nas-version' % _shell_path(nas_key)
        return ["읽기 전용 키의 공개 키 파일을 읽지 못했습니다. 아래 명령으로 키를 만든 뒤 %s" % _by_web(
            o, "같은 명령을 다시 실행하세요.", "다시 점검하세요.")]
    if o["key"]:
        pub_path = o["key"] + ".pub"
        if os.path.isfile(pub_path):
            snippets["ssh_copy_id"] = "ssh-copy-id -i %s%s %s" % (pub_path, " -p %d" % o["port"] if o["port"] else "", o["ssh"])
        pub = read_pubkey_line(pub_path)
        if pub:
            snippets["authorized_key"] = pub
            return ["공개 키가 서버에 등록되지 않았습니다. 아래 명령으로 등록하세요(서버에 한 번은 다른 방법으로 접속해야 합니다).",
                    "ssh-copy-id를 쓸 수 없으면 서버의 ~/.ssh/authorized_keys에 아래 줄을 한 줄로 추가하세요."]
        return ["공개 키 파일(%s)이 없거나 형식이 맞지 않습니다. 다음 명령으로 만든 뒤 %s: ssh-keygen -y -f %s > %s"
                % (pub_path, _by_web(o, "다시 실행하세요", "다시 점검하세요"), o["key"], pub_path)]
    if os.path.isfile(os.path.expanduser("~/.ssh/patchd_%s" % o["id"])):
        return [_by_web(
            o, "~/.ssh/patchd_%s 키가 이미 있습니다. --key ~/.ssh/patchd_%s 옵션을 붙여 같은 명령을 다시 실행하세요.",
            "~/.ssh/patchd_%s 키가 이미 있습니다. '~/.ssh/patchd_%s 키로 접속'을 켜고 다시 점검하세요.")
            % (o["id"], o["id"])]
    snippets["keygen"] = 'ssh-keygen -t ed25519 -f ~/.ssh/patchd_%s -N "" -C patchd-%s' % (o["id"], o["id"])
    return ["접속용 키가 없거나 서버에 등록되지 않았습니다. 아래 명령으로 키를 만들고 공개 키를 서버에 등록한 뒤 "
            + _by_web(o, "--key ~/.ssh/patchd_%s 옵션을 붙여 같은 명령을 다시 실행하세요.",
                      "'~/.ssh/patchd_%s 키로 접속'을 켜고 다시 점검하세요.") % o["id"]]


def _key_usable(runner, key: str, env: dict) -> bool:
    rc, _out, _err = runner(["ssh-keygen", "-y", "-P", "", "-f", key], None, SETUP_KEYGEN_TIMEOUT, env)
    return rc == 0


def _alias_check(o: dict, alias: str, runner, env: dict, advice: list) -> dict:
    """--key나 --port로 직접 붙어 통과한 뒤 patchd가 쓸 별칭으로도 붙어 본다. 계정까지 같아야 통과다."""
    rc, out, err = runner(setup_server_argv(o, alias, use_alias=True), SETUP_SCRIPT, SETUP_TIMEOUT, env)
    if rc != 0:
        code, message = classify_setup_failure(rc, out, err)
        _log_unknown(o["ssh"], code, rc, err)
        detail = "별칭 접속에 실패했습니다(%s): %s" % (alias, message)
    else:
        parsed = parse_setup_output(out)
        if not parsed["present"]:
            detail = "별칭 접속의 응답을 해석하지 못했습니다(%s)" % alias
        elif parsed["user"] != o["user"]:
            detail = "별칭 접속의 계정이 다릅니다(별칭 %s는 %s, 요청 %s)" % (alias, parsed["user"] or "알 수 없음", o["user"])
        else:
            return _chk("pass", "별칭 %s 접속 확인" % alias)
    advice.append({"check": "alias", "lines": [
        "patchd가 쓰는 ~/.ssh/config의 Host %s 항목이 입력과 다릅니다. IdentityFile과 Port와 User를 위 Host 묶음과 같게 고친 뒤 "
        % alias + _by_web(o, "같은 명령을 다시 실행하세요.", "다시 점검하세요.")]})
    return _chk("fail", detail)


def _setup_server(o: dict, runner, alias_of, env: dict) -> tuple:
    checks, facts, snippets, advice, error = {}, _setup_facts(), _setup_snippets(), [], None
    try:
        alias = alias_of(o["id"], o["ssh"])
    except Exception:  # 별칭 조회 실패는 대상으로 바로 붙는 것으로 본다.
        alias = o["ssh"]
    argv = setup_server_argv(o, alias)
    usable = True
    if o["key"]:
        if _key_usable(runner, o["key"], env):
            checks["key_passphrase"] = _chk("pass", "암호 없는 키")
        else:
            usable = False
            checks["key_passphrase"] = _chk("fail", "cron에서 쓸 수 없는 키입니다(암호가 걸려 있거나 개인 키 파일이 아닙니다)")
            error = {"code": "key_passphrase", "message": "cron에서 쓸 수 없는 키입니다"}
            advice.append({"check": "key_passphrase", "lines": [
                "cron에는 ssh-agent가 없어 암호가 걸린 키로는 접속할 수 없습니다.",
                _by_web(o, "암호 없는 접속 전용 키를 새로 만들어 --key로 넘기세요(이 키는 관리 호스트 한 대에만 둡니다).",
                        "암호 없는 접속 전용 키를 새로 만들어 ~/.ssh/patchd_%s로 두고 '키로 접속'을 켜세요(이 키는 관리 호스트 한 대에만 둡니다)."
                        % o["id"])]})
            checks["connect"] = _chk("skip", "키를 먼저 고쳐야 합니다")
    else:
        checks["key_passphrase"] = _chk("na", _by_web(o, "--key 없음", "키 지정 없음"))
    parsed = None
    if usable:
        rc, out, err = runner(argv, SETUP_SCRIPT, SETUP_TIMEOUT, env)
        if rc != 0:
            error = _connect_failure(o, rc, out, err, checks, advice, snippets)
        else:
            parsed = parse_setup_output(out)
            if not parsed["present"]:
                parsed = None
                checks["connect"] = _chk("fail", "서버 응답을 해석하지 못했습니다")
                error = {"code": "unknown", "message": "서버 응답을 해석하지 못했습니다"}
                advice.append({"check": "connect", "lines": ["ssh -v %s 명령을 직접 실행해 sh -s가 표준 입력을 읽는지 확인하세요." % o["ssh"]]})
            else:
                checks["connect"] = _chk("pass", o["ssh"])
    if parsed:
        facts.update({k: parsed[k] for k in ("os_id", "os_version", "pretty", "arch", "user", "sudo", "docker", "containers")})
        facts["pkg"] = parsed["pkg"]
        checks.update(server_checks(parsed, o["user"]))
        sudo_note = " (먼저 sudo부터 고쳐야 합니다)" if parsed["sudo"] != "ok" else ""
        if checks["docker"]["status"] == "fail":
            checks["docker"]["detail"] += sudo_note
        if parsed["sudo"] != "ok":
            text, cmd = sudoers_snippets(o["user"], parsed["sudo"], parsed["pkg"])
            snippets["sudoers"], snippets["sudoers_install"] = text, cmd
            advice.append({"check": "sudo", "lines": sudo_advice(parsed["sudo"], o["user"])})
        if checks["systemd_run"]["status"] == "fail":
            advice.append({"check": "systemd_run", "lines": [
                "patchd는 서버에서 systemd-run으로 패키지 작업과 재부팅을 실행합니다. systemd가 도는 리눅스 서버가 필요합니다.",
                "컨테이너나 WSL처럼 systemd 없이 도는 환경은 지원하지 않습니다. 서버에서 systemctl --version과 command -v systemd-run으로 확인하세요."]})
        if checks["pkg"]["status"] == "fail":
            advice.append({"check": "pkg", "lines": [
                "patchd는 apt(Debian, Ubuntu)와 dnf(RHEL, Oracle Linux 계열) 서버만 지원합니다."]})
        rc, out, err = runner(argv, REMOTE_SCRIPT, SCAN_TIMEOUT, env)
        if rc != 0:
            code, message = classify_setup_failure(rc, out, err)
            _log_unknown(o["ssh"], code, rc, err)
            checks["scan"] = _chk("fail", "조회에 실패했습니다: %s" % message)
        else:
            node = parse_remote(out)
            checks["scan"] = scan_check(node)
            if node["scan_ok"]:
                facts.update({"auto_engine": node["auto_engine"], "pending_security": node["pending"]["security"],
                              "pending_other": node["pending"]["other"], "reboot_required": node["reboot_required"]})
        if checks["scan"]["status"] == "fail":
            checks["scan"]["detail"] += sudo_note
        direct = bool(o["key"] or o["port"])
        if alias == o["id"]:
            facts["alias"] = alias
            if direct:
                checks["alias"] = _alias_check(o, alias, runner, env, advice)
            else:
                checks["alias"] = _chk("pass", "별칭 %s" % alias)
        elif direct:
            checks["alias"] = _chk("fail", "~/.ssh/config에 Host %s가 없거나 HostName이 다릅니다" % o["id"])
            advice.append({"check": "alias", "lines": [
                "patchd는 키와 포트를 ~/.ssh/config의 별칭으로만 알 수 있습니다. 아래 Host 묶음을 ~/.ssh/config에 넣은 뒤 "
                + _by_web(o, "같은 명령을 --key와 --port 없이 다시 실행하세요.",
                          "'키로 접속'을 끄고 포트를 비워 다시 점검하세요.")]})
        else:
            checks["alias"] = _chk("pass", "별칭 없이 바로 접속: %s" % o["ssh"])
        snippets["assets"] = assets_snippet(o, parsed["pretty"])
    if o["key"] or o["port"]:
        snippets["ssh_config"] = ssh_config_snippet(o)
    return checks, facts, error, snippets, advice


def default_nas_key() -> str:
    """cron에서 patchd가 쓰는 읽기 전용 키 경로다. SECDASH_NAS_KEY는 cron에 없으므로 setup은 이 경로만 쓴다."""
    return str(Path.home() / ".ssh" / "secdash_nas_version")


def _setup_probe(o: dict, runner, env: dict, nas_key: str, environ: dict) -> tuple:
    checks, facts, snippets, advice, error, warnings = {}, _setup_facts(), _setup_snippets(), [], None, []
    facts["nas_key"] = _clean_text(nas_key, 400)
    if environ.get("SECDASH_NAS_KEY"):
        warnings.append("환경 변수 SECDASH_NAS_KEY가 이 셸에 설정돼 있지만 cron에는 이 값이 없습니다. 그래서 이 점검은 값을 무시하고 "
                        "기본 경로 %s의 키로 시험합니다." % _clean_text(nas_key, 400))
    usable = True
    if not os.path.isfile(nas_key):
        usable = False
        checks["key_file"] = _chk("fail", "키 파일이 없습니다: %s" % _clean_text(nas_key, 400))
        snippets["keygen"] = 'ssh-keygen -t ed25519 -f %s -N "" -C secdash-nas-version' % _shell_path(nas_key)
        error = {"code": "key_file", "message": "읽기 전용 키 파일이 없습니다"}
        advice.append({"check": "key_file", "lines": [
            "아래 명령으로 읽기 전용 키를 만든 뒤 " + _by_web(o, "같은 명령을 다시 실행하세요.", "다시 점검하세요.")]})
    elif not _key_usable(runner, nas_key, env):
        usable = False
        checks["key_file"] = _chk("fail", "cron에서 쓸 수 없는 키입니다(암호가 걸려 있거나 개인 키 파일이 아닙니다)")
        error = {"code": "key_file", "message": "cron에서 쓸 수 없는 키입니다"}
        advice.append({"check": "key_file", "lines": ["cron에는 ssh-agent가 없어 암호가 걸린 키로는 접속할 수 없습니다. 암호 없는 키로 바꾸세요."]})
    else:
        checks["key_file"] = _chk("pass", _clean_text(nas_key, 400))
    if usable:
        argv = version_probe_argv(o["ssh"], nas_key, o.get("port"))
        argv[1:1] = ["-o", "LogLevel=ERROR"] + (WEB_SSH_OPTS if o.get("web") else [])
        rc, out, err = runner(argv, None, SETUP_PROBE_TIMEOUT, env)
        if rc != 0:
            error = _connect_failure(o, rc, out, err, checks, advice, snippets, nas_key)
        else:
            checks["connect"] = _chk("pass", o["ssh"])
            try:
                version = parse_version_output(out)
                facts["version"] = version
                checks["version"] = _chk("pass", "%s %s" % (PROBE_PRODUCTS[o["probe"]], version))
            except ValueError:
                checks["version"] = _chk("fail", "VERSION 출력 형식이 맞지 않습니다")
            snippets["assets"] = assets_snippet(o, "")
    else:
        checks["connect"] = _chk("skip", "키를 먼저 고쳐야 합니다")
    return checks, facts, error, snippets, advice, warnings


def run_setup(o: dict, runner=setup_runner, alias_of=admin_alias, assets_loader=load_assets, environ: dict | None = None,
              nas_key: str | None = None, extra_warnings: list | None = None, web: bool = False) -> dict:
    """검사를 마친 입력 o로 점검을 돌려 결과 하나를 돌려준다. 서버와 로컬 파일에는 쓰지 않는다.

    extra_warnings는 결과의 warnings 앞에 붙일 문구다(깨진 설정 파일 안내 등).
    web이 참이면 화면 점검이다. ssh 인자에 IPv4 고정과 호스트 키 확인을 넣고 명령줄 옵션을 가리키는 문구를 화면 문구로 바꾼다.
    """
    if web:
        o = dict(o, web=True)
    extra = list(extra_warnings or [])
    src = os.environ if environ is None else environ
    env = setup_env(src)
    try:
        existing = compare_existing(assets_loader(), o)
    except Exception:  # assets.yml을 못 읽어도 점검은 계속한다.
        existing = None
    if o["probe"]:
        checks, facts, error, snippets, advice, warnings = _setup_probe(o, runner, env, nas_key or default_nas_key(), src)
        return _finish(o, "version_probe", SETUP_PROBE_CHECKS, checks, facts, error, snippets, advice, extra + warnings, existing)
    checks, facts, error, snippets, advice = _setup_server(o, runner, alias_of, env)
    return _finish(o, "server", SETUP_SERVER_CHECKS, checks, facts, error, snippets, advice, extra, existing)


def _pad(text: str, width: int) -> str:
    used = sum(2 if ord(c) > 0x2E80 else 1 for c in text)
    return text + " " * max(width - used, 1)


def _block(title: str, body: str | None, indent: str = "  ") -> list:
    if not body:
        return []
    return ["", title] + [indent + l for l in body.split("\n")]


def render_setup(r: dict) -> str:
    """결과를 사람이 읽는 글로 만든다. 모든 값은 입력 검사나 소독을 거친 것이다."""
    head = "장비 버전 읽기 점검" if r["mode"] == "version_probe" else "서버 연동 점검"
    out = ["%s: %s (%s)" % (head, r["id"], r["ssh"])]
    for c in r["checks"]:
        detail = "건너뜀" if c["status"] == "skip" and not c["detail"] else c["detail"]
        out.append(("  %s %s%s" % (SETUP_MARKS[c["status"]], _pad(SETUP_LABELS[c["key"]], 20), detail)).rstrip())
    for w in r["warnings"]:
        out.append("  주의: %s" % w)
    if r["advice"]:
        out += ["", "고칠 것:"]
        for a in r["advice"]:
            out.append("  [%s]" % SETUP_LABELS[a["check"]])
            out += ["    " + l for l in a["lines"]]
    s = r["snippets"]
    out += _block("공개 키를 서버에 등록하는 명령:", s["ssh_copy_id"])
    out += _block("서버의 ~/.ssh/authorized_keys에 넣을 줄:", s["authorized_key"])
    out += _block("키를 만드는 명령:", s["keygen"])
    out += _block("서버의 sudoers에 넣을 줄:", s["sudoers"])
    out += _block("sudoers 줄을 넣는 명령:", s["sudoers_install"])
    out += _block("~/.ssh/config에 넣을 Host 묶음:", s["ssh_config"])
    out += _block("assets.yml에 넣을 노드:", s["assets"], "")
    if s["assets"] and r["existing"]:
        out.append("  (config/assets.yml의 같은 id 노드: %s)" % r["existing"])
    out.append("")
    if r["ok"]:
        out.append("결과: 모두 통과. 위 노드를 config/assets.yml의 nodes에 넣고 install-cron.sh --sync를 실행하세요.")
    else:
        out.append("결과: 고칠 것이 있습니다. 위 안내대로 고친 뒤 같은 명령을 다시 실행하세요.")
    return "\n".join(out)


def cmd_setup(args, runner=setup_runner, alias_of=admin_alias, assets_loader=load_assets, environ: dict | None = None,
              nas_key: str | None = None, extra_warnings: list | None = None) -> int:
    """서버 연동 점검. 입력 오류는 2, 고칠 것이 있으면 1, 모두 통과하면 0을 돌려준다."""
    try:
        o = validate_setup_input(args.id, args.ssh, args.key, args.port, args.title, args.kind, args.version_probe)
    except SetupInputError as exc:
        print("[patchd] setup 입력 오류: %s" % exc, file=sys.stderr)
        return 2
    result = run_setup(o, runner, alias_of, assets_loader, environ, nas_key, extra_warnings)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render_setup(result))
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------- 화면 서버 연동 점검(setup_check)
# 화면 서버는 요청 파일만 쓴다. patchd가 요청을 setup.json의 항목으로 옮기고 매분 하나씩 run_setup으로 점검한다.
# setup_check는 서버를 바꾸는 작업이 아니므로 ACTIONS(작업 큐의 동작 표)에 넣지 않는다.

SETUP_TTL = 15 * 60
SETUP_KEEP = 10
SETUP_INPUT_MAX = 300
SETUP_RUNNING_TTL = 15 * 60
SETUP_RESOLVE_TIMEOUT = 10
SETUP_REQ_KEYS = {"id", "action", "target", "ssh", "port", "mode", "key", "kind", "title", "email", "created"}
SETUP_STATUS_WORDS = {"queued": "접수", "rejected": "거절", "expired": "만료"}
SETUP_MSG_ADDRESS = "내부 주소나 루프백 주소는 점검할 수 없습니다"
SETUP_MSG_BUSY = "다른 점검이 진행 중입니다"
SETUP_MSG_DEAD = "점검 프로세스가 중단됐습니다"
SETUP_MSG_INTERNAL = "내부 주소로 접속하게 됩니다"


def web_host_blocked(host: str) -> bool:
    """화면 점검이 붙을 수 없는 주소다. IPv4는 첫 칸이 0과 127이거나 224 이상이거나 링크로컬이고 이름은 localhost 계열이다."""
    if SETUP_IPV4_RE.fullmatch(host):
        first = int(host.split(".")[0])
        return first in (0, 127) or first >= 224 or host.startswith("169.254.")
    name = host.lower().rstrip(".")
    return name == "localhost" or name.endswith(".localhost")


def resolve_ipv4(name: str) -> list:
    """이름을 IPv4 주소 문자열 목록으로 푼다. 풀리지 않으면 빈 목록이다."""
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
    except (OSError, UnicodeError):
        return []
    out: list = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


def web_key_path(target: str) -> str:
    return str(Path.home() / ".ssh" / ("patchd_" + target))


def setup_input_view(data: dict, limit: int = SETUP_INPUT_MAX) -> dict:
    """요청 파일의 입력을 setup.json에 담을 모양으로 고른다. 글은 제어 문자를 지우고 자르며 형식이 다르면 빈 값이다.

    검사를 통과한 값(ssh 최대 286자)은 자르지 않는다. 자르면 다른 호스트를 점검하게 된다. 거절 항목만 limit을 줄여 자른다.
    """
    def text(v) -> str:
        return clean_line(v)[:limit] if isinstance(v, str) else ""
    port = data.get("port")
    ok = isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    return {"target": text(data.get("target")), "ssh": text(data.get("ssh")), "port": port if ok else None,
            "mode": text(data.get("mode")), "key": text(data.get("key")), "kind": text(data.get("kind")),
            "title": text(data.get("title"))}


WEB_OPTION_WORDS = (("--version-probe", "NAS 버전 읽기"), ("--id", "id"), ("--ssh", "계정@주소"), ("--key", "키"),
                    ("--port", "포트"), ("--title", "이름"), ("--kind", "종류"))


def web_input_error(exc: Exception) -> str:
    """명령줄 입력 검사 문구의 옵션 이름을 화면 칸 이름으로 바꾼다. 키 파일이 없을 때는 화면에서 할 일을 알려 준다."""
    text = str(exc)
    if "일반 파일이 없습니다" in text:
        return "~/.ssh/patchd_<id> 키 파일이 없습니다. 키를 만들거나 '키로 접속'을 끄고 다시 요청하세요"
    for option, word in WEB_OPTION_WORDS:
        text = text.replace(option, word)
    return text


def check_setup_request(data: dict, stem: str) -> str:
    """setup_check 요청 파일의 형식과 주소와 입력을 검사한다. 통과하면 빈 문자열이고 아니면 고정된 거절 문구다."""
    rid = data.get("id")
    if not isinstance(rid, str) or not REQUEST_RE.match(rid) or rid != stem:
        return REASONS["name"]
    if set(data) - SETUP_REQ_KEYS:
        return REASONS["format"]
    created = data.get("created")
    if isinstance(created, bool) or not isinstance(created, (int, float)) or not abs(created) < 1e12:
        return REASONS["format"]
    target, ssh, mode, key, kind = (data.get(k) for k in ("target", "ssh", "mode", "key", "kind"))
    title = data.get("title", "")
    if not all(isinstance(v, str) for v in (target, ssh, mode, key, kind, title)):
        return REASONS["format"]
    port = data.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        return REASONS["format"]
    if mode not in ("server", "version_probe") or key not in ("alias", "patchd") or kind not in ("server", "cloud"):
        return REASONS["format"]
    host = ssh.partition("@")[2]
    probe = mode == "version_probe"
    if probe and (not SETUP_IPV4_RE.fullmatch(host) or key != "alias" or kind != "server"):
        return REASONS["format"]
    if web_host_blocked(host):
        return SETUP_MSG_ADDRESS
    try:
        validate_setup_input(target, ssh, web_key_path(target) if key == "patchd" else None, port, title or None, kind,
                             "synology_dsm" if probe else None)
    except SetupInputError as exc:
        return web_input_error(exc)
    return ""


def ingest_setup_item(data: dict, stem: str, rid: str, t: float, items: list) -> dict:
    """setup_check 요청 하나를 setup.json 항목으로 만든다. 통과는 queued이고 나머지는 거절 사유를 error에 담는다."""
    error = check_setup_request(data, stem)
    created = data.get("created")
    ok_time = not isinstance(created, bool) and isinstance(created, (int, float)) and abs(created) < 1e12
    requested = int(created) if ok_time else None
    status = "queued"
    if error:
        status = "rejected"
    elif t - requested > SETUP_TTL:
        status, error = "expired", REASONS["expired"]
    elif any(setup_item_busy(it, t) for it in items):
        status, error = "rejected", SETUP_MSG_BUSY
    email = data.get("email")
    return {"id": rid, "status": status, "requested": requested, "created": int(t), "started": None,
            "finished": None if status == "queued" else int(t),
            "email": email if isinstance(email, str) and EMAIL_RE.match(email) else "",
            "input": setup_input_view(data, SETUP_INPUT_MAX if status == "queued" else 80), "error": error or None,
            "result": None}


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def setup_item_busy(it: dict, t: float) -> bool:
    """화면(patch.py)과 같은 기준이다. 15분 안의 queued와 15분 안에 시작한 running만 바쁨으로 본다."""
    if it.get("status") == "queued":
        created = _num(it.get("created"))
        return created is not None and t - created <= SETUP_TTL
    if it.get("status") == "running":
        started = _num(it.get("started"))
        return started is not None and t - started <= SETUP_RUNNING_TTL
    return False


def load_setup_items(state_dir: Path) -> list:
    """id가 문자열인 항목만 돌려준다. 손으로 고쳐 깨진 항목이 요청 받기와 점검을 멈추지 않게 한다."""
    items = read_json(state_dir / "setup.json").get("items")
    if not isinstance(items, list):
        return []
    return [i for i in items if isinstance(i, dict) and isinstance(i.get("id"), str)]


def trim_setup_items(items: list) -> list:
    """최신이 앞이다. 끝난 항목만 오래된 것부터 지워 SETUP_KEEP개로 줄인다(queued와 running은 지우지 않는다)."""
    out = list(items)
    i = len(out) - 1
    while len(out) > SETUP_KEEP and i >= 0:
        if out[i].get("status") not in ("queued", "running"):
            del out[i]
        i -= 1
    return out


def save_setup_items(state_dir: Path, items: list, t: float) -> None:
    write_atomic(state_dir / "setup.json", {"updated": int(t), "items": trim_setup_items(items)})


def update_setup_item(state_dir: Path, item_id: str, t: float, **fields) -> bool:
    """상태 잠금 안에서 setup.json을 다시 읽어 id가 같은 항목을 고쳐 쓴다. 항목이 없으면 거짓이다."""
    with state_lock(state_dir):
        items = load_setup_items(state_dir)
        found = False
        for it in items:
            if it.get("id") == item_id:
                it.update(fields)
                found = True
        if found:
            save_setup_items(state_dir, items, t)
        return found


def setup_targets(o: dict, env: Env) -> list:
    """이 점검이 실제로 붙을 ssh 대상이다. 입력한 계정@주소와 patchd가 고르는 별칭(서버 점검만)이다."""
    targets = [o["ssh"]]
    if not o["probe"]:
        try:
            alias = env.alias_of(o["id"], o["ssh"])
        except Exception:  # run_setup도 별칭 조회 실패는 무시한다.
            alias = None
        if alias == o["id"]:
            targets.append(alias)
    return targets


def setup_target_blocked(o: dict, target: str, env: Env) -> bool:
    """ssh -G가 알려 주는 실제 호스트가 내부 주소이거나 내부 주소로 풀리면 참이다."""
    argv = ["ssh", "-G", *(["-p", str(o["port"])] if o["port"] else []), target]
    rc, out, _err = env.setup_runner(argv, None, SETUP_RESOLVE_TIMEOUT, setup_env())
    host = None
    if rc == 0:
        for line in (out or "").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "hostname":
                host = parts[1]
                break
    host = host or o["host"]  # ssh -G를 못 읽으면 입력한 호스트로 본다.
    if web_host_blocked(host):
        return True
    if SETUP_IPV4_RE.fullmatch(host):
        return False
    return any(web_host_blocked(a) for a in env.resolve(host))


def setup_options(item: dict) -> dict:
    """저장된 입력으로 validate_setup_input을 다시 불러 점검 입력을 만든다. 어긋나면 SetupInputError다."""
    inp = item["input"]
    probe = inp.get("mode") == "version_probe"
    key = web_key_path(inp["target"]) if inp.get("key") == "patchd" else None
    return validate_setup_input(inp["target"], inp["ssh"], key, inp.get("port"), inp.get("title") or None,
                                inp.get("kind", "server"), "synology_dsm" if probe else None)


def run_setup_queue(state_dir: Path, assets: dict, env: Env) -> list:
    """setup.json의 queued 점검을 하나 실행한다. 로그 줄 목록을 돌려준다."""
    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / ".setup.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return []  # 다른 cron 프로세스가 점검 중이다.
        return _setup_locked(state_dir, assets, env)


def _setup_locked(state_dir: Path, assets: dict, env: Env) -> list:
    lines: list = []
    # 점검 잠금을 얻었으니 running으로 남은 항목은 죽은 프로세스의 것이다.
    with state_lock(state_dir):
        items = load_setup_items(state_dir)
        dead = [it for it in items if it.get("status") == "running"]
        for it in dead:
            it.update(status="failed", finished=int(env.now()), error=SETUP_MSG_DEAD)
        if dead:
            save_setup_items(state_dir, items, env.now())
    for it in dead:
        lines.append("[setup] %s 중단된 점검으로 표시했습니다" % it.get("id"))
    while True:
        queued = [it for it in reversed(load_setup_items(state_dir)) if it.get("status") == "queued"]
        if not queued:
            return lines
        item = queued[0]
        t = env.now()
        created = _num(item.get("created"))
        if created is None or t - created > SETUP_TTL:
            update_setup_item(state_dir, item["id"], t, status="expired", finished=int(t), error=REASONS["expired"])
            lines.append("[setup] %s 만료돼 버렸습니다" % item["id"])
            continue
        break
    rid = item["id"]
    try:
        o = setup_options(item)
    except SetupInputError as exc:
        update_setup_item(state_dir, rid, t, status="rejected", finished=int(t), error=web_input_error(exc))
        return lines + ["[setup] %s 거절: %s" % (rid, exc)]
    except Exception as exc:
        update_setup_item(state_dir, rid, t, status="failed", finished=int(t), error=type(exc).__name__)
        return lines + ["[setup] %s 입력을 읽지 못했습니다: %s" % (rid, type(exc).__name__)]
    try:
        blocked = any(setup_target_blocked(o, target, env) for target in setup_targets(o, env))
    except Exception as exc:
        update_setup_item(state_dir, rid, t, status="failed", finished=int(t), error=type(exc).__name__)
        return lines + ["[setup] %s 주소를 확인하지 못했습니다: %s" % (rid, type(exc).__name__)]
    if blocked:
        update_setup_item(state_dir, rid, t, status="rejected", finished=int(t), error=SETUP_MSG_INTERNAL)
        return lines + ["[setup] %s 거절: %s" % (rid, SETUP_MSG_INTERNAL)]
    update_setup_item(state_dir, rid, t, status="running", started=int(env.now()))
    try:
        result = run_setup(o, env.setup_runner, env.alias_of, lambda: assets, web=True)
    except Exception as exc:
        update_setup_item(state_dir, rid, env.now(), status="failed", finished=int(env.now()), error=type(exc).__name__)
        return lines + ["[setup] %s %s 실패: %s" % (rid, o["id"], type(exc).__name__)]
    update_setup_item(state_dir, rid, env.now(), status="done", finished=int(env.now()), result=result)
    return lines + ["[setup] %s %s %s" % (rid, o["id"], "통과" if result["ok"] else "고칠 것 있음")]


# ---------------------------------------------------------------- 진입점

def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description="패치 상태와 CISA KEV와 컨테이너 이미지 조회, 화면 요청 실행")
    ap.add_argument("--state-dir", default=str(STATE_DIR))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan", help="서버 패치 상태 조회")
    kev = sub.add_parser("kev", help="CISA KEV 받기")
    kev.add_argument("--input", help="네트워크 대신 읽을 KEV JSON 파일")
    sub.add_parser("run", help="scan, kev, images, packages, notify를 차례로 실행")
    sub.add_parser("images", help="컨테이너 이미지 갱신 여부 조회")
    sub.add_parser("packages", help="관리 호스트(macOS)에 설치된 Homebrew와 macOS 업데이트 조회")
    sub.add_parser("approvals", help="텔레그램 승인 처리(재부팅)")
    sub.add_parser("jobs", help="화면 요청을 큐로 옮기고 하나씩 실행(매분)")
    nt = sub.add_parser("notify", help="알릴 일을 텔레그램으로 보내기")
    nt.add_argument("--dry-run", action="store_true", help="보내지 않고 내용만 출력")
    su = sub.add_parser("setup", help="새 서버 연동 점검(서버와 설정 파일에 쓰지 않고 안내만 출력)")
    su.add_argument("--id", required=True, help="assets.yml의 노드 id(영문 소문자와 숫자와 하이픈)")
    su.add_argument("--ssh", required=True, help="접속 대상 계정@주소")
    su.add_argument("--key", help="접속에 쓸 개인 키 경로(암호가 없어야 함)")
    su.add_argument("--port", help="SSH 포트(기본 22)")
    su.add_argument("--title", help="화면에 보일 이름(없으면 id)")
    su.add_argument("--kind", choices=("server", "cloud"), default="server", help="노드 종류(기본 server)")
    su.add_argument("--version-probe", choices=PROBE_KINDS, help="패키지 점검 대신 장비 버전 읽기를 시험")
    su.add_argument("--json", action="store_true", help="결과를 JSON으로 출력")
    args = ap.parse_args(argv)
    state_dir = Path(args.state_dir)
    settings_warnings: list = []
    try:
        apply_settings(load_settings())
    except SettingsError as exc:
        if args.cmd != "setup":  # 설정이 깨졌으면 조용히 기본값으로 돌지 않고 멈춘다.
            print("[patchd] 설정 오류(config/patchd.json): %s" % exc, file=sys.stderr, flush=True)
            return 2
        settings_warnings.append("config/patchd.json을 읽지 못해 기본 설정으로 점검합니다: %s" % exc)
    if args.cmd not in ("approvals", "jobs", "setup"):  # 5분마다와 매분 도는 작업이라 로그를 채우지 않는다. setup은 출력이 곧 결과다.
        print("[patchd] %s 시작 %s" % (args.cmd, datetime.now().astimezone().isoformat(timespec="seconds")), flush=True)
    try:
        return _dispatch(args, state_dir, settings_warnings)
    except SettingsError as exc:  # assets.yml과 설정이 맞지 않는 경우(local_node 겹침 등)
        print("[patchd] 설정 오류: %s" % exc, file=sys.stderr, flush=True)
        return 2


def _dispatch(args, state_dir: Path, settings_warnings: list) -> int:
    if args.cmd == "scan":
        return cmd_scan(state_dir)
    if args.cmd == "kev":
        return cmd_kev(state_dir, args.input)
    if args.cmd == "approvals":
        return cmd_approvals(state_dir)
    if args.cmd == "notify":
        return cmd_notify(state_dir, args.dry_run)
    if args.cmd == "images":
        return cmd_images(state_dir)
    if args.cmd == "packages":
        return cmd_packages(state_dir)
    if args.cmd == "jobs":
        return cmd_jobs(state_dir)
    if args.cmd == "setup":
        return cmd_setup(args, extra_warnings=settings_warnings)
    rc_scan = cmd_scan(state_dir)
    rc_kev = cmd_kev(state_dir)
    rc_images = cmd_images(state_dir)
    try:  # 설치 패키지 조회가 실패해도 알림은 보낸다.
        rc_packages = cmd_packages(state_dir)
    except Exception as exc:
        print("[packages] 조회하지 못했습니다. %s" % safe_error(exc), file=sys.stderr, flush=True)
        rc_packages = 1
    rc_notify = cmd_notify(state_dir)
    return rc_scan or rc_kev or rc_images or rc_packages or rc_notify


if __name__ == "__main__":
    sys.exit(main())
