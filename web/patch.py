"""패치 화면 서버. 로그인 게이트(oauth2-proxy 등) 뒤에서만 열린다.

patchd가 쓴 상태 파일(patch.json, kev.json, images.json, packages.json, jobs.json)을 읽어 화면에 보여 주고
버튼으로 들어온 패치 요청을 REQUEST_DIR에 요청 파일 하나로 남긴다. 실제 실행은 관리 호스트 cron의 patchd가 한다.
이 서버는 SSH 키와 Docker 소켓을 갖지 않으며 표준 라이브러리만 쓴다.
"""
import json
import os
import pathlib
import re
import secrets
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = "/patch"
PAGE = pathlib.Path(__file__).with_name("patch.html")
MAX_BODY = 4096
MAX_STATE_BYTES = 5_000_000
ACTIONS = ("rescan", "os_security", "os_all", "reboot", "image_update", "image_retag", "container_stop", "container_start", "vuln_ack", "vuln_unack", "setup_check")
# 같은 (target, project, service)에는 아래 동작 가운데 하나만 대기나 실행 중일 수 있다(patchd도 같은 규칙으로 거절한다).
SERVICE_ACTIONS = ("image_update", "image_retag", "container_stop", "container_start")
IMAGE_OK = ("update_available", "up_to_date", "unknown", "rate_limited")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
# 중지 기록(container-stops.json) 검사용 형식이다. patchd와 같은 값을 쓴다.
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
CONTAINER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./_:@-]{0,254}$")
STOP_ID_RE = re.compile(r"^[0-9a-f]{64}$")
# 작업 번호(16진수 12자리)다. patchd의 REQUEST_RE와 같다.
STOP_JOB_RE = re.compile(r"^[0-9a-f]{12}$")
RESTART_RE = re.compile(r"^[a-z-]{0,20}$")
REQUEST_FILE_RE = re.compile(r"^[0-9a-f]{12}\.json$")
ACTIVE_JOB = ("queued", "running")
VULN_ACTIONS = ("vuln_ack", "vuln_unack")
REQUEST_MAX_AGE = 3600
SETUP_KEYS = ("action", "target", "ssh", "port", "mode", "key", "kind", "title")
SETUP_TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
SETUP_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\Z")
IPV4_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}\Z")
DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")
TITLE_BAD_CHARS = "\"\\#<>'`$"
SETUP_QUEUED_TTL = 900
SETUP_RUNNING_TTL = 900
SETUP_STATUS_ITEMS = 5

# 응답에 쓰는 문구는 아래 목록으로 정해 둔다. 안의 값(오류 내용 등)은 응답에 싣지 않는다.
MSG_FORBIDDEN = "허용되지 않은 접근입니다."
MSG_NO_EMAIL = "로그인한 계정을 확인하지 못했습니다."
MSG_BAD_EMAIL = "허용되지 않은 계정입니다."
MSG_ORIGIN = "요청 출처가 올바르지 않습니다."
MSG_CTYPE = "JSON 형식으로 보내야 합니다."
MSG_LENGTH = "본문 길이가 필요합니다."
MSG_TOO_BIG = "요청이 너무 큽니다."
MSG_FORMAT = "요청 형식이 올바르지 않습니다."
MSG_ACTION = "알 수 없는 동작입니다."
MSG_TARGET = "대상을 찾을 수 없습니다."
MSG_CONTAINER = "컨테이너를 찾을 수 없습니다."
MSG_DISABLED = "지금은 이 동작을 요청할 수 없습니다."
MSG_CVE = "취약점을 찾을 수 없습니다."
MSG_ACKED = "이미 조치함으로 표시되어 있습니다."
MSG_NOT_ACKED = "조치함으로 표시되어 있지 않습니다."
MSG_DUP = "같은 요청이 이미 대기 중이거나 실행 중입니다."
MSG_ADDRESS = "내부 주소나 루프백 주소는 점검할 수 없습니다."
MSG_SETUP_BUSY = "다른 서버 점검이 진행 중입니다. 끝난 뒤 다시 요청하세요."
MSG_SAVE = "요청을 저장하지 못했습니다."
MSG_NOT_FOUND = "찾을 수 없습니다."

# 중복 확인과 파일 쓰기를 한 덩어리로 묶어 같은 요청이 동시에 두 번 들어와도 하나만 남게 한다.
WRITE_LOCK = threading.Lock()


class Config:
    def __init__(
        self,
        state_dir="/state",
        request_dir="/state/web-requests",
        allowed_emails_file="/allowed-emails.txt",
        trusted_proxy=(),
        allowed_origin="",
        ui_config="/app/ui.json",
    ):
        self.state_dir = pathlib.Path(state_dir)
        self.request_dir = pathlib.Path(request_dir)
        self.allowed_emails_file = pathlib.Path(allowed_emails_file)
        self.trusted_proxy = tuple(trusted_proxy)
        self.allowed_origin = allowed_origin
        self.ui_config = pathlib.Path(ui_config)

    @classmethod
    def from_env(cls):
        env = os.environ
        proxies = [p.strip() for p in env.get("TRUSTED_PROXY", "").split(",") if p.strip()]
        return cls(
            state_dir=env.get("STATE_DIR", "/state"),
            request_dir=env.get("REQUEST_DIR", "/state/web-requests"),
            allowed_emails_file=env.get("ALLOWED_EMAILS_FILE", "/allowed-emails.txt"),
            trusted_proxy=proxies,
            allowed_origin=env.get("ALLOWED_ORIGIN", ""),
            ui_config=env.get("UI_CONFIG", "/app/ui.json"),
        )

    def warnings(self):
        """안전한 쪽으로 실패하는 빈 설정을 알리는 경고 문구 목록이다."""
        found = []
        if not self.trusted_proxy:
            found.append("TRUSTED_PROXY가 비어 있어 모든 요청을 거절합니다.")
        if not self.allowed_origin:
            found.append("ALLOWED_ORIGIN이 비어 있어 모든 POST 요청을 거절합니다.")
        return found


def read_json(path, limit=MAX_STATE_BYTES):
    """JSON 객체 파일을 읽는다. 없거나 깨졌거나 객체가 아니면 None이다."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
        if len(data) > limit:
            return None
        obj = json.loads(data.decode("utf-8"))
    except (OSError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def load_allowed(cfg):
    """허용 이메일 파일에서 소문자 집합을 만든다. 빈 줄과 # 줄은 건너뛴다."""
    try:
        text = cfg.allowed_emails_file.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return set()
    result = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            result.add(line)
    return result


def text_or_empty(value):
    return value if isinstance(value, str) else ""


def request_key(item):
    return (
        text_or_empty(item.get("action")),
        text_or_empty(item.get("target")),
        text_or_empty(item.get("project")),
        text_or_empty(item.get("service")),
        text_or_empty(item.get("cve")),
    )


def pending_requests(cfg):
    """대기 중인 요청 파일을 id, action, target, project, service, cve만 골라 돌려준다."""
    try:
        names = sorted(n for n in os.listdir(cfg.request_dir) if REQUEST_FILE_RE.match(n))[:100]
    except OSError:
        return []
    found = []
    now = time.time()
    for name in names:
        try:
            # patchd가 지우지 못하고 남은 오래된 파일 때문에 버튼이 계속 꺼지지 않게 1시간 넘은 것은 뺀다.
            if now - os.lstat(cfg.request_dir / name).st_mtime > REQUEST_MAX_AGE:
                continue
        except OSError:
            continue
        data = read_json(cfg.request_dir / name, MAX_BODY)
        if data is None or data.get("id") != name[:-5] or data.get("action") not in ACTIONS:
            continue
        created = data.get("created")
        found.append(
            (
                created if isinstance(created, (int, float)) else 0,
                {
                    "id": data["id"],
                    "action": data["action"],
                    "target": text_or_empty(data.get("target")),
                    "project": text_or_empty(data.get("project")),
                    "service": text_or_empty(data.get("service")),
                    "cve": text_or_empty(data.get("cve")),
                },
            )
        )
    found.sort(key=lambda pair: pair[0])
    return [item for _, item in found]


def read_ui(cfg):
    """화면 설정 파일(장비 이름, 앱 이름, 주의 문구)을 읽는다. 없거나 깨졌거나 크면 빈 객체다."""
    return read_json(cfg.ui_config) or {}


def setup_summary(cfg):
    """setup.json에서 화면에 보낼 최근 점검 항목 5개만 골라 돌려준다. 파일이 없거나 깨졌으면 None이다."""
    data = read_json(cfg.state_dir / "setup.json")
    if data is None:
        return None
    items = data.get("items")
    return {"updated": data.get("updated"), "items": items[:SETUP_STATUS_ITEMS] if isinstance(items, list) else []}


def public_stops(data):
    """중지 기록을 상태 응답에 내보낼 꼴로 돌려준다. 기록마다 email 키를 뺀다(화면은 쓰지 않는다). 읽은 값은 건드리지 않는다."""
    records = data.get("stops") if isinstance(data, dict) else None
    if not isinstance(records, dict):
        return data
    return dict(data, stops={k: ({f: v for f, v in r.items() if f != "email"} if isinstance(r, dict) else r) for k, r in records.items()})


def build_status(cfg, email):
    return {
        "now": int(time.time()),
        "email": email,
        "patch": read_json(cfg.state_dir / "patch.json"),
        "kev": read_json(cfg.state_dir / "kev.json"),
        "images": read_json(cfg.state_dir / "images.json"),
        "packages": read_json(cfg.state_dir / "packages.json"),
        "jobs": read_json(cfg.state_dir / "jobs.json"),
        "acks": read_json(cfg.state_dir / "vuln-acks.json"),
        "stops": public_stops(read_json(cfg.state_dir / "container-stops.json")),
        "versions": read_json(cfg.state_dir / "versions.json"),
        "requests": pending_requests(cfg),
        "setup": setup_summary(cfg),
        "ui": read_ui(cfg),
    }


def parse_ipv4(host):
    """점으로 나뉜 IPv4 문자열을 정수 네 칸으로 돌려준다. 모양이 다르거나 255를 넘는 칸이 있으면 None이다."""
    if not IPV4_RE.match(host):
        return None
    texts = host.split(".")
    # 앞자리 0(010.0.0.1)은 patchd가 거절하므로 여기서도 거절한다. 두 쪽 결과가 같아야 화면이 접수한 요청을 patchd가 받는다.
    if any(str(int(p)) != p for p in texts):
        return None
    parts = [int(p) for p in texts]
    return parts if all(p <= 255 for p in parts) else None


def valid_dns_name(host):
    """DNS 이름 모양을 검사한다. 마지막 라벨이 숫자뿐이면 IPv4 흉내이므로 거절한다."""
    if len(host) > 253:
        return False
    labels = host.split(".")
    return all(DNS_LABEL_RE.match(label) for label in labels) and not labels[-1].isdigit()


def blocked_address(host, octets):
    """내부 주소와 루프백 주소처럼 점검 대상이 될 수 없는 주소인지 본다."""
    if octets is not None:
        return octets[0] in (0, 127) or octets[0] >= 224 or (octets[0] == 169 and octets[1] == 254)
    lowered = host.lower()
    return lowered == "localhost" or lowered.endswith(".localhost")


def validate_setup(payload):
    """setup_check 요청을 검사한다. 통과하면 (None, 정리한 요청)을 돌려준다."""
    if set(payload) - set(SETUP_KEYS):
        return (400, MSG_FORMAT), None
    values = {k: payload.get(k) for k in SETUP_KEYS}
    target, ssh, port = values["target"], values["ssh"], values["port"]
    mode, key, kind, title = values["mode"], values["key"], values["kind"], values["title"]
    if not all(isinstance(v, str) for v in (target, ssh, mode, key, kind, title)):
        return (400, MSG_FORMAT), None
    if not SETUP_TARGET_RE.match(target):
        return (400, MSG_FORMAT), None
    if ssh.count("@") != 1:
        return (400, MSG_FORMAT), None
    user, host = ssh.split("@")
    octets = parse_ipv4(host)
    if not SETUP_USER_RE.match(user) or not (octets is not None or (not IPV4_RE.match(host) and valid_dns_name(host))):
        return (400, MSG_FORMAT), None
    if port is not None and not (type(port) is int and 1 <= port <= 65535):
        return (400, MSG_FORMAT), None
    if mode not in ("server", "version_probe") or key not in ("alias", "patchd") or kind not in ("server", "cloud"):
        return (400, MSG_FORMAT), None
    if mode == "version_probe" and (octets is None or key != "alias" or kind != "server"):
        return (400, MSG_FORMAT), None
    if len(title) > 40 or not title.isprintable() or any(c in TITLE_BAD_CHARS for c in title):
        return (400, MSG_FORMAT), None
    if blocked_address(host, octets):
        return (400, MSG_ADDRESS), None
    return None, {"action": "setup_check", "target": target, "ssh": ssh, "port": port, "mode": mode, "key": key, "kind": kind, "title": title}


def number_or_none(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def setup_busy(cfg, now=None):
    """다른 서버 점검이 진행 중인지 본다. 대상과 상관없이 점검은 하나씩만 받는다. 오래된 항목은 막지 않는다."""
    if any(item["action"] == "setup_check" for item in pending_requests(cfg)):
        return True
    now = time.time() if now is None else now
    data = read_json(cfg.state_dir / "setup.json")
    items = (data or {}).get("items")
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        if item.get("status") == "queued":
            created = number_or_none(item.get("created"))
            if created is not None and now - created <= SETUP_QUEUED_TTL:
                return True
        elif item.get("status") == "running":
            started = number_or_none(item.get("started"))
            if started is not None and now - started <= SETUP_RUNNING_TTL:
                return True
    return False


def stop_record_ok(key, rec):
    """중지 기록 하나가 G9 형식인지 본다. 키는 <node>|<project>|<service>이고 하나라도 어긋나면 False다."""
    parts = key.split("|") if isinstance(key, str) else []
    if len(parts) != 3 or not NODE_ID_RE.fullmatch(parts[0]) or not NAME_RE.fullmatch(parts[1]) or not NAME_RE.fullmatch(parts[2]):
        return False
    if not isinstance(rec, dict):
        return False

    # fullmatch로 맞춰 끝 줄바꿈을 받지 않는다(patchd와 같다). 패턴의 ^와 $는 그대로 둔다.
    def text(value, pattern):
        return isinstance(value, str) and pattern.fullmatch(value) is not None

    cves = rec.get("cves")
    return (
        text(rec.get("name"), CONTAINER_RE) and text(rec.get("image"), IMAGE_RE) and text(rec.get("id"), STOP_ID_RE)
        and isinstance(cves, list) and 1 <= len(cves) <= 20 and all(text(c, CVE_RE) for c in cves)
        and type(rec.get("at")) is int and text(rec.get("restart"), RESTART_RE) and text(rec.get("job"), STOP_JOB_RE)
        and ("pending" not in rec or rec["pending"] is True)
    )


def verdict_rows(payload, target, kev):
    """요청의 project, service, cve 형식을 보고 kev.json에서 그 컨테이너의 판정 행을 모은다. (problem, project, service, cve, rows)를 돌려준다."""
    project = payload.get("project")
    service = payload.get("service")
    cve = payload.get("cve")
    if not (isinstance(project, str) and NAME_RE.match(project) and isinstance(service, str) and NAME_RE.match(service)):
        return (400, MSG_FORMAT), None, None, None, None
    if not (isinstance(cve, str) and CVE_RE.match(cve)):
        return (400, MSG_FORMAT), None, None, None, None
    items = (kev or {}).get("items")
    item = next((k for k in (items if isinstance(items, list) else []) if isinstance(k, dict) and k.get("cve") == cve), None)
    if item is None:
        return (400, MSG_CVE), None, None, None, None
    verdicts = item.get("verdicts")
    verdict = verdicts.get(target) if isinstance(verdicts, dict) else None
    if not isinstance(verdict, dict):
        return (400, MSG_TARGET), None, None, None, None
    judged = [
        c
        for c in (verdict.get("containers") if isinstance(verdict.get("containers"), list) else [])
        if isinstance(c, dict) and c.get("project") == project and c.get("service") == service
    ]
    if not judged:
        return (400, MSG_CONTAINER), None, None, None, None
    return None, project, service, cve, judged


def validate_stop(payload, target, kev, clean):
    """container_stop 요청을 검사한다. 판정 행이 정확히 하나이고 vulnerable이며 stoppable일 때만 받는다."""
    problem, project, service, cve, judged = verdict_rows(payload, target, kev)
    if problem is not None:
        return problem, None
    row = judged[0]
    if len(judged) != 1 or not (row.get("state") == "vulnerable" and row.get("stoppable") is True):
        return (400, MSG_DISABLED), None
    clean["project"] = project
    clean["service"] = service
    clean["cve"] = cve
    return None, clean


def validate_start(payload, target, stops, clean):
    """container_start 요청을 검사한다. 확정된 중지 기록이 있고 그 기록의 cves에 요청 cve가 있을 때만 받는다."""
    project = payload.get("project")
    service = payload.get("service")
    cve = payload.get("cve")
    if not (isinstance(project, str) and NAME_RE.match(project) and isinstance(service, str) and NAME_RE.match(service)):
        return (400, MSG_FORMAT), None
    if not (isinstance(cve, str) and CVE_RE.match(cve)):
        return (400, MSG_FORMAT), None
    records = (stops or {}).get("stops")
    key = "%s|%s|%s" % (target, project, service)
    rec = records.get(key) if isinstance(records, dict) else None
    if not stop_record_ok(key, rec):
        return (400, MSG_CONTAINER), None
    if rec.get("pending") is True:
        return (400, MSG_DISABLED), None
    if cve not in rec["cves"]:
        return (400, MSG_CVE), None
    clean["project"] = project
    clean["service"] = service
    clean["cve"] = cve
    return None, clean


def validate_retag(payload, target, images, kev, clean):
    """image_retag 요청을 검사한다. kev.json 판정이 그 컨테이너의 태그 변경을 허용할 때만 받는다. 목표 태그는 요청에 담지 않는다.

    mode가 없으면 같은 갈래 수정판(retag, fix)을 따르고 mode가 "next"이면 다른 갈래 기준(retag_next, fix_next)을 따른다.
    """
    if "mode" in payload and payload["mode"] != "next":
        return (400, MSG_FORMAT), None
    mode = payload.get("mode")
    problem, project, service, cve, judged = verdict_rows(payload, target, kev)
    if problem is not None:
        return problem, None
    # 같은 컨테이너의 판정 행이 둘 이상이면 어느 행을 따를지 정할 수 없어 거절한다(patchd 실행기도 같은 규칙이다).
    row = judged[0]
    if mode == "next":
        allowed = row.get("state") == "vulnerable" and row.get("retag_next") is True and isinstance(row.get("fix_next"), str) and row["fix_next"].strip()
    else:
        allowed = (
            row.get("state") == "vulnerable" and row.get("pinned") is True and row.get("retag") is True
            and isinstance(row.get("fix"), str) and row["fix"].strip()
        )
    if len(judged) != 1 or not allowed:
        return (400, MSG_DISABLED), None
    nodes = (images or {}).get("nodes")
    node = nodes.get(target) if isinstance(nodes, dict) else None
    containers = node.get("containers") if isinstance(node, dict) else None
    found = [
        c
        for c in (containers if isinstance(containers, list) else [])
        if isinstance(c, dict) and c.get("project") == project and c.get("service") == service
    ]
    if not found:
        return (400, MSG_CONTAINER), None
    if not any(c.get("status") in IMAGE_OK for c in found):
        return (400, MSG_DISABLED), None
    clean["project"] = project
    clean["service"] = service
    clean["cve"] = cve
    if mode == "next":
        clean["mode"] = "next"
    return None, clean


def validate(payload, patch, images, kev=None, acks=None, stops=None):
    """요청을 지금 상태 파일과 버튼 활성 규칙에 맞춰 검사한다. 통과하면 (None, 정리한 요청)을 돌려준다."""
    if not isinstance(payload, dict):
        return (400, MSG_FORMAT), None
    action = payload.get("action")
    target = payload.get("target")
    if not isinstance(action, str) or action not in ACTIONS:
        return (400, MSG_ACTION), None
    if action == "setup_check":
        return validate_setup(payload)
    allowed_keys = {"action", "target"}
    if action in SERVICE_ACTIONS:
        allowed_keys |= {"project", "service"}
    if action in VULN_ACTIONS or action in ("image_retag", "container_stop", "container_start"):
        allowed_keys |= {"cve"}
    if action == "image_retag":
        allowed_keys |= {"mode"}
    if set(payload) - allowed_keys or not isinstance(target, str):
        return (400, MSG_FORMAT), None
    clean = {"action": action, "target": target}

    if action == "rescan":
        if target != "all":
            return (400, MSG_TARGET), None
        return None, clean

    if action in VULN_ACTIONS:
        cve = payload.get("cve")
        if not (isinstance(cve, str) and CVE_RE.match(cve)):
            return (400, MSG_FORMAT), None
        items = (kev or {}).get("items")
        item = next((k for k in (items if isinstance(items, list) else []) if isinstance(k, dict) and k.get("cve") == cve), None)
        if item is None:
            return (400, MSG_CVE), None
        nodes = item.get("nodes")
        if not (isinstance(nodes, list) and target in nodes):
            return (400, MSG_TARGET), None
        acked = isinstance((acks or {}).get("acks"), dict) and (target + "|" + cve) in acks["acks"]
        if action == "vuln_ack" and acked:
            return (409, MSG_ACKED), None
        if action == "vuln_unack" and not acked:
            return (400, MSG_NOT_ACKED), None
        clean["cve"] = cve
        return None, clean

    if action == "image_retag":
        return validate_retag(payload, target, images, kev, clean)

    if action == "container_stop":
        return validate_stop(payload, target, kev, clean)

    if action == "container_start":
        return validate_start(payload, target, stops, clean)

    if action == "image_update":
        project = payload.get("project")
        service = payload.get("service")
        if not (isinstance(project, str) and NAME_RE.match(project) and isinstance(service, str) and NAME_RE.match(service)):
            return (400, MSG_FORMAT), None
        nodes = (images or {}).get("nodes")
        node = nodes.get(target) if isinstance(nodes, dict) else None
        if not isinstance(node, dict):
            return (400, MSG_TARGET), None
        containers = node.get("containers")
        found = [
            c
            for c in (containers if isinstance(containers, list) else [])
            if isinstance(c, dict) and c.get("project") == project and c.get("service") == service
        ]
        if not found:
            return (400, MSG_CONTAINER), None
        if not any(c.get("status") in IMAGE_OK for c in found):
            return (400, MSG_DISABLED), None
        clean["project"] = project
        clean["service"] = service
        return None, clean

    nodes = (patch or {}).get("nodes")
    node = nodes.get(target) if isinstance(nodes, dict) else None
    if not isinstance(node, dict):
        return (400, MSG_TARGET), None
    if node.get("scan_ok") is not True:
        return (400, MSG_DISABLED), None
    if action == "os_security" and node.get("os") == "apt":
        if node.get("uu_installed") is not True or node.get("auto_reboot") is True:
            return (400, MSG_DISABLED), None
    return None, clean


def is_duplicate(clean, cfg, jobs):
    """같은 요청이 대기 중이거나 실행 중인지 본다. 서비스 동작은 cve와 동작이 달라도 같은 서비스에 하나만 받는다."""
    if clean["action"] in SERVICE_ACTIONS:
        where = (clean["target"], clean.get("project"), clean.get("service"))

        def same(item):
            return item.get("action") in SERVICE_ACTIONS and (item.get("target"), item.get("project"), item.get("service")) == where
    else:
        key = request_key(clean)

        def same(item):
            return request_key(item) == key

    if any(same(item) for item in pending_requests(cfg)):
        return True
    items = (jobs or {}).get("jobs")
    for job in items if isinstance(items, list) else []:
        if isinstance(job, dict) and job.get("status") in ACTIVE_JOB and same(job):
            return True
    return False


def write_request(cfg, email, clean):
    """요청 파일을 임시 파일에 쓴 뒤 이름을 바꿔 놓는다. 만든 요청 번호를 돌려준다."""
    directory = cfg.request_dir
    for _ in range(10):
        request_id = secrets.token_hex(6)
        final = directory / (request_id + ".json")
        if not final.exists():
            break
    else:
        raise OSError("요청 번호를 만들지 못했습니다")
    record = {"id": request_id}
    record.update(clean)
    record["email"] = email
    record["created"] = int(time.time())
    fd, tmp = tempfile.mkstemp(dir=str(directory), prefix=".req-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False))
        os.chmod(tmp, 0o644)
        os.replace(tmp, final)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return request_id


class Handler(BaseHTTPRequestHandler):
    config = Config()
    timeout = 15
    server_version = "patch"
    sys_version = ""
    _log_email = "-"
    _log_note = ""

    # 응답 보내기

    def end_headers(self):
        self.send_header("Content-Security-Policy", "frame-ancestors 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _send(self, code, body, ctype, note=""):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self._log_note = note
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj, note=""):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", note)

    def _error(self, code, message, note):
        self._json(code, {"error": message}, note)

    def _redirect(self, location):
        self._log_note = "이동"
        self.send_response(301)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # 요청 확인

    def _path(self):
        """접두사를 뗀 경로를 돌려준다. 접두사가 아니면 None, 슬래시 없는 접두사는 빈 문자열이다."""
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == PREFIX:
            return ""
        if path.startswith(PREFIX + "/"):
            return path[len(PREFIX):]
        return None

    def _trusted(self):
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip in self.config.trusted_proxy

    def _guard(self, need_email):
        """게이트를 지난 요청인지 확인한다. 통과하면 이메일(필요 없으면 빈 문자열)을 돌려주고 막으면 응답을 보내고 None이다."""
        if not self._trusted():
            self._error(403, MSG_FORBIDDEN, "거절:신뢰하지 않는 주소")
            return None
        email = (self.headers.get("X-Forwarded-Email") or "").strip().lower()
        self._log_email = re.sub(r"[^\x21-\x7e]", "?", email)[:80] or "-"
        if not need_email:
            return email
        if not email:
            self._error(403, MSG_NO_EMAIL, "거절:이메일 없음")
            return None
        if email not in load_allowed(self.config):
            self._error(403, MSG_BAD_EMAIL, "거절:허용 안 된 이메일")
            return None
        return email

    def do_GET(self):  # noqa: N802
        path = self._path()
        # 상태 정보와 화면은 게이트 밖으로 새면 안 되므로 경로와 상관없이 신뢰 주소부터 본다.
        email = self._guard(need_email=path == "/api/status")
        if email is None:
            return
        if path == "":
            self._redirect(PREFIX + "/")
        elif path == "/":
            try:
                page = PAGE.read_bytes()
            except OSError:
                self._error(500, MSG_SAVE, "오류:화면 파일")
                return
            self._send(200, page, "text/html; charset=utf-8", "화면")
        elif path == "/api/status":
            self._json(200, build_status(self.config, email), "상태")
        else:
            self._error(404, MSG_NOT_FOUND, "없는 경로")

    def do_POST(self):  # noqa: N802
        path = self._path()
        email = self._guard(need_email=True)
        if email is None:
            return
        if path != "/api/request":
            self._error(404, MSG_NOT_FOUND, "없는 경로")
            return
        cfg = self.config
        if not cfg.allowed_origin or self.headers.get("Origin") != cfg.allowed_origin:
            self._error(403, MSG_ORIGIN, "거절:Origin")
            return
        if not (self.headers.get("Content-Type") or "").strip().lower().startswith("application/json"):
            self._error(415, MSG_CTYPE, "거절:Content-Type")
            return
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._error(411, MSG_LENGTH, "거절:길이 없음")
            return
        try:
            length = int(raw_length)
        except ValueError:
            self._error(400, MSG_FORMAT, "거절:길이 형식")
            return
        if length < 0:
            self._error(400, MSG_FORMAT, "거절:길이 형식")
            return
        if length > MAX_BODY:
            self._error(413, MSG_TOO_BIG, "거절:4KB 초과")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, RecursionError):
            self._error(400, MSG_FORMAT, "거절:JSON 오류")
            return
        with WRITE_LOCK:
            problem, clean = validate(
                payload, read_json(cfg.state_dir / "patch.json"), read_json(cfg.state_dir / "images.json"),
                read_json(cfg.state_dir / "kev.json"), read_json(cfg.state_dir / "vuln-acks.json"),
                read_json(cfg.state_dir / "container-stops.json"))
            if problem is not None:
                self._error(problem[0], problem[1], "거절:검증")
                return
            if clean["action"] == "setup_check":
                if setup_busy(cfg):
                    self._error(409, MSG_SETUP_BUSY, "거절:점검 중")
                    return
            elif is_duplicate(clean, cfg, read_json(cfg.state_dir / "jobs.json")):
                self._error(409, MSG_DUP, "거절:중복")
                return
            try:
                request_id = write_request(cfg, email, clean)
            except OSError:
                self._error(500, MSG_SAVE, "오류:저장")
                return
        self._json(201, {"ok": True, "id": request_id}, "접수 " + request_id)

    # 로그: 시각, 이메일, 경로, 결과를 한 줄로 표준 출력에 남긴다.

    def log_request(self, code="-", size="-"):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        path = re.sub(r"[^\x21-\x7e]", "?", self.path.split("?", 1)[0])[:120]
        print("%s %s %s %s %s %s" % (stamp, self._log_email, self.command, path, code, self._log_note), flush=True)

    def log_message(self, fmt, *args):  # noqa: A002
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def make_server(cfg, host="0.0.0.0", port=8080):
    handler = type("BoundHandler", (Handler,), {"config": cfg})
    server_class = type("PatchServer", (ThreadingHTTPServer,), {"request_queue_size": 64, "daemon_threads": True})
    return server_class((host, port), handler)


if __name__ == "__main__":
    _cfg = Config.from_env()
    for _line in _cfg.warnings():
        print("경고: " + _line, file=sys.stderr, flush=True)
    make_server(_cfg, "0.0.0.0", int(os.environ.get("PORT", "8080"))).serve_forever()
