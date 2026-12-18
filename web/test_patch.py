"""patch.py 시험. 서버를 127.0.0.1의 임의 포트로 띄워 http.client로 요청한다.

실행: python3 -I test_patch.py
"""
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import patch  # noqa: E402

ORIGIN = "https://home.example.com"
EMAIL = "Owner@Example.com"
HEADERS = {"X-Forwarded-Email": "owner@example.com", "Origin": ORIGIN, "Content-Type": "application/json"}

PATCH_JSON = {
    "generated_at": 1700000000,
    "nodes": {
        "edge": {"os": "apt", "scan_ok": True, "uu_installed": True, "auto_reboot": False, "packages": []},
        "db1": {"os": "apt", "scan_ok": True, "uu_installed": False, "auto_reboot": False, "packages": []},
        "web2": {"os": "apt", "scan_ok": True, "uu_installed": True, "auto_reboot": True, "packages": []},
        "legacy": {"os": "apt", "scan_ok": True, "packages": []},
        "web1": {"os": "dnf", "scan_ok": True, "packages": []},
        "broken": {"os": "apt", "scan_ok": False, "error": "ssh 실패", "uu_installed": True, "auto_reboot": False},
    },
}
KEV_JSON = {"catalog_version": "x", "days": 30, "generated_at": 1, "items": [
    {"cve": "CVE-2024-10441", "matched": True, "nodes": ["nas"], "software": ["Synology DSM"], "os_package": False},
    {"cve": "CVE-2026-123158", "matched": True, "nodes": ["edge", "web1"], "software": ["OpenSSH"], "os_package": True},
    {"cve": "CVE-2026-100001", "matched": False, "nodes": []},
]}


def container(name, project, service, status, caution=False):
    return {"name": name, "image": "img:1", "image_id": "sha256:1", "project": project, "service": service, "status": status, "caution": caution, "note": ""}


IMAGES_JSON = {
    "generated_at": 1700000000,
    "nodes": {
        "web2": {"scan_ok": True, "error": "", "containers": [
            container("iot-mqtt-1", "shop-app", "mosquitto", "update_available"),
            container("iot-db-1", "shop-app", "db", "up_to_date"),
            container("iot-x-1", "shop-app", "unk", "unknown"),
            container("iot-r-1", "shop-app", "limited", "rate_limited"),
            container("guard-1", "guard", "guard", "local_build"),
            container("pi-1", "pi", "portainer", "no_compose"),
            container("gw-1", "stack", "gateway", "portainer_stack", True),
            container("pin-1", "pin", "pinned", "pinned"),
        ]},
        "mgmt": {"scan_ok": True, "error": "", "containers": [container("home-1", "homepage", "homepage", "update_available")]},
    },
}


# 공개 저장소 비밀 검사가 문서용이 아닌 IP 모양을 걸러 내므로 시험용 주소는 밑줄로 쓰고 점으로 바꿔 쓴다.
A = lambda text: text.replace("_", ".")  # noqa: E731
ABSENT = object()  # 요청 본문이나 기록에서 키를 빼라는 표시다.
SETUP_GOOD = {"action": "setup_check", "target": "web9", "ssh": "deploy@192.0.2.10", "port": 2200, "mode": "server", "key": "patchd", "kind": "server", "title": "예제 서버"}


def write_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


class PatchServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="patch-test-"))
        self.state = self.tmp / "state"
        self.requests = self.state / "web-requests"
        self.requests.mkdir(parents=True)
        write_json(self.state / "patch.json", PATCH_JSON)
        write_json(self.state / "kev.json", KEV_JSON)
        write_json(self.state / "images.json", IMAGES_JSON)
        write_json(self.state / "jobs.json", {"updated_at": 1, "paused": False, "jobs": []})
        self.allowed = self.tmp / "allowed-emails.txt"
        self.allowed.write_text("# comment\n\n  " + EMAIL + "  \nother@example.com\n", encoding="utf-8")
        self.cfg = patch.Config(
            state_dir=self.state, request_dir=self.requests, allowed_emails_file=self.allowed,
            trusted_proxy=["127.0.0.1"], allowed_origin=ORIGIN, ui_config=self.tmp / "ui.json")
        self.out = io.StringIO()
        self.old_stdout = sys.stdout
        sys.stdout = self.out  # 요청 로그가 시험 출력에 섞이지 않게 모은다.
        self.start()

    def start(self):
        self.server = patch.make_server(self.cfg, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        sys.stdout = self.old_stdout
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            data = raw if raw is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
            conn.request(method, path, body=data, headers=headers if headers is not None else {})
            resp = conn.getresponse()
            text = resp.read()
            return resp, text
        finally:
            conn.close()

    def post(self, body, headers=None, raw=None):
        merged = dict(HEADERS)
        if headers is not None:
            merged.update(headers)
        merged = {k: v for k, v in merged.items() if v is not None}
        resp, text = self.call("POST", "/patch/api/request", body, merged, raw)
        try:
            return resp, json.loads(text)
        except ValueError:
            return resp, text

    def get(self, path, headers=None):
        merged = {"X-Forwarded-Email": "owner@example.com"}
        if headers is not None:
            merged.update(headers)
        merged = {k: v for k, v in merged.items() if v is not None}
        return self.call("GET", path, None, merged)

    def request_files(self):
        return sorted(p for p in self.requests.iterdir() if p.name.endswith(".json"))

    def leftovers(self):
        return sorted(p.name for p in self.requests.iterdir())

    # 신뢰하지 않는 주소

    def test_untrusted_ip_is_forbidden_for_every_method(self):
        self.cfg.trusted_proxy = ("10.9.9.9",)  # 서버는 요청마다 같은 설정 객체를 읽는다.
        for path in ("/patch/", "/patch", "/patch/api/status", "/patch/nothing"):
            resp, body = self.get(path)
            self.assertEqual(resp.status, 403, path)
            self.assertEqual(json.loads(body)["error"], patch.MSG_FORBIDDEN)
        resp, body = self.post({"action": "rescan", "target": "all"})
        self.assertEqual(resp.status, 403)
        self.assertEqual(body["error"], patch.MSG_FORBIDDEN)
        self.assertEqual(self.leftovers(), [])

    def test_trusted_proxy_accepts_several_addresses(self):
        cfg = patch.Config(trusted_proxy=["10.0.0.1", "127.0.0.1"])
        self.assertEqual(cfg.trusted_proxy, ("10.0.0.1", "127.0.0.1"))
        os.environ["TRUSTED_PROXY"] = " 10.0.0.1 , 10.0.0.2 ,"
        try:
            self.assertEqual(patch.Config.from_env().trusted_proxy, ("10.0.0.1", "10.0.0.2"))
        finally:
            del os.environ["TRUSTED_PROXY"]

    def test_without_environment_everything_is_refused(self):
        names = ("TRUSTED_PROXY", "ALLOWED_ORIGIN", "UI_CONFIG")
        saved = {n: os.environ.pop(n) for n in names if n in os.environ}
        try:
            for cfg in (patch.Config(state_dir=self.state, request_dir=self.requests, allowed_emails_file=self.allowed),
                        patch.Config.from_env()):
                self.assertEqual((cfg.trusted_proxy, cfg.allowed_origin), ((), ""))
                self.assertEqual(str(cfg.ui_config), "/app/ui.json")
            cfg = patch.Config(state_dir=self.state, request_dir=self.requests, allowed_emails_file=self.allowed)
        finally:
            os.environ.update(saved)
        self.cfg = cfg
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        self.start()
        for path in ("/patch/", "/patch/api/status"):
            resp, body = self.get(path)
            self.assertEqual(resp.status, 403, path)
            self.assertEqual(json.loads(body)["error"], patch.MSG_FORBIDDEN)
        resp, body = self.post({"action": "rescan", "target": "all"})
        self.assertEqual((resp.status, body["error"]), (403, patch.MSG_FORBIDDEN))
        self.assertEqual(self.leftovers(), [])

    def test_empty_origin_rejects_post_even_from_trusted_address(self):
        self.cfg.allowed_origin = ""
        for origin in (None, "", "null"):
            headers = {"Origin": origin}
            resp, body = self.post({"action": "rescan", "target": "all"}, headers)
            self.assertEqual((resp.status, body["error"]), (403, patch.MSG_ORIGIN), origin)
        self.assertEqual(self.leftovers(), [])

    def test_config_warns_about_empty_trust_settings(self):
        ok = patch.Config(trusted_proxy=["127.0.0.1"], allowed_origin=ORIGIN)
        self.assertEqual(ok.warnings(), [])
        self.assertEqual(len(patch.Config(allowed_origin=ORIGIN).warnings()), 1)
        self.assertEqual(len(patch.Config(trusted_proxy=["127.0.0.1"]).warnings()), 1)
        both = patch.Config().warnings()
        self.assertEqual(len(both), 2)
        self.assertIn("TRUSTED_PROXY", both[0])
        self.assertIn("ALLOWED_ORIGIN", both[1])

    # GET

    def test_request_log_line(self):
        self.post({"action": "os_all", "target": "edge"})
        self.post({"action": "os_all", "target": "edge"})
        self.post({"action": "os_all", "target": "edge"}, {"Origin": "https://evil.example"})
        lines = [l for l in self.out.getvalue().splitlines() if l]
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertRegex(line, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d owner@example\.com POST /patch/api/request \d{3} ")
        self.assertIn(" 201 접수 ", lines[0])
        self.assertIn(" 409 거절:중복", lines[1])
        self.assertIn(" 403 거절:Origin", lines[2])

    def test_page_and_headers(self):
        resp, text = self.get("/patch/")
        self.assertEqual(resp.status, 200)
        self.assertIn("text/html", resp.getheader("Content-Type"))
        self.assertIn("패치와 업데이트", text.decode("utf-8"))
        self.assertEqual(resp.getheader("Content-Security-Policy"), "frame-ancestors 'self'")
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")

    def test_headers_on_error_and_redirect(self):
        for resp, _ in (self.get("/patch/nothing"), self.call("POST", "/patch/api/request", None, {}, raw=b"{}")):
            self.assertEqual(resp.getheader("Content-Security-Policy"), "frame-ancestors 'self'")
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")

    def test_redirect_without_slash(self):
        resp, _ = self.get("/patch")
        self.assertEqual(resp.status, 301)
        self.assertEqual(resp.getheader("Location"), "/patch/")
        self.assertEqual(resp.getheader("Content-Security-Policy"), "frame-ancestors 'self'")

    def test_unknown_paths_are_404(self):
        self.assertEqual(self.get("/")[0].status, 404)
        self.assertEqual(self.get("/patch/api/nothing")[0].status, 404)
        self.assertEqual(self.get("/patchx/")[0].status, 404)
        resp, _ = self.call("POST", "/patch/api/other", None, dict(HEADERS), raw=b"{}")
        self.assertEqual(resp.status, 404)

    def test_status_merges_files_and_lists_pending_requests(self):
        write_json(self.requests / "0123456789ab.json", {
            "id": "0123456789ab", "action": "image_update", "target": "web2", "project": "shop-app",
            "service": "mosquitto", "email": "비밀@x", "created": 5})
        write_json(self.requests / "ffffffffffff.json", {"id": "aaaaaaaaaaaa", "action": "os_all"})  # id 불일치
        (self.requests / "garbage.json").write_text("{", encoding="utf-8")
        resp, text = self.get("/patch/api/status")
        self.assertEqual(resp.status, 200)
        data = json.loads(text)
        self.assertEqual(data["email"], "owner@example.com")
        self.assertIsInstance(data["now"], int)
        self.assertEqual(data["patch"], PATCH_JSON)
        self.assertEqual(data["kev"], KEV_JSON)
        self.assertEqual(data["images"], IMAGES_JSON)
        self.assertFalse(data["jobs"]["paused"])
        self.assertEqual(data["requests"], [
            {"id": "0123456789ab", "action": "image_update", "target": "web2", "project": "shop-app", "service": "mosquitto", "cve": ""}])
        self.assertNotIn("비밀", text.decode("utf-8"))

    def test_status_includes_packages_or_null(self):
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["packages"])
        packages = {"generated_at": 5, "nodes": {"mgmt": {"scanned_at": 5, "sources": {"brew": {"ok": True, "error": "", "count": 1, "dropped": 0}},
                                                         "items": [{"source": "brew", "name": "node", "from": "22.1.0", "to": "22.2.0"}]}}}
        write_json(self.state / "packages.json", packages)
        self.assertEqual(json.loads(self.get("/patch/api/status")[1])["packages"], packages)
        (self.state / "packages.json").write_text("{깨짐", encoding="utf-8")
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["packages"])

    def test_packages_json_is_not_an_action_target(self):
        # packages.json의 노드는 버튼과 요청 허용 목록에 들어가지 않는다. 그 노드 id로는 OS 작업을 요청할 수 없다.
        write_json(self.state / "packages.json", {"generated_at": 5, "nodes": {"mgmt": {"items": []}}})
        resp, _ = self.post({"action": "os_all", "target": "mgmt"})
        self.assertEqual(resp.status, 400)
        self.assertEqual(self.request_files(), [])

    def test_status_missing_or_broken_files_are_null(self):
        (self.state / "images.json").unlink()
        (self.state / "jobs.json").write_text("{깨짐", encoding="utf-8")
        write_json(self.state / "kev.json", ["객체가 아님"])
        data = json.loads(self.get("/patch/api/status")[1])
        self.assertIsNone(data["images"])
        self.assertIsNone(data["jobs"])
        self.assertIsNone(data["kev"])
        self.assertEqual(data["patch"], PATCH_JSON)
        self.assertEqual(data["requests"], [])

    def test_status_requires_allowed_email(self):
        resp, body = self.get("/patch/api/status", {"X-Forwarded-Email": None})
        self.assertEqual(resp.status, 403)
        self.assertEqual(json.loads(body)["error"], patch.MSG_NO_EMAIL)
        resp, body = self.get("/patch/api/status", {"X-Forwarded-Email": "stranger@example.com"})
        self.assertEqual(resp.status, 403)
        self.assertEqual(json.loads(body)["error"], patch.MSG_BAD_EMAIL)
        self.assertNotIn("nodes", body.decode("utf-8"))

    # POST: 게이트

    def test_post_without_email(self):
        resp, body = self.post({"action": "rescan", "target": "all"}, {"X-Forwarded-Email": None})
        self.assertEqual((resp.status, body["error"]), (403, patch.MSG_NO_EMAIL))
        self.assertEqual(self.leftovers(), [])

    def test_post_email_not_allowed(self):
        resp, body = self.post({"action": "rescan", "target": "all"}, {"X-Forwarded-Email": "stranger@example.com"})
        self.assertEqual((resp.status, body["error"]), (403, patch.MSG_BAD_EMAIL))
        self.assertEqual(self.leftovers(), [])

    def test_mixed_case_allowed_email_passes(self):
        # 허용 파일에는 Owner@Example.com(앞뒤 공백 포함)으로 적혀 있고 헤더는 대문자가 섞여 있다.
        resp, body = self.post({"action": "rescan", "target": "all"}, {"X-Forwarded-Email": "OWNER@example.COM"})
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        self.assertEqual(record["email"], "owner@example.com")

    def test_comment_line_is_not_an_allowed_email(self):
        resp, _ = self.post({"action": "rescan", "target": "all"}, {"X-Forwarded-Email": "# comment"})
        self.assertEqual(resp.status, 403)

    def test_missing_allowed_file_denies_everyone(self):
        self.allowed.unlink()
        resp, _ = self.post({"action": "rescan", "target": "all"})
        self.assertEqual(resp.status, 403)

    def test_origin_missing_and_mismatch(self):
        resp, body = self.post({"action": "rescan", "target": "all"}, {"Origin": None})
        self.assertEqual((resp.status, body["error"]), (403, patch.MSG_ORIGIN))
        for bad in ("https://evil.example", ORIGIN + "/", ORIGIN.upper(), "http://home.example.com", "null"):
            resp, body = self.post({"action": "rescan", "target": "all"}, {"Origin": bad})
            self.assertEqual(resp.status, 403, bad)
        self.assertEqual(self.leftovers(), [])

    def test_content_type_must_be_json(self):
        resp, body = self.post({"action": "rescan", "target": "all"}, {"Content-Type": "text/plain"})
        self.assertEqual((resp.status, body["error"]), (415, patch.MSG_CTYPE))
        resp, _ = self.post({"action": "rescan", "target": "all"}, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(resp.status, 415)
        resp, _ = self.post({"action": "rescan", "target": "all"}, {"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(resp.status, 201)

    def test_body_over_4kb(self):
        raw = json.dumps({"action": "rescan", "target": "all", "pad": "x" * 5000}).encode("utf-8")
        resp, body = self.post(None, raw=raw)
        self.assertEqual((resp.status, body["error"]), (413, patch.MSG_TOO_BIG))
        self.assertEqual(self.leftovers(), [])

    def test_body_exactly_at_limit_is_read(self):
        # 4096바이트 본문은 읽는다. 내용이 틀려 검증에서 거절되지만 크기 때문은 아니다.
        raw = json.dumps({"action": "rescan", "target": "all", "pad": "x" * 4000}).encode("utf-8")
        raw = raw + b" " * (4096 - len(raw))
        resp, body = self.post(None, raw=raw)
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT))

    def test_malformed_bodies(self):
        for raw in (b"{", b"", b"\xff\xfe", b"[1,2]", b"\"text\"", b"123", b"null"):
            resp, body = self.post(None, raw=raw)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), raw)

    def test_missing_content_length(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", "/patch/api/request")
            for key, value in HEADERS.items():
                conn.putheader(key, value)
            conn.endheaders()
            resp = conn.getresponse()
            self.assertEqual(resp.status, 411)
        finally:
            conn.close()

    # POST: 검증

    def test_unknown_action(self):
        for action in ("format_disk", "", None, 7, ["rescan"], "RESCAN"):
            resp, body = self.post({"action": action, "target": "all"})
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_ACTION), action)
        self.assertEqual(self.leftovers(), [])

    def test_unknown_targets(self):
        cases = [
            {"action": "rescan", "target": "edge"},
            {"action": "os_all", "target": "nope"},
            {"action": "os_security", "target": "mgmt"},  # patch.json에 없는 노드
            {"action": "reboot", "target": "mgmt"},
            {"action": "image_update", "target": "web1", "project": "shop-app", "service": "mosquitto"},  # images.json에 없는 노드
        ]
        for case in cases:
            resp, body = self.post(case)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_TARGET), case)
        self.assertEqual(self.leftovers(), [])

    def test_target_must_be_string(self):
        for target in (None, 1, ["edge"], {"a": 1}):
            resp, body = self.post({"action": "os_all", "target": target})
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), target)

    def test_unknown_container(self):
        resp, body = self.post({"action": "image_update", "target": "web2", "project": "shop-app", "service": "nothing"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CONTAINER))
        resp, body = self.post({"action": "image_update", "target": "web2", "project": "other", "service": "mosquitto"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CONTAINER))

    def test_bad_names_in_image_update(self):
        for project, service in (("../etc", "x"), ("a b", "x"), ("x", "-bad"), ("x" * 65, "x"), ("shop-app", None), (None, "mosquitto"), ("x;ls", "y")):
            resp, body = self.post({"action": "image_update", "target": "web2", "project": project, "service": service})
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), (project, service))

    def test_image_update_requires_project_and_service(self):
        resp, body = self.post({"action": "image_update", "target": "web2"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT))

    def test_extra_fields_are_refused(self):
        for extra in ({"email": "boss@example.com"}, {"id": "0123456789ab"}, {"created": 1}, {"project": "x"}, {"service": "x"}, {"cve": "CVE-2026-123158"}):
            payload = {"action": "os_all", "target": "edge"}
            payload.update(extra)
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), extra)
        self.assertEqual(self.leftovers(), [])

    def test_buttons_that_must_be_off_are_refused(self):
        cases = [
            {"action": "os_security", "target": "db1"},  # uu_installed false
            {"action": "os_security", "target": "web2"},  # auto_reboot true
            {"action": "os_security", "target": "legacy"},  # uu_installed 필드 없음
            {"action": "os_security", "target": "broken"},  # scan_ok false
            {"action": "os_all", "target": "broken"},
            {"action": "reboot", "target": "broken"},
            {"action": "image_update", "target": "web2", "project": "guard", "service": "guard"},  # local_build
            {"action": "image_update", "target": "web2", "project": "pi", "service": "portainer"},  # no_compose
            {"action": "image_update", "target": "web2", "project": "stack", "service": "gateway"},  # portainer_stack
        ]
        for case in cases:
            resp, body = self.post(case)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_DISABLED), case)
        self.assertEqual(self.leftovers(), [])

    def test_buttons_that_are_on_are_accepted(self):
        cases = [
            {"action": "rescan", "target": "all"},
            {"action": "os_security", "target": "edge"},
            {"action": "os_security", "target": "web1"},  # dnf는 scan_ok만 본다
            {"action": "os_all", "target": "db1"},  # 전체 업데이트는 scan_ok만 본다
            {"action": "os_all", "target": "web2"},
            {"action": "reboot", "target": "edge"},
            {"action": "image_update", "target": "web2", "project": "shop-app", "service": "mosquitto"},
            {"action": "image_update", "target": "web2", "project": "shop-app", "service": "db"},  # up_to_date도 허용
            {"action": "image_update", "target": "web2", "project": "shop-app", "service": "unk"},
            {"action": "image_update", "target": "web2", "project": "shop-app", "service": "limited"},
            {"action": "image_update", "target": "mgmt", "project": "homepage", "service": "homepage"},
        ]
        for case in cases:
            resp, body = self.post(case)
            self.assertEqual(resp.status, 201, (case, body))
        self.assertEqual(len(self.request_files()), len(cases))

    def test_missing_state_files_refuse_requests(self):
        (self.state / "patch.json").unlink()
        (self.state / "images.json").unlink()
        self.assertEqual(self.post({"action": "os_all", "target": "edge"})[0].status, 400)
        self.assertEqual(self.post({"action": "image_update", "target": "web2", "project": "shop-app", "service": "db"})[0].status, 400)
        self.assertEqual(self.post({"action": "rescan", "target": "all"})[0].status, 201)

    # POST: 취약점 조치함 표시

    def write_acks(self, keys):
        write_json(self.state / "vuln-acks.json", {"acks": {k: {"at": 1, "email": "owner@example.com"} for k in keys}})

    def test_vuln_ack_writes_request_with_cve(self):
        resp, body = self.post({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441"})
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        record.pop("created")
        self.assertEqual(record, {"id": body["id"], "action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441", "email": "owner@example.com"})
        self.assertEqual(stat.S_IMODE(self.request_files()[0].stat().st_mode), 0o644)
        # 장비 목록에 없는 nas라도 취약점 항목의 nodes에 있으면 받는다(patch.json과 images.json에 nas가 없다).
        self.assertEqual(self.post({"action": "vuln_ack", "target": "edge", "cve": "CVE-2026-123158"})[0].status, 201)

    def test_vuln_ack_validation(self):
        cases = [
            ({"action": "vuln_ack", "target": "nas"}, 400, patch.MSG_FORMAT),  # cve 없음
            ({"action": "vuln_ack", "target": "nas", "cve": "cve-2024-10441"}, 400, patch.MSG_FORMAT),
            ({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-1"}, 400, patch.MSG_FORMAT),
            ({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441; ls"}, 400, patch.MSG_FORMAT),
            ({"action": "vuln_ack", "target": "nas", "cve": 123}, 400, patch.MSG_FORMAT),
            ({"action": "vuln_ack", "target": "nas", "cve": "CVE-2099-99999"}, 400, patch.MSG_CVE),  # kev.json에 없음
            ({"action": "vuln_ack", "target": "edge", "cve": "CVE-2024-10441"}, 400, patch.MSG_TARGET),  # 그 항목의 nodes에 없음
            ({"action": "vuln_ack", "target": "db1", "cve": "CVE-2026-123158"}, 400, patch.MSG_TARGET),
            ({"action": "vuln_ack", "target": "nas", "cve": "CVE-2026-100001"}, 400, patch.MSG_TARGET),  # nodes가 빈 항목
            ({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441", "project": "x"}, 400, patch.MSG_FORMAT),
            ({"action": "vuln_unack", "target": "nas"}, 400, patch.MSG_FORMAT),
        ]
        for payload, status, message in cases:
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (status, message), payload)
        self.assertEqual(self.leftovers(), [])

    def test_vuln_ack_conflicts_and_unack_rules(self):
        resp, body = self.post({"action": "vuln_unack", "target": "nas", "cve": "CVE-2024-10441"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_NOT_ACKED))
        self.write_acks(["nas|CVE-2024-10441"])
        resp, body = self.post({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441"})
        self.assertEqual((resp.status, body["error"]), (409, patch.MSG_ACKED))
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.post({"action": "vuln_unack", "target": "nas", "cve": "CVE-2024-10441"})[0].status, 201)
        # 다른 장비의 조치함은 이 장비에 영향이 없다.
        self.assertEqual(self.post({"action": "vuln_ack", "target": "edge", "cve": "CVE-2026-123158"})[0].status, 201)

    def test_vuln_request_duplicate_is_409(self):
        payload = {"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441"}
        self.assertEqual(self.post(payload)[0].status, 201)
        resp, body = self.post(payload)
        self.assertEqual((resp.status, body["error"]), (409, patch.MSG_DUP))
        self.assertEqual(len(self.request_files()), 1)
        # 같은 장비의 다른 취약점이나 다른 장비는 중복이 아니다.
        self.assertEqual(self.post({"action": "vuln_ack", "target": "edge", "cve": "CVE-2026-123158"})[0].status, 201)
        self.assertEqual(self.post({"action": "vuln_ack", "target": "web1", "cve": "CVE-2026-123158"})[0].status, 201)

    def test_vuln_with_missing_kev_is_refused(self):
        (self.state / "kev.json").unlink()
        resp, body = self.post({"action": "vuln_ack", "target": "nas", "cve": "CVE-2024-10441"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CVE))

    # POST: 컨테이너 태그 변경(image_retag)

    RETAG = {"action": "image_retag", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}

    def write_retag_state(self, **over):
        """hub1에 취약하고 태그가 고정된 grafana 컨테이너 하나를 둔다. over는 판정 컨테이너 항목의 값을 바꾼다."""
        row = {"name": "secdash-grafana-1", "project": "secdash", "service": "grafana", "image": "grafana/grafana-oss:11.6.0",
               "version": "11.6.0", "state": "vulnerable", "pinned": True, "fix": "11.6.1-security-01", "retag": True, "reason": ""}
        row.update(over)
        item = {"cve": "CVE-2025-4123", "matched": True, "nodes": ["hub1"], "software": ["Grafana"], "os_package": False,
                "verdicts": {"hub1": {"state": "vulnerable", "source": "container", "containers": [row]}}}
        write_json(self.state / "kev.json", {"catalog_version": "x", "days": 30, "generated_at": 1, "items": [item]})
        write_json(self.state / "images.json", {"generated_at": 1, "nodes": {"hub1": {"scan_ok": True, "error": "", "containers": [
            container("secdash-grafana-1", "secdash", "grafana", "up_to_date")]}}})

    def test_image_retag_writes_request_without_target_tag(self):
        self.write_retag_state()
        resp, body = self.post(self.RETAG)
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        record.pop("created")
        self.assertEqual(record, dict(self.RETAG, id=body["id"], email="owner@example.com"))
        self.assertNotIn("fix", record)
        self.assertNotIn("tag", record)

    def test_image_retag_refuses_what_the_verdict_does_not_allow(self):
        cases = [
            ({"retag": False}, patch.MSG_DISABLED),
            ({"fix": None}, patch.MSG_DISABLED),
            ({"fix": ""}, patch.MSG_DISABLED),
            ({"fix": 11}, patch.MSG_DISABLED),
            ({"state": "patched"}, patch.MSG_DISABLED),
            ({"pinned": False}, patch.MSG_DISABLED),
            ({"project": "other"}, patch.MSG_CONTAINER),  # 판정에 같은 project와 service가 없음
        ]
        for over, message in cases:
            self.write_retag_state(**over)
            resp, body = self.post(self.RETAG)
            self.assertEqual((resp.status, body["error"]), (400, message), over)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_refuses_missing_cve_target_kev_and_container(self):
        self.write_retag_state()
        cases = [
            (dict(self.RETAG, cve="CVE-2099-99999"), patch.MSG_CVE),
            (dict(self.RETAG, target="nas"), patch.MSG_TARGET),
            (dict(self.RETAG, service="web"), patch.MSG_CONTAINER),
        ]
        for payload, message in cases:
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (400, message), payload)
        # images.json에 같은 컨테이너가 없거나 상태가 갱신 대상이 아니면 거절한다.
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": []}}})
        self.assertEqual(self.post(self.RETAG)[1]["error"], patch.MSG_CONTAINER)
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": [
            container("secdash-grafana-1", "secdash", "grafana", "pinned")]}}})
        self.assertEqual(self.post(self.RETAG)[1]["error"], patch.MSG_DISABLED)
        (self.state / "kev.json").unlink()
        self.assertEqual(self.post(self.RETAG)[1]["error"], patch.MSG_CVE)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_refuses_bad_format_and_unknown_keys(self):
        self.write_retag_state()
        cases = [
            {k: v for k, v in self.RETAG.items() if k != "cve"},
            {k: v for k, v in self.RETAG.items() if k != "project"},
            {k: v for k, v in self.RETAG.items() if k != "service"},
            dict(self.RETAG, cve="cve-2025-4123"),
            dict(self.RETAG, cve=5),
            dict(self.RETAG, project="a b"),
            dict(self.RETAG, service="g;ls"),
            dict(self.RETAG, tag="11.6.1"),
            dict(self.RETAG, fix="11.6.1-security-01"),
            dict(self.RETAG, image="x:1"),
        ]
        for payload in cases:
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), payload)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_duplicate_is_409_and_so_is_image_update_of_the_same_service(self):
        self.write_retag_state()
        self.assertEqual(self.post(self.RETAG)[0].status, 201)
        resp, body = self.post(self.RETAG)
        self.assertEqual((resp.status, body["error"]), (409, patch.MSG_DUP))
        # 같은 서비스에는 동작이 달라도 하나만 받는다(설계 G6-9). 다른 서비스의 이미지 갱신은 받는다.
        resp, body = self.post({"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"})
        self.assertEqual((resp.status, body["error"]), (409, patch.MSG_DUP))
        self.assertEqual(len(self.request_files()), 1)

    def test_image_retag_requests_show_up_in_status_with_cve(self):
        self.write_retag_state()
        self.post(self.RETAG)
        pending = json.loads(self.get("/patch/api/status")[1])["requests"]
        self.assertEqual([(p["action"], p["project"], p["service"], p["cve"]) for p in pending], [("image_retag", "secdash", "grafana", "CVE-2025-4123")])

    def test_image_retag_judges_the_requested_service_not_another_one(self):
        # 판정에는 grafana만 있고 images.json에는 grafana와 web이 모두 갱신 대상 상태여도 web 요청은 판정 검사에서 거절한다.
        self.write_retag_state()
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": [
            container("secdash-grafana-1", "secdash", "grafana", "up_to_date"),
            container("secdash-web-1", "secdash", "web", "up_to_date")]}}})
        resp, body = self.post(dict(self.RETAG, service="web"))
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CONTAINER))
        self.assertEqual(self.post(self.RETAG)[0].status, 201)

    def test_image_retag_ignores_images_of_other_services_and_projects(self):
        # images.json에 같은 project와 service의 컨테이너가 없고 다른 서비스나 프로젝트만 있으면 찾을 수 없음으로 거절한다.
        self.write_retag_state()
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": [
            container("secdash-web-1", "secdash", "web", "up_to_date"),
            container("other-grafana-1", "other", "grafana", "up_to_date")]}}})
        resp, body = self.post(self.RETAG)
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CONTAINER))
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_refuses_two_verdict_rows_for_one_container(self):
        # 같은 project와 service의 판정 행이 둘 이상이면 하나가 허용이어도 거절한다.
        self.write_retag_state()
        path = self.state / "kev.json"
        kev = json.loads(path.read_text(encoding="utf-8"))
        rows = kev["items"][0]["verdicts"]["hub1"]["containers"]
        for extra in (dict(rows[0], name="secdash-grafana-2"), dict(rows[0], name="secdash-grafana-2", retag=False, fix=None)):
            kev["items"][0]["verdicts"]["hub1"]["containers"] = [rows[0], extra]
            write_json(path, kev)
            resp, body = self.post(self.RETAG)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_DISABLED), extra)
        self.assertEqual(self.leftovers(), [])
        # 일치 행이 하나로 줄면 다시 받는다. 다른 서비스의 행은 세지 않는다.
        kev["items"][0]["verdicts"]["hub1"]["containers"] = [rows[0], dict(rows[0], service="web", retag=False)]
        write_json(path, kev)
        self.assertEqual(self.post(self.RETAG)[0].status, 201)

    # POST: 다른 갈래 태그 변경(mode next)

    NEXT = dict(RETAG, mode="next")

    def write_next_state(self, **over):
        """같은 갈래 수정판은 없고 다른 갈래 기준(fix_next)만 있는 취약한 컨테이너 하나를 둔다."""
        row = {"retag": False, "fix": None, "retag_next": True, "fix_next": "12.0.1", "fix_scope": "minor"}
        row.update(over)
        self.write_retag_state(**row)

    def test_image_retag_next_writes_request_with_mode(self):
        self.write_next_state()
        resp, body = self.post(self.NEXT)
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        record.pop("created")
        self.assertEqual(record, dict(self.NEXT, id=body["id"], email="owner@example.com"))
        self.assertNotIn("fix_next", record)

    def test_image_retag_next_refuses_what_the_verdict_does_not_allow(self):
        cases = [
            ({"retag_next": False}, patch.MSG_DISABLED),
            ({"retag_next": "yes"}, patch.MSG_DISABLED),
            ({"fix_next": None}, patch.MSG_DISABLED),
            ({"fix_next": ""}, patch.MSG_DISABLED),
            ({"fix_next": 12}, patch.MSG_DISABLED),
            ({"state": "patched"}, patch.MSG_DISABLED),
            ({"project": "other"}, patch.MSG_CONTAINER),
        ]
        for over, message in cases:
            self.write_next_state(**over)
            resp, body = self.post(self.NEXT)
            self.assertEqual((resp.status, body["error"]), (400, message), over)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_next_refuses_two_verdict_rows(self):
        self.write_next_state()
        path = self.state / "kev.json"
        kev = json.loads(path.read_text(encoding="utf-8"))
        rows = kev["items"][0]["verdicts"]["hub1"]["containers"]
        kev["items"][0]["verdicts"]["hub1"]["containers"] = [rows[0], dict(rows[0], name="secdash-grafana-2")]
        write_json(path, kev)
        self.assertEqual(self.post(self.NEXT)[1]["error"], patch.MSG_DISABLED)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_next_still_needs_an_updatable_container_status(self):
        self.write_next_state()
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": [
            container("secdash-grafana-1", "secdash", "grafana", "pinned")]}}})
        self.assertEqual(self.post(self.NEXT)[1]["error"], patch.MSG_DISABLED)

    def test_image_retag_mode_value_and_use_on_other_actions(self):
        self.write_next_state()
        for mode in ("prev", "", "NEXT", None, 1, True, ["next"], {"a": 1}):
            resp, body = self.post(dict(self.RETAG, mode=mode))
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), mode)
        # mode가 없는 요청은 retag와 fix를 본다. retag_next만 참인 판정으로는 받지 않고 fix_next로 바뀌지도 않는다.
        resp, body = self.post(self.RETAG)
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_DISABLED))
        # 다른 동작에 mode가 있으면 모양 오류다.
        self.write_stop_state()
        self.write_stops({"hub1|secdash|grafana": self.stop_record()})
        others = [
            {"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana", "mode": "next"},
            {"action": "container_stop", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123", "mode": "next"},
            {"action": "container_start", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123", "mode": "next"},
            {"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123", "mode": "next"},
            {"action": "rescan", "target": "all", "mode": "next"},
        ]
        for payload in others:
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), payload)
        self.assertEqual(self.leftovers(), [])

    def test_image_retag_without_mode_is_unchanged(self):
        self.write_retag_state()
        resp, body = self.post(self.RETAG)
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        self.assertNotIn("mode", record)

    # POST: 컨테이너 중지(container_stop)와 다시 시작(container_start)

    STOP = {"action": "container_stop", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}
    START = dict(STOP, action="container_start")

    def write_stop_state(self, **over):
        """중지할 수 있는 취약한 컨테이너 하나를 둔다. over는 판정 컨테이너 항목의 값을 바꾼다."""
        row = {"retag": False, "fix": None, "stoppable": True}
        row.update(over)
        self.write_retag_state(**row)

    @staticmethod
    def stop_record(**over):
        rec = {"name": "secdash-grafana-1", "image": "grafana/grafana-oss:11.6.0", "id": "a" * 64, "cves": ["CVE-2025-4123"], "at": 1800000000,
               "email": "", "restart": "unless-stopped", "job": "0a1b2c3d4e5f"}
        rec.update(over)
        return {k: v for k, v in rec.items() if v is not ABSENT}

    def write_stops(self, records):
        write_json(self.state / "container-stops.json", {"stops": records})

    def test_container_stop_writes_request(self):
        self.write_stop_state()
        resp, body = self.post(self.STOP)
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        record.pop("created")
        self.assertEqual(record, dict(self.STOP, id=body["id"], email="owner@example.com"))

    def test_container_stop_refuses_what_the_verdict_does_not_allow(self):
        cases = [
            ({"stoppable": False}, patch.MSG_DISABLED),
            ({"stoppable": "yes"}, patch.MSG_DISABLED),
            ({"stoppable": None}, patch.MSG_DISABLED),
            ({"state": "patched"}, patch.MSG_DISABLED),
            ({"state": "unknown"}, patch.MSG_DISABLED),
            ({"project": "other"}, patch.MSG_CONTAINER),
        ]
        for over, message in cases:
            self.write_stop_state(**over)
            resp, body = self.post(self.STOP)
            self.assertEqual((resp.status, body["error"]), (400, message), over)
        self.assertEqual(self.leftovers(), [])

    def test_container_stop_refuses_a_target_that_has_no_verdict(self):
        # 관리 호스트가 아닌 장비에는 컨테이너 판정이 없으므로 대상을 찾을 수 없음으로 거절한다.
        self.write_stop_state()
        resp, body = self.post(dict(self.STOP, target="nas"))
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_TARGET))
        resp, body = self.post(dict(self.STOP, cve="CVE-2099-99999"))
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CVE))
        (self.state / "kev.json").unlink()
        self.assertEqual(self.post(self.STOP)[1]["error"], patch.MSG_CVE)
        self.assertEqual(self.leftovers(), [])

    def test_container_stop_refuses_two_verdict_rows(self):
        self.write_stop_state()
        path = self.state / "kev.json"
        kev = json.loads(path.read_text(encoding="utf-8"))
        rows = kev["items"][0]["verdicts"]["hub1"]["containers"]
        for extra in (dict(rows[0], name="secdash-grafana-2"), dict(rows[0], name="secdash-grafana-2", stoppable=False)):
            kev["items"][0]["verdicts"]["hub1"]["containers"] = [rows[0], extra]
            write_json(path, kev)
            self.assertEqual(self.post(self.STOP)[1]["error"], patch.MSG_DISABLED, extra)
        self.assertEqual(self.leftovers(), [])

    def test_container_stop_refuses_bad_format_and_unknown_keys(self):
        self.write_stop_state()
        cases = [
            {k: v for k, v in self.STOP.items() if k != "cve"},
            {k: v for k, v in self.STOP.items() if k != "project"},
            {k: v for k, v in self.STOP.items() if k != "service"},
            dict(self.STOP, cve="cve-2025-4123"),
            dict(self.STOP, cve=5),
            dict(self.STOP, project="a b"),
            dict(self.STOP, service="g;ls"),
            dict(self.STOP, name="secdash-grafana-1"),
            dict(self.STOP, tag="11.6.1"),
        ]
        for payload in cases:
            resp, body = self.post(payload)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_FORMAT), payload)
        self.assertEqual(self.leftovers(), [])

    def test_container_start_writes_request(self):
        self.write_stops({"hub1|secdash|grafana": self.stop_record()})
        resp, body = self.post(self.START)
        self.assertEqual(resp.status, 201, body)
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        record.pop("created")
        self.assertEqual(record, dict(self.START, id=body["id"], email="owner@example.com"))

    def test_container_start_needs_a_confirmed_matching_record(self):
        key = "hub1|secdash|grafana"
        cases = [
            ({}, patch.MSG_CONTAINER),  # 기록 없음
            ({"hub1|secdash|web": self.stop_record()}, patch.MSG_CONTAINER),  # 다른 서비스의 기록
            ({"nas|secdash|grafana": self.stop_record()}, patch.MSG_CONTAINER),  # 다른 장비의 기록
            ({key: self.stop_record(pending=True)}, patch.MSG_DISABLED),
            ({key: self.stop_record(cves=["CVE-2024-0001"])}, patch.MSG_CVE),
        ]
        for records, message in cases:
            self.write_stops(records)
            resp, body = self.post(self.START)
            self.assertEqual((resp.status, body["error"]), (400, message), records)
        (self.state / "container-stops.json").unlink()
        self.assertEqual(self.post(self.START)[1]["error"], patch.MSG_CONTAINER)
        self.assertEqual(self.leftovers(), [])

    def test_container_start_refuses_records_that_break_the_format(self):
        key = "hub1|secdash|grafana"
        broken = [
            self.stop_record(name="bad name"), self.stop_record(name=ABSENT), self.stop_record(image="x y"), self.stop_record(id="xyz"),
            self.stop_record(id="A" * 64), self.stop_record(cves="CVE-2025-4123"), self.stop_record(cves=[]),
            self.stop_record(cves=["CVE-2025-4123"] * 21), self.stop_record(cves=["bad"]), self.stop_record(at="1800000000"),
            self.stop_record(at=1.5), self.stop_record(at=True), self.stop_record(restart="Always"), self.stop_record(restart="a" * 21),
            self.stop_record(job="xyz"), self.stop_record(job=ABSENT), self.stop_record(pending=False), self.stop_record(pending="true"), "문자열",
        ]
        for rec in broken:
            self.write_stops({key: rec})
            resp, body = self.post(self.START)
            self.assertEqual((resp.status, body["error"]), (400, patch.MSG_CONTAINER), rec)
        for bad_key in ("hub1|bad name|grafana", "hub1|secdash", "HUB|secdash|grafana", "hub1|secdash|grafana|x"):
            self.assertFalse(patch.stop_record_ok(bad_key, self.stop_record()), bad_key)
        # 파일 모양이 깨졌어도 예외 없이 거절한다.
        for content in (["목록"], {"stops": ["목록"]}, {"stops": None}, {"other": 1}):
            write_json(self.state / "container-stops.json", content)
            self.assertEqual(self.post(self.START)[1]["error"], patch.MSG_CONTAINER, content)
        self.assertEqual(self.leftovers(), [])

    def test_container_start_accepts_a_record_with_empty_restart_and_email(self):
        self.write_stops({"hub1|secdash|grafana": self.stop_record(restart="", email="")})
        self.assertEqual(self.post(self.START)[0].status, 201)

    def test_status_includes_stops(self):
        status = lambda: json.loads(self.get("/patch/api/status")[1])
        self.assertIsNone(status()["stops"])
        stops = {"stops": {"hub1|secdash|grafana": self.stop_record(pending=True)}}
        write_json(self.state / "container-stops.json", stops)
        # email 키는 상태 응답에서 뺀다. 파일은 그대로다.
        self.assertEqual(status()["stops"], {"stops": {"hub1|secdash|grafana": self.stop_record(pending=True, email=ABSENT)}})
        self.assertEqual(json.loads((self.state / "container-stops.json").read_text(encoding="utf-8")), stops)
        (self.state / "container-stops.json").write_text("{깨짐", encoding="utf-8")
        self.assertIsNone(status()["stops"])
        write_json(self.state / "container-stops.json", ["객체가 아님"])
        self.assertIsNone(status()["stops"])

    def test_status_leaves_out_the_email_of_every_stop_record(self):
        status = lambda: json.loads(self.get("/patch/api/status")[1])
        self.write_stops({"hub1|secdash|grafana": self.stop_record(email="owner@example.com"),
                          "hub1|secdash|web": self.stop_record(email="other@example.com", pending=True), "hub1|broken": "문자열"})
        got = status()["stops"]["stops"]
        self.assertEqual(sorted(got), ["hub1|broken", "hub1|secdash|grafana", "hub1|secdash|web"])
        self.assertEqual(got["hub1|secdash|grafana"], self.stop_record(email=ABSENT))
        self.assertEqual(got["hub1|secdash|web"], self.stop_record(email=ABSENT, pending=True))
        self.assertEqual(got["hub1|broken"], "문자열")
        self.assertNotIn("example.com", json.dumps(status()["stops"]))

    def test_stop_record_check_refuses_a_trailing_newline(self):
        key = "hub1|secdash|grafana"
        self.assertTrue(patch.stop_record_ok(key, self.stop_record()))
        for bad_key in ("hub1\n|secdash|grafana", "hub1|secdash\n|grafana", "hub1|secdash|grafana\n"):
            self.assertFalse(patch.stop_record_ok(bad_key, self.stop_record()), bad_key)
        for field, value in (("name", "secdash-grafana-1\n"), ("image", "grafana/grafana-oss:11.6.0\n"), ("id", "a" * 64 + "\n"),
                             ("cves", ["CVE-2025-4123\n"]), ("restart", "always\n"), ("job", "0a1b2c3d4e5f\n")):
            self.assertFalse(patch.stop_record_ok(key, self.stop_record(**{field: value})), field)
        self.write_stops({key: self.stop_record(name="secdash-grafana-1\n")})
        self.assertEqual(self.post(self.START)[1]["error"], patch.MSG_CONTAINER)

    def test_one_service_takes_one_job_across_the_four_service_actions(self):
        self.write_retag_state(stoppable=True, retag_next=True, fix_next="12.0.1", fix_scope="minor")
        self.write_stops({"hub1|secdash|grafana": self.stop_record()})
        update = {"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"}
        payloads = {"image_retag": self.RETAG, "image_update": update, "container_stop": self.STOP, "container_start": self.START}
        for first, first_payload in payloads.items():
            for second, second_payload in payloads.items():
                for f in self.request_files():
                    f.unlink()
                self.assertEqual(self.post(first_payload)[0].status, 201, first)
                resp, body = self.post(second_payload)
                self.assertEqual((resp.status, body["error"]), (409, patch.MSG_DUP), (first, second))
                self.assertEqual(len(self.request_files()), 1)
        # 다른 서비스의 요청은 막지 않는다. vuln_ack도 서비스 동작이 아니라 막지 않는다.
        self.assertEqual(self.post({"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"})[0].status, 201)
        write_json(self.state / "images.json", {"nodes": {"hub1": {"scan_ok": True, "containers": [
            container("secdash-grafana-1", "secdash", "grafana", "up_to_date"), container("secdash-web-1", "secdash", "web", "up_to_date")]}}})
        self.assertEqual(self.post(dict(update, service="web"))[0].status, 201)

    def test_running_or_queued_job_of_the_same_service_blocks_the_new_requests(self):
        self.write_stop_state()
        self.write_stops({"hub1|secdash|grafana": self.stop_record()})
        for status, expect in (("queued", 409), ("running", 409), ("done", 201), ("failed", 201)):
            write_json(self.state / "jobs.json", {"updated_at": 1, "paused": False, "jobs": [
                {"id": "j1", "action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana", "status": status}]})
            resp, body = self.post(self.STOP)
            self.assertEqual(resp.status, expect, (status, body))
            for f in self.request_files():
                f.unlink()
        # 같은 장비라도 다른 서비스의 작업은 막지 않는다.
        write_json(self.state / "jobs.json", {"updated_at": 1, "paused": False, "jobs": [
            {"id": "j1", "action": "container_start", "target": "hub1", "project": "secdash", "service": "web", "status": "running"}]})
        self.assertEqual(self.post(self.STOP)[0].status, 201)

    def test_container_requests_show_up_in_status_with_cve(self):
        self.write_stop_state()
        self.post(self.STOP)
        pending = json.loads(self.get("/patch/api/status")[1])["requests"]
        self.assertEqual([(p["action"], p["project"], p["service"], p["cve"]) for p in pending], [("container_stop", "secdash", "grafana", "CVE-2025-4123")])

    def test_actions_include_the_two_container_actions(self):
        self.assertIn("container_stop", patch.ACTIONS)
        self.assertIn("container_start", patch.ACTIONS)
        self.assertEqual(patch.SERVICE_ACTIONS, ("image_update", "image_retag", "container_stop", "container_start"))

    def test_status_includes_acks(self):
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["acks"])
        self.write_acks(["nas|CVE-2024-10441"])
        data = json.loads(self.get("/patch/api/status")[1])
        self.assertEqual(data["acks"], {"acks": {"nas|CVE-2024-10441": {"at": 1, "email": "owner@example.com"}}})
        self.post({"action": "vuln_unack", "target": "nas", "cve": "CVE-2024-10441"})
        pending = json.loads(self.get("/patch/api/status")[1])["requests"]
        self.assertEqual(pending[0]["cve"], "CVE-2024-10441")
        self.assertEqual(pending[0]["action"], "vuln_unack")

    def test_status_includes_versions(self):
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["versions"])
        versions = {"nodes": {"nas": {"kind": "synology_dsm", "product": "Synology DSM", "version": "7.2.2-72806-9", "read_at": 5, "error": ""}}}
        write_json(self.state / "versions.json", versions)
        self.assertEqual(json.loads(self.get("/patch/api/status")[1])["versions"], versions)
        (self.state / "versions.json").write_text("{깨짐", encoding="utf-8")
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["versions"])
        write_json(self.state / "versions.json", ["객체가 아님"])
        self.assertIsNone(json.loads(self.get("/patch/api/status")[1])["versions"])

    def test_status_includes_ui(self):
        status = lambda: json.loads(self.get("/patch/api/status")[1])
        self.assertEqual(status()["ui"], {})  # 파일이 없다.
        ui = {"host_name": "관리 호스트", "devices": {"web1": {"title": "웹 서버", "icon": "cloud", "note": "오래 걸립니다"}},
              "apps": {"shop-app": "쇼핑 앱"}, "cautions": [{"name_prefix": "gw", "text": "주의 문구"}]}
        write_json(self.tmp / "ui.json", ui)
        self.assertEqual(status()["ui"], ui)
        (self.tmp / "ui.json").write_text("{깨짐", encoding="utf-8")
        self.assertEqual(status()["ui"], {})
        write_json(self.tmp / "ui.json", ["객체가 아님"])
        self.assertEqual(status()["ui"], {})
        (self.tmp / "ui.json").write_text(json.dumps({"host_name": "x" * (patch.MAX_STATE_BYTES + 1)}), encoding="utf-8")
        self.assertEqual(status()["ui"], {})  # 크기 제한은 상태 파일과 같다.

    def test_status_ui_is_empty_when_path_is_unreadable(self):
        self.cfg.ui_config = self.tmp  # 디렉터리라 읽을 수 없다.
        self.assertEqual(json.loads(self.get("/patch/api/status")[1])["ui"], {})

    # POST: 중복

    def test_duplicate_of_pending_request_is_409(self):
        payload = {"action": "os_all", "target": "edge"}
        resp, body = self.post(payload)
        self.assertEqual(resp.status, 201)
        resp, body = self.post(payload)
        self.assertEqual((resp.status, body["error"]), (409, patch.MSG_DUP))
        self.assertEqual(len(self.request_files()), 1)
        # 다른 대상이나 다른 동작은 중복이 아니다.
        self.assertEqual(self.post({"action": "os_all", "target": "db1"})[0].status, 201)
        self.assertEqual(self.post({"action": "os_security", "target": "edge"})[0].status, 201)

    def test_pinned_image_is_refused(self):
        resp, body = self.post({"action": "image_update", "target": "web2", "project": "pin", "service": "pinned"})
        self.assertEqual((resp.status, body["error"]), (400, patch.MSG_DISABLED))
        self.assertEqual(self.leftovers(), [])

    def test_stale_request_file_does_not_block(self):
        payload = {"action": "os_all", "target": "edge"}
        self.assertEqual(self.post(payload)[0].status, 201)
        old = time.time() - 3700
        for f in self.request_files():
            os.utime(f, (old, old))
        resp, text = self.get("/patch/api/status")
        self.assertEqual(json.loads(text)["requests"], [])
        self.assertEqual(self.post(payload)[0].status, 201)

    def test_duplicate_image_update_compares_project_and_service(self):
        base = {"action": "image_update", "target": "web2", "project": "shop-app"}
        self.assertEqual(self.post(dict(base, service="mosquitto"))[0].status, 201)
        self.assertEqual(self.post(dict(base, service="mosquitto"))[0].status, 409)
        self.assertEqual(self.post(dict(base, service="db"))[0].status, 201)

    def test_duplicate_of_queued_or_running_job_is_409(self):
        jobs = [
            {"id": "a" * 12, "action": "os_all", "target": "edge", "status": "queued"},
            {"id": "b" * 12, "action": "image_update", "target": "web2", "project": "shop-app", "service": "mosquitto", "status": "running"},
            {"id": "c" * 12, "action": "reboot", "target": "edge", "status": "done"},
            {"id": "d" * 12, "action": "os_security", "target": "edge", "status": "failed"},
        ]
        write_json(self.state / "jobs.json", {"updated_at": 1, "paused": False, "jobs": jobs})
        self.assertEqual(self.post({"action": "os_all", "target": "edge"})[0].status, 409)
        self.assertEqual(self.post({"action": "image_update", "target": "web2", "project": "shop-app", "service": "mosquitto"})[0].status, 409)
        # 끝난 작업은 중복이 아니다.
        self.assertEqual(self.post({"action": "reboot", "target": "edge"})[0].status, 201)
        self.assertEqual(self.post({"action": "os_security", "target": "edge"})[0].status, 201)

    def test_concurrent_identical_requests_make_one_file(self):
        results = []

        def send():
            results.append(self.post({"action": "os_all", "target": "edge"})[0].status)

        threads = [threading.Thread(target=send) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(sorted(results), [201] + [409] * 11)
        self.assertEqual(len(self.request_files()), 1)

    # POST: 정상

    def test_success_writes_request_file(self):
        resp, body = self.post({"action": "image_update", "target": "web2", "project": "shop-app", "service": "mosquitto"})
        self.assertEqual(resp.status, 201)
        self.assertTrue(body["ok"])
        self.assertRegex(body["id"], r"^[0-9a-f]{12}$")
        files = self.request_files()
        self.assertEqual([f.name for f in files], [body["id"] + ".json"])
        self.assertEqual(self.leftovers(), [body["id"] + ".json"])  # 임시 파일이 남지 않는다
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o644)
        record = json.loads(files[0].read_text(encoding="utf-8"))
        created = record.pop("created")
        self.assertIsInstance(created, int)
        self.assertEqual(record, {
            "id": body["id"], "action": "image_update", "target": "web2", "project": "shop-app",
            "service": "mosquitto", "email": "owner@example.com"})
        self.assertEqual(resp.getheader("Content-Security-Policy"), "frame-ancestors 'self'")

    def test_success_without_project_for_other_actions(self):
        resp, body = self.post({"action": "os_all", "target": "edge"})
        record = json.loads(self.request_files()[0].read_text(encoding="utf-8"))
        self.assertEqual(sorted(record), ["action", "created", "email", "id", "target"])
        self.assertEqual(record["target"], "edge")
        self.assertEqual(record["id"], body["id"])

    def test_error_responses_use_only_fixed_messages(self):
        fixed = {v for k, v in vars(patch).items() if k.startswith("MSG_")}
        for payload in ({"action": "<script>alert(1)</script>", "target": "x"}, {"action": "os_all", "target": "<b>x</b>"}):
            resp, body = self.post(payload)
            self.assertIn(body["error"], fixed)
        resp, body = self.post(None, raw=b"{\"action\": <>")
        self.assertIn(body["error"], fixed)

    def test_request_directory_failure_is_500(self):
        shutil.rmtree(self.requests)
        resp, body = self.post({"action": "rescan", "target": "all"})
        self.assertEqual((resp.status, body["error"]), (500, patch.MSG_SAVE))


    # 서버 추가(setup_check) 요청

    def setup_body(self, **change):
        body = dict(SETUP_GOOD)
        body.update(change)
        return {k: v for k, v in body.items() if v is not ABSENT}

    def write_setup(self, items):
        write_json(self.state / "setup.json", {"updated": int(time.time()), "items": items})

    def test_setup_check_accepted_and_written_as_clean(self):
        resp, data = self.post(self.setup_body())
        self.assertEqual(resp.status, 201, data)
        files = self.request_files()
        self.assertEqual(len(files), 1)
        record = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(record["id"], data["id"])
        self.assertEqual(record["email"], "owner@example.com")
        self.assertIsInstance(record["created"], int)
        expected = dict(SETUP_GOOD, id=data["id"], email="owner@example.com", created=record["created"])
        self.assertEqual(record, expected)

    def test_setup_check_accepts_optional_values(self):
        for change in ({"port": ABSENT}, {"port": None}, {"port": 1}, {"port": 65535}, {"title": ""}, {"kind": "cloud"},
                       {"ssh": "deploy@nas.example.com"}, {"ssh": "_svc.a-b@Example.COM"}, {"ssh": "deploy@198.51.100.7"},
                       {"mode": "version_probe", "key": "alias", "ssh": "admin@203.0.113.5", "port": 2222}):
            for path in self.request_files():
                path.unlink()
            resp, data = self.post(self.setup_body(**change))
            self.assertEqual(resp.status, 201, (change, data))

    def test_setup_check_omitted_port_is_saved_as_null(self):
        resp, data = self.post(self.setup_body(port=ABSENT))
        self.assertEqual(resp.status, 201, data)
        self.assertIsNone(json.loads(self.request_files()[0].read_text(encoding="utf-8"))["port"])

    def test_setup_check_rejects_bad_format(self):
        long_title = "가" * 41
        cases = [
            {"extra": 1}, {"project": "x"}, {"target": "Web9"}, {"target": "-web"}, {"target": "a" * 33}, {"target": ""}, {"target": 5},
            {"ssh": "-oProxyCommand=x@h"}, {"ssh": "deploy @192.0.2.10"}, {"ssh": "deploy@192.0.2.10 -v"}, {"ssh": "deploy@192.0.2.10;id"},
            {"ssh": "dep$loy@192.0.2.10"}, {"ssh": "deploy@host`id`"}, {"ssh": "192.0.2.10"}, {"ssh": "a@b@192.0.2.10"}, {"ssh": "@192.0.2.10"},
            {"ssh": "Deploy@192.0.2.10"}, {"ssh": "deploy@192.0.2.10\n"}, {"ssh": "deploy@192.0.2.256"}, {"ssh": "deploy@192.0.2"},
            {"ssh": "deploy@host.123"}, {"ssh": "deploy@example.123"}, {"ssh": "deploy@010.0.0.1"}, {"ssh": "deploy@192.0.2.010"},
            {"ssh": "deploy@0127.0.0.1"}, {"ssh": "deploy@-bad.example.com"}, {"ssh": "deploy@a..example.com"},
            {"ssh": "deploy@" + "a" * 64 + ".example.com"}, {"ssh": "deploy@" + ".".join(["a" * 60] * 5) + ".com"}, {"ssh": 5},
            {"port": 0}, {"port": 70000}, {"port": True}, {"port": "22"}, {"port": 22.0}, {"port": -1},
            {"mode": "other"}, {"mode": None}, {"key": "other"}, {"key": ABSENT}, {"kind": "nas"}, {"kind": ABSENT}, {"title": ABSENT}, {"title": None},
            {"mode": "version_probe", "key": "alias", "ssh": "admin@nas.example.com"},
            {"mode": "version_probe", "key": "patchd"},
            {"mode": "version_probe", "key": "alias", "kind": "cloud"},
            {"title": 'a"b'}, {"title": "a$b"}, {"title": "a\\b"}, {"title": "a#b"}, {"title": "a<b"}, {"title": "a>b"}, {"title": "a'b"},
            {"title": "a`b"}, {"title": long_title}, {"title": "a\nb"},
        ]
        for change in cases:
            resp, data = self.post(self.setup_body(**change))
            self.assertEqual((resp.status, data.get("error")), (400, patch.MSG_FORMAT), change)
        self.assertEqual(self.request_files(), [])
        resp, data = self.post(self.setup_body(title="가" * 40))
        self.assertEqual(resp.status, 201, data)

    def test_setup_check_rejects_internal_addresses(self):
        for host in ("127.0.0.1", A("127_9_9_9"), A("169_254_1_1"), A("0_0_0_0"), A("0_1_2_3"), A("224_0_0_1"), A("239_1_1_1"), A("255_255_255_255"),
                     "localhost", "LocalHost", "a.localhost", "web.LOCALHOST"):
            resp, data = self.post(self.setup_body(ssh="deploy@" + host))
            self.assertEqual((resp.status, data.get("error")), (400, patch.MSG_ADDRESS), host)
        resp, data = self.post(self.setup_body(mode="version_probe", key="alias", ssh="admin@127.0.0.1"))
        self.assertEqual((resp.status, data.get("error")), (400, patch.MSG_ADDRESS))
        self.assertEqual(self.request_files(), [])
        resp, data = self.post(self.setup_body(ssh="deploy@" + A("169_253_1_1")))
        self.assertEqual(resp.status, 201, data)

    def test_setup_check_busy_when_request_file_exists(self):
        resp, _ = self.post(self.setup_body())
        self.assertEqual(resp.status, 201)
        resp, data = self.post(self.setup_body(target="other9"))
        self.assertEqual((resp.status, data.get("error")), (409, patch.MSG_SETUP_BUSY))
        self.assertEqual(len(self.request_files()), 1)

    def test_setup_check_busy_with_fresh_queued_or_running(self):
        now = int(time.time())
        for item in ({"id": "q1", "status": "queued", "created": now - 10}, {"id": "q2", "status": "queued", "created": now - 900 + 30},
                     {"id": "r1", "status": "running", "created": now - 100, "started": now - 5},
                     {"id": "r2", "status": "running", "created": now - 1000, "started": now - 900 + 30}):
            self.write_setup([{"id": "d0", "status": "done", "created": now - 5000}, item])
            resp, data = self.post(self.setup_body())
            self.assertEqual((resp.status, data.get("error")), (409, patch.MSG_SETUP_BUSY), item)
        self.assertEqual(self.request_files(), [])

    def test_setup_check_not_blocked_by_old_or_finished_items(self):
        now = int(time.time())
        for items in ([{"id": "q1", "status": "queued", "created": now - 16 * 60}],
                      [{"id": "r1", "status": "running", "created": now - 30 * 60, "started": now - 16 * 60}],
                      [{"id": "d1", "status": "done", "created": now - 5, "started": now - 4, "finished": now - 1}],
                      [{"id": "f1", "status": "failed", "created": now - 5}, {"id": "x1", "status": "rejected", "created": now - 5},
                       {"id": "e1", "status": "expired", "created": now - 5}],
                      [{"id": "q2", "status": "queued"}, "깨진 항목", {"id": "r2", "status": "running", "started": "방금"}]):
            for path in self.request_files():
                path.unlink()
            self.write_setup(items)
            resp, data = self.post(self.setup_body())
            self.assertEqual(resp.status, 201, (items, data))

    def test_setup_check_ignores_broken_setup_file(self):
        (self.state / "setup.json").write_text("{깨짐", encoding="utf-8")
        resp, data = self.post(self.setup_body())
        self.assertEqual(resp.status, 201, data)
        for path in self.request_files():
            path.unlink()
        write_json(self.state / "setup.json", {"items": "목록 아님"})
        resp, data = self.post(self.setup_body())
        self.assertEqual(resp.status, 201, data)

    def test_setup_check_does_not_change_other_actions(self):
        # 다른 동작의 중복 검사는 그대로이고 setup_check 요청이 있어도 막히지 않는다.
        resp, _ = self.post(self.setup_body())
        self.assertEqual(resp.status, 201)
        resp, _ = self.post({"action": "rescan", "target": "all"})
        self.assertEqual(resp.status, 201)
        resp, data = self.post({"action": "rescan", "target": "all"})
        self.assertEqual((resp.status, data.get("error")), (409, patch.MSG_DUP))

    def test_status_lists_pending_setup_request(self):
        resp, data = self.post(self.setup_body())
        self.assertEqual(resp.status, 201)
        _, text = self.get("/patch/api/status")
        requests = json.loads(text)["requests"]
        self.assertEqual(requests, [{"id": data["id"], "action": "setup_check", "target": "web9", "project": "", "service": "", "cve": ""}])

    def test_status_setup_field_keeps_latest_five(self):
        _, text = self.get("/patch/api/status")
        self.assertIsNone(json.loads(text)["setup"])
        items = [{"id": "i%d" % n, "status": "done"} for n in range(8)]
        write_json(self.state / "setup.json", {"updated": 77, "items": items})
        _, text = self.get("/patch/api/status")
        setup = json.loads(text)["setup"]
        self.assertEqual(setup["updated"], 77)
        self.assertEqual([i["id"] for i in setup["items"]], ["i0", "i1", "i2", "i3", "i4"])
        write_json(self.state / "setup.json", {"updated": 78, "items": "목록 아님"})
        _, text = self.get("/patch/api/status")
        self.assertEqual(json.loads(text)["setup"], {"updated": 78, "items": []})
        write_json(self.state / "setup.json", ["객체 아님"])
        _, text = self.get("/patch/api/status")
        self.assertIsNone(json.loads(text)["setup"])


class PageSourceTest(unittest.TestCase):
    def test_page_does_not_use_html_injection_or_confirm(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertNotRegex(source, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write")
        self.assertNotRegex(source, r"\bconfirm\(")
        self.assertNotRegex(source, r"<script[^>]+src=")
        self.assertIn("credentials: 'same-origin'", source)
        self.assertIn("'Content-Type': 'application/json'", source)
        # 읽기 주기: 실행 중인 작업이 있으면 2초 없으면 5초다.
        self.assertIn("const POLL_IDLE = 5000;", source)
        self.assertIn("const POLL_BUSY = 2000;", source)
        self.assertNotIn("setInterval(", source)
        # 외부 자원은 쓰지 않는다. SVG 요소를 만드는 이름공간 문자열만 주소 모양으로 남는다.
        self.assertEqual(sorted(re.findall(r"https?://[^'\"\s)]+", source)), ["http://www.w3.org/2000/svg", "https://nvd.nist.gov/vuln/detail/"])
        self.assertIn("noopener noreferrer", source)
        self.assertNotRegex(source, r"@import|url\(|<link|<img|<iframe|\bsrc=|\bimport\(")
        self.assertIn("createElementNS", source)
        for text in ("버전 확인으로 해결됨", "수정 버전", "버전 정보가 오래됨", "버전을 읽지 못함"):
            self.assertIn(text, source)
        # 공식 데이터베이스 이미지는 직접 만든 앱처럼 보이지 않게 제품 이름으로 보이고 DB 주의 문구를 붙인다.
        for text in ("(공식 이미지)", "데이터베이스입니다. 업데이트하는 동안 그 앱이 잠깐 DB에 붙지 못합니다", "postgres: 'PostgreSQL'"):
            self.assertIn(text, source)

    def test_page_dark_values_are_the_same_in_both_blocks(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        auto = re.search(r"@media \(prefers-color-scheme: dark\) \{\s*:root:not\(\[data-theme='light'\]\) \{(.*?)\}", source, re.S)
        picked = re.search(r"\n  :root\[data-theme='dark'\] \{(.*?)\}", source, re.S)
        self.assertEqual(auto.group(1).split(), picked.group(1).split())
        self.assertIn("color-scheme:", auto.group(1))
        # 고른 테마는 CSS보다 먼저 붙여야 첫 그림이 번쩍이지 않는다.
        self.assertLess(source.index('id="themeInit"'), source.index("<style>"))
        self.assertEqual(source.count("'patch-theme'"), 2)

    def test_page_explains_caution_and_status_reasons(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        # 장비 이름, 앱 이름, 주의 문구는 화면 파일에 두지 않고 st.ui에서 읽는다.
        for text in ("function ui() { return dict(st?.ui); }", "list(ui().cautions)", "dict(ui().devices)", "dict(ui().apps)",
                     "ui().host_name", "const CAUTION_FALLBACK = '이 앱이 깨지면 화면에 접속하지 못할 수 있습니다.';",
                     "console.warn("):
            self.assertIn(text, source)
        for name in ("const DEVICES", "const DEVICE_ORDER", "const APP_NAMES", "const CAUTION_RULES"):
            self.assertNotIn(name, source)
        for text in ("직접 만든 이미지라 레지스트리에서 새 버전을 받을 수 없습니다", "digest로 고정되어 있어"):
            self.assertIn(text, source)
        for status in ("local_build", "no_compose", "portainer_stack", "pinned", "unknown", "rate_limited"):
            self.assertRegex(source, status + r": '")

    def test_page_builds_host_sentences_from_host_name(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertIn("const DEFAULT_HOST_NAME = '관리 서버';", source)
        self.assertGreaterEqual(source.count("hostName()"), 6)
        self.assertNotRegex(source, r"target === '")  # 장비 이름을 코드에 박지 않는다.
        self.assertIn("deviceInfo(target).note", source)

    def test_page_has_server_add_window(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertRegex(source, r'<button id="addServer"[^>]*>서버 추가</button>')
        self.assertLess(source.index('id="rescan"'), source.index('id="addServer"'))
        self.assertIn("api/request", source)
        for key, label in (("connect", "SSH 접속"), ("sudo", "암호 없는 sudo"), ("systemd_run", "systemd-run"), ("version", "장비 버전")):
            self.assertIn(key + ": '" + label + "'", source)
        for text in ("모두 통과", "고칠 것이 있습니다", "결과를 읽지 못했습니다", "직접 복사하세요", "navigator.clipboard.writeText",
                     "install-cron.sh --sync를 실행하세요", "안내대로 고친 뒤 다시 점검하세요"):
            self.assertIn(text, source)
        self.assertIn("overflow-x:auto", source)

    def test_page_excludes_setup_check_from_job_queue(self):
        source = patch.PAGE.read_text(encoding="utf-8")

        def body(name):
            start = source.index("function " + name + "(")
            return source[start:source.index("\n}\n", start)]
        for name in ("renderProgress", "activeKeys"):
            self.assertIn("setup_check", body(name), name)
        self.assertIn("r.action !== 'setup_check'", body("renderProgress"))
        self.assertIn("r.action !== 'setup_check'", body("activeKeys"))
        schedule = body("schedule")
        self.assertIn("setup_check", schedule)
        self.assertIn("'queued'", schedule)
        self.assertIn("'running'", schedule)

    def test_page_setup_window_keeps_state_between_polls(self):
        source = patch.PAGE.read_text(encoding="utf-8")

        def body(name):
            start = source.index("function " + name + "(")
            return source[start:source.index("\n}\n", start)]
        self.assertIn("setupRefresh();", body("load"))  # 상태를 받을 때마다 창을 갱신한다.
        self.assertIn("if (w.screen === 'input') { setupDrawRecent(); return; }", body("setupRefresh"))  # 입력 칸은 다시 그리지 않는다.
        self.assertIn("status === 'done'", body("setupRefresh"))
        self.assertIn("setupLost(w)", body("setupRefresh"))  # patchd가 받지 못한 요청에서 대기가 끝난다.
        self.assertIn("w.waitKey === waitKey", body("setupDrawWait"))  # 같은 상태면 버튼을 새로 만들지 않는다.
        self.assertIn("Array.isArray(r.checks)", body("setupDrawResult"))
        self.assertIn("!e.isComposing", body("openSetup"))
        self.assertIn("if (setupWin !== w) return;", body("setupSubmit"))
        self.assertIn("String(Number(p)) === p", body("setupErrors"))  # 앞자리 0 IPv4는 patch.py와 patchd처럼 거절한다.
        self.assertIn("overflow-wrap:anywhere", source)

    def test_page_names_container_updates_and_base_images(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertNotIn("앱 업데이트", source)
        for text in ("image_update: '이미지 갱신'", "'컨테이너 업데이트'", "기반 이미지 업데이트", "컨테이너 이미지 ${m.imageUpdates.length}건",
                     "기반 이미지 ${m.baseUpdates.length}건", "직접 만든 앱의 코드가 아니라 그 앱이 쓰는 공식 ${base.product}",
                     "갱신하면 같은 코드로 컨테이너만 다시 만듭니다", "const OFFICIAL_DB"):
            self.assertIn(text, source)
        # 공식 데이터베이스 판정 정규식은 그대로 두고 기반 이미지 판정은 따로 만든다.
        self.assertIn("function baseImage(c)", source)
        self.assertIn("const ref = String(c.image ?? '').replace(/^(docker\\.io\\/)?(library\\/)?/, '');", source)
        for name in ("python", "node", "golang", "ruby", "php", "openjdk", "eclipse-temurin", "alpine", "debian", "ubuntu", "busybox"):
            self.assertRegex(source, r"\b" + re.escape(name) + r"'?: '")

    def test_page_shows_unknown_counts_and_installed_packages(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        for text in ("목록 기준 시각", "countText(null)", "설치 패키지를 일부 조회하지 못", "보류 중인 업데이트 수를 알 수 없",
                     "이름을 표시할 수 없는 항목", "brew upgrade ${plain(i.name)}", "시스템 설정의 소프트웨어 업데이트에서 설치하세요",
                     "설치 패키지 ${m.pkgTotal}건", "Object.keys(dict(dict(st.packages).nodes)).forEach(add);",
                     "const HEARTBEAT_STALE_SECONDS = 480;", "점검 중입니다(최대 10분"):
            self.assertIn(text, source)
        self.assertNotIn("최대 5분", source)
        self.assertNotRegex(source, r"> 180;")
        # 설치 패키지 구역에는 버튼이 없다. 구역 함수 안에서 작업 요청을 보내지 않는다.
        start = source.index("function pkgSection(")
        body = source[start:source.index("\n}\n", start)]
        self.assertNotRegex(body, r"actionButton|ask\(|<button|'button'")
        self.assertLess(source.index("card.append(pkgSection(m))"), source.index("card.append(appSection(m))"))

    def test_page_icons_fall_back_to_server(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertIn("own(ICONS, d.icon) ? d.icon : 'server'", source)


HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const html = fs.readFileSync(process.argv[1], 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
class N {
  constructor(tag) { this.tag = tag; this.kids = []; this.className = ''; this.style = {}; this.attrs = {}; }
  append(...k) { for (const x of k) this.kids.push(typeof x === 'string' ? { text: x } : x); }
  replaceChildren(...k) { this.kids = []; this.append(...k); }
  setAttribute(k, v) { this.attrs[k] = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { (this.handlers = this.handlers || {})[t] = f; }
  get childNodes() { return this.kids; }
  get textContent() { return this.kids.map((k) => (k.text !== undefined ? k.text : k.textContent)).join(' '); }
  set textContent(v) { this.kids = [{ text: String(v) }]; }
}
const slots = {};
const document = {
  querySelector: (sel) => (slots[sel] = slots[sel] || new N('slot')),
  createElement: (tag) => new N(tag), createElementNS: (ns, tag) => new N(tag),
  addEventListener() {}, removeEventListener() {}, body: new N('body'), documentElement: new N('html'),
};
const store = {};
const localStorage = { getItem: (k) => { if (input[0].blockStore) throw new Error('blocked'); return k in store ? store[k] : null; }, setItem: (k, v) => { if (input[0].blockStore) throw new Error('blocked'); store[k] = v; }, removeItem: (k) => { delete store[k]; } };
const net = { replies: [], sent: [] };
const fetch = (url, opt) => {
  if (url !== 'api/request') return new Promise(() => {});
  net.sent.push(JSON.parse(opt.body));
  const status = net.replies.shift();
  if (status === 0) return Promise.reject(new Error('net'));
  return Promise.resolve({ status, json: () => Promise.resolve({ error: 'E' + status }) });
};
const ctx = vm.createContext({ document, window: {}, fetch, localStorage, console, setTimeout, clearTimeout, Date, Math, JSON, Object, Array, Number, String, Set, Promise });
const probe = `
function walk(n, f) { if (n && n.tag) { f(n); n.kids.forEach((k) => walk(k, f)); } }
function vulnButtons(card, cls) {
  const out = [];
  walk(card, (n) => { if (String(n.className) === (cls ?? 'vitem')) walk(n, (b) => { if (b.tag === 'button') out.push(b); }); });
  return out;
}
async function click(state, id, text, cls) {
  st = state;
  const m = buildDevices().find((x) => x.id === id);
  const b = vulnButtons(deviceCard(m), cls).find((x) => x.textContent === text);
  if (!b || b.disabled === true) return { found: !!b, clicked: false };
  askConfirm = async () => true;
  load = async () => {};
  render = () => {};
  await b.handlers.click();
  return { found: true, clicked: true };
}
function probe(state) {
  st = state;
  const devs = buildDevices();
  renderBand(devs);
  const tiles = document.querySelector('#tiles').textContent;
  const tileList = document.querySelector('#tiles').kids.map((t) => ({ cls: t.className, num: t.kids[1].kids[0].textContent, lab: t.kids[1].kids[1].textContent }));
  return { tiles, tileList, devs: devs.map((m) => {
    const card = deviceCard(m);
    const tags = new Set(); const classes = new Set();
    walk(card, (n) => { tags.add(n.tag); String(n.className).split(' ').forEach((c) => classes.add(c)); });
    return { id: m.id, level: m.level, reason: levelReason(m), vulns: m.vulnInfo.map((v) => v.state), base: m.baseUpdates.length,
      images: m.imageUpdates.length, text: card.textContent, tags: [...tags], classes: [...classes],
      buttons: (() => { let c = 0; walk(card, (n) => { if (n.tag === 'button') c += 1; }); return c; })(),
      buttonTexts: (() => { const t = []; walk(card, (n) => { if (n.tag === 'button') t.push(n.textContent); }); return t; })(),
      links: (() => { const t = []; walk(card, (n) => { if (n.tag === 'a') t.push(n.href); }); return t; })(),
      anchors: (() => { const t = []; walk(card, (n) => { if (n.tag === 'a') t.push({ href: n.href, text: n.textContent, target: n.target, rel: n.rel }); }); return t; })(),
      titled: (() => { const t = []; walk(card, (n) => { if (n.title !== undefined && n.tag !== 'button') t.push({ title: n.title, text: n.textContent }); }); return t; })(),
      vulnButtons: vulnButtons(card).map((b) => ({ text: b.textContent, disabled: b.disabled === true, title: b.title ?? '' })),
      stopRows: (() => { const r = []; walk(card, (n) => { if (String(n.className) === 'stoprow') { const b = []; walk(n, (x) => { if (x.tag === 'button') b.push({ text: x.textContent, disabled: x.disabled === true, title: x.title ?? '' }); }); r.push({ text: n.textContent, buttons: b }); } }); return r; })() };
  }) };
}
function ask2(action, target, ctx) { return describe(action, target, ctx); }
function stale(j) { return isStale(j); }
function jobText(state, j) { st = state; return jobAction(j); }
function bulk(state, id, busy) {
  st = state; sending = busy === true;
  const m = buildDevices().find((x) => x.id === id);
  const targets = bulkTargets(m);
  const b = bulkButton(m);
  return { names: targets.map((c) => c.name), button: b ? { text: b.textContent, disabled: b.disabled === true, title: b.title ?? '' } : null, dialog: describeBulk(id, targets), targets };
}
function themeState() { return { attr: document.documentElement.attrs['data-theme'] ?? null, pressed: document.querySelector('#theme').childNodes.filter((b) => b.attrs['aria-pressed'] === 'true').map((b) => b.value) }; }
function pickTheme(v) { if (v) setTheme(v); return { ...themeState(), reread: readTheme() }; }
async function flow(state, id, bulkMode, agree) {
  const m = bulk(state, id);
  const during = [];
  askConfirm = async () => agree;
  load = async () => {};
  render = () => { during.push(sending); };
  if (bulkMode) await askBulk(id, m.targets); else await ask('image_update', id, { container: m.targets[0] });
  return { during, after: sending, msg: document.querySelector('#msg').textContent };
}
function sendAll(state, id) { const b = bulk(state, id); return sendBulk(id, b.targets); }
`;
vm.runInContext(script + '\n' + probe + '\nglobalThis.probe = probe; globalThis.click = click; globalThis.ask2 = ask2; globalThis.stale = stale; globalThis.jobText = jobText; globalThis.euRo = euRo; globalThis.stopMitigated = stopMitigated; globalThis.bulk = bulk; globalThis.pickTheme = pickTheme; globalThis.sendAll = sendAll; globalThis.flow = flow; globalThis.setNow = (v) => { st = v; };\n', ctx);
(async () => {
const out = [];
for (const c of input) out.push(await (async () => {
  if (c.kind === 'click') { net.replies = [201]; net.sent = []; const r = await ctx.click(c.state, c.id, c.text, c.cls); return { ...r, sent: net.sent }; }
  if (c.kind === 'bulk') return ctx.bulk(c.state, c.id, c.busy);
  if (c.kind === 'theme') return ctx.pickTheme(c.value);
  if (c.kind === 'flow') { net.replies = [...c.replies]; net.sent = []; const r = await ctx.flow(c.state, c.id, c.bulk, c.agree); return { ...r, sent: net.sent.length }; }
  if (c.kind === 'send') { net.replies = [...c.replies]; net.sent = []; const r = await ctx.sendAll(c.state, c.id); return { ...r, sent: net.sent }; }
  if (c.kind === 'describe') { ctx.setNow(c.state); return ctx.ask2(c.action, c.target, c.ctx); }
  if (c.kind === 'jobtext') return ctx.jobText(c.state, c.job);
  if (c.kind === 'euro') return ctx.euRo(c.word);
  if (c.kind === 'stopcase') return ctx.stopMitigated(c.node, c.cve, c.item, c.stops);
  if (c.kind === 'stale') { ctx.setNow(c.state); return ctx.stale(c.job); }
  return ctx.probe(c.state);
})());
process.stdout.write(JSON.stringify(out), () => process.exit(0));
})();
"""


def page_state(**over):
    st = {"now": 1_800_000_000, "ui": {}, "patch": None, "images": None, "packages": None, "kev": None, "jobs": {"jobs": []},
          "acks": None, "versions": None, "requests": [], "setup": None}
    st.update(over)
    return st


def os_node(security, other, os="dnf", **extra):
    node = {"scan_ok": True, "error": "", "os": os, "pending": {"security": security, "other": other}, "packages": [],
            "reboot_required": False, "auto_engine": True}
    node.update(extra)
    return node


def image_node(*containers):
    return {"scan_ok": True, "error": "", "containers": list(containers)}


def ctr(name, image, status="update_available"):
    return {"name": name, "image": image, "image_id": "sha256:1", "project": "p", "service": name, "status": status, "caution": False, "note": ""}


def src(ok=True, count=0, error="", dropped=0):
    return {"ok": ok, "error": error, "count": count if ok else None, "dropped": dropped}


def pkg_node(sources, items=(), scanned_at=1_800_000_000 - 60):
    return {"scanned_at": scanned_at, "sources": sources, "items": list(items)}


@unittest.skipUnless(shutil.which("node"), "node가 없어 화면 스크립트를 실행하지 못한다")
class PageBehaviorTest(unittest.TestCase):
    """화면 스크립트(patch.html)를 node로 실제 실행해 판정 규칙을 확인한다. 외부 값은 텍스트 노드로만 들어가는지도 본다."""

    def run_cases(self, cases):
        proc = subprocess.run([shutil.which("node"), "-e", HARNESS, str(patch.PAGE)], input=json.dumps(cases), capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def probe(self, **over):
        return self.run_cases([{"kind": "probe", "state": page_state(**over)}])[0]

    def one(self, node_id, **over):
        return {d["id"]: d for d in self.probe(**over)["devs"]}[node_id]

    def kev(self, node):
        return {"items": [{"cve": "CVE-2026-0001", "matched": True, "nodes": [node], "software": ["OpenSSH"], "os_package": True,
                           "vendor": "v", "product": "OpenSSH", "name": "n", "added": "2026-01-01"}]}

    def patch_of(self, **nodes):
        return {"generated_at": 1_800_000_000 - 60, "nodes": nodes}

    # 컨테이너 판정(patchd container_node_verdicts가 kev 항목의 verdicts[노드]에 붙이는 값)으로 만든 화면 시험용 자료다.
    # 이유 문구는 백엔드가 바꿀 수 있어 시험은 화면 분기를 본다. 문구는 일부만 확인한다.
    def cverdict(self, state="patched", version="13.0.2", pinned=True, reason="", patched_by=None, security_tag=False,
                 affected_max="12.0.0", fixed=None, project="secdash", service="grafana", image=None, fix=None, retag=False, **over):
        image = image or "grafana/grafana-oss:%s" % version
        if state == "patched" and patched_by is None:
            patched_by = "above_max"
        row = {"name": "secdash-grafana-1", "project": project, "service": service, "image": image, "version": version, "state": state,
               "pinned": pinned, "fix": fix, "retag": retag, "reason": reason, "affected_max": affected_max, "patched_by": patched_by,
               "security_tag": security_tag}
        v = {"state": state, "source": "container", "product": "Grafana", "version": version,
             "fixed": list(fixed or []), "read_at": 1_800_000_000 - 60, "reason": reason, "affected_max": affected_max,
             "patched_by": patched_by if state == "patched" else None, "security_tag": security_tag, "containers": [row]}
        v.update(over)
        return v

    def gkev(self, verdict, name="Grafana Open Redirect and Cross-site Scripting (XSS) Vulnerability", node="hub1"):
        item = {"cve": "CVE-2025-4123", "matched": True, "nodes": [node], "software": ["Grafana"], "os_package": False,
                "vendor": "Grafana Labs", "product": "Grafana", "name": name, "added": "2026-01-01"}
        if verdict is not None:
            item["verdicts"] = {node: verdict}
        return {"items": [item]}

    def gimages(self, image="grafana/grafana-oss:13.0.2", status="up_to_date"):
        c = ctr("secdash-grafana-1", image, status)
        c.update({"project": "secdash", "service": "grafana"})
        return {"nodes": {"hub1": image_node(c)}}

    def mac_state(self, verdict, image="grafana/grafana-oss:13.0.2", status="up_to_date", **over):
        kw = {"images": self.gimages(image, status), "kev": self.gkev(verdict)}
        kw.update(over)
        return page_state(**kw)

    def hub1(self, verdict, image="grafana/grafana-oss:13.0.2", status="up_to_date", **over):
        """관리 장비: 컨테이너 하나이고 다른 원인은 없다. 컨테이너 판정만 바꿔 본다."""
        return self.one("hub1", **{k: v for k, v in self.mac_state(verdict, image, status, **over).items() if k not in ("now", "ui")})

    def click(self, state, text):
        return self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": text}])[0]

    @staticmethod
    def flat(text):
        return " ".join(text.split())

    def test_container_patched_verdict_keeps_the_device_green(self):
        d = self.hub1(self.cverdict("patched"))
        self.assertEqual(d["vulns"], ["patched"])
        self.assertEqual(d["level"], "green")
        text = self.flat(d["text"])
        self.assertIn("우리 장비: Grafana 13.0.2 사용 중. 이 취약점은 12.0.0 이하 일부 버전에만 해당해 영향 없음(컨테이너 기준)", text)
        self.assertIn("✓ CVE-2025-4123 Grafana: 악성 스크립트 실행, 다른 사이트로 유도 버전 확인으로 해결됨", text)
        self.assertIn("버전 확인으로 해결됨 1개", text)
        self.assertNotIn("제품 이름으로만 판정", text)
        self.assertEqual(d["vulnButtons"], [])

    def test_container_patched_with_unknown_affected_max(self):
        text = self.flat(self.hub1(self.cverdict("patched", affected_max=None))["text"])
        self.assertIn("Grafana 13.0.2 사용 중. 이 취약점은 일부 버전에만 해당해 영향 없음(컨테이너 기준)", text)
        self.assertNotIn("None", text)
        self.assertNotIn("null", text)

    def test_container_patched_by_branch_fix_shows_the_fix_base(self):
        v = self.cverdict("patched", version="11.6.1", patched_by="branch_fix", fixed=["11.6.1"])
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("Grafana 11.6.1 사용 중. 11.6 갈래의 수정 기준 11.6.1 이상이라 영향 없음(컨테이너 기준)", text)
        self.assertNotIn("보안판 태그", text)

    def test_security_tag_note_shows_for_both_patched_rules(self):
        v = self.cverdict("patched", version="11.6.1-security-01", patched_by="branch_fix", security_tag=True, fixed=["11.6.1"])
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("Grafana 11.6.1-security-01 사용 중. 11.6 갈래의 수정 기준 11.6.1 이상이라 영향 없음(컨테이너 기준). 보안판 태그(-security-NN)로 판단", text)
        v = self.cverdict("patched", version="12.0.0-security-01", patched_by="above_max", security_tag=True)
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("12.0.0 이하 일부 버전에만 해당해 영향 없음(컨테이너 기준). 보안판 태그(-security-NN)로 판단", text)
        # 상한보다 확실히 높으면 보안판 규칙을 쓰지 않았으므로 표시하지 않는다.
        v = self.cverdict("patched", version="13.0.2-security-01", patched_by="above_max", security_tag=True)
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("12.0.0 이하 일부 버전에만 해당해 영향 없음(컨테이너 기준)", text)
        self.assertNotIn("보안판 태그", text)

    def test_container_vulnerable_guidance_without_service_names_the_image(self):
        v = self.cverdict("vulnerable", version="11.6.0", service="")
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("할 일: grafana/grafana-oss:11.6.0 이미지를 쓰는 설정에서 image 태그를", text)
        self.assertNotIn(" 서비스의", text)

    def test_container_vulnerable_pinned_is_red_with_compose_guidance(self):
        d = self.hub1(self.cverdict("vulnerable", version="11.6.0"))
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        text = self.flat(d["text"])
        self.assertIn("우리 장비: Grafana 11.6.0 사용 중. 이 버전은 취약점에 해당합니다", text)
        self.assertIn("할 일: secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 12.0.0보다 높은 버전이나 같은 갈래의 수정판으로 바꾼 뒤 이미지 갱신을 누르세요.", text)
        self.assertNotIn("secdash-grafana-1의", text)  # 컨테이너 이름은 compose 파일에 없다.
        self.assertEqual(d["links"], ["https://nvd.nist.gov/vuln/detail/CVE-2025-4123"] * 2)
        self.assertNotIn("제품 이름으로만 판정", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])  # 빨강은 직접 해결했다고 표시할 길이 남는다.

    def test_container_vulnerable_guidance_without_project_or_max(self):
        v = self.cverdict("vulnerable", version="11.6.0", project="", affected_max=None)
        text = self.flat(self.hub1(v)["text"])
        self.assertIn("할 일: compose 파일에서 grafana 서비스의 image 태그를 수정 버전이나 같은 갈래의 수정판으로 바꾼 뒤 이미지 갱신을 누르세요.", text)
        self.assertNotIn("프로젝트 compose", text)

    def test_container_vulnerable_with_moving_tag_points_to_nvd(self):
        v = self.cverdict("vulnerable", version="11.6", pinned=False)
        d = self.hub1(v)
        self.assertEqual(d["level"], "red")
        text = self.flat(d["text"])
        self.assertIn("할 일: 수정 버전은 NVD에서 확인하세요.", text)
        self.assertNotIn("compose 파일에서", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    # 태그 변경(image_retag) 버튼

    def retag_verdict(self, **over):
        kw = dict(version="11.6.0", fix="11.6.1-security-01", retag=True)
        kw.update(over)
        return self.cverdict("vulnerable", **kw)

    def retag_state(self, verdict=None, **over):
        return self.mac_state(verdict or self.retag_verdict(), image="grafana/grafana-oss:11.6.0", **over)

    def test_retag_true_shows_description_button_and_ack(self):
        d = self.hub1(self.retag_verdict())
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        text = self.flat(d["text"])
        self.assertIn("할 일: secdash 프로젝트 compose 파일의 grafana 서비스 태그를 바꾸고 이미지를 받아 다시 띄웁니다. 데이터 백업 없이 진행합니다.", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신", "이미 조치함"])
        self.assertTrue(all(not b["disabled"] for b in d["vulnButtons"]))
        self.assertNotIn("이미지 갱신을 누르세요", text)

    def test_retag_button_sends_project_service_and_cve_but_no_tag(self):
        r = self.click(self.retag_state(), "태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신")
        self.assertTrue(r["clicked"])
        self.assertEqual(r["sent"], [{"action": "image_retag", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}])
        r = self.click(self.retag_state(), "이미 조치함")
        self.assertEqual(r["sent"], [{"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}])

    def test_retag_button_is_disabled_while_the_same_request_waits(self):
        label = "태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신"
        waiting = [{"action": "image_retag", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}]
        state = self.retag_state(requests=waiting)
        d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
        b = {x["text"]: x for x in d["vulnButtons"]}
        self.assertTrue(b[label]["disabled"])
        self.assertIn("이미 대기 중", b[label]["title"])
        self.assertIn("태그 변경 요청이 접수되어", self.flat(d["text"]))
        self.assertIn("가져가기를 기다리는 중입니다", self.flat(d["text"]))
        self.assertNotIn("조치함 요청이 접수되어", self.flat(d["text"]))
        self.assertEqual(self.click(state, label), {"found": True, "clicked": False, "sent": []})
        # 같은 서비스의 다른 CVE 요청도 이 버튼을 막는다(서비스당 하나). 다른 서비스의 요청은 막지 않는다.
        other = [dict(waiting[0], cve="CVE-2025-9999")]
        d = self.run_cases([{"kind": "probe", "state": self.retag_state(requests=other)}])[0]["devs"][0]
        self.assertTrue({x["text"]: x for x in d["vulnButtons"]}[label]["disabled"])
        elsewhere = [dict(waiting[0], service="web")]
        d = self.run_cases([{"kind": "probe", "state": self.retag_state(requests=elsewhere)}])[0]["devs"][0]
        self.assertFalse({x["text"]: x for x in d["vulnButtons"]}[label]["disabled"])

    def test_ack_waiting_text_is_unchanged_for_vuln_ack(self):
        waiting = [{"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}]
        d = self.run_cases([{"kind": "probe", "state": self.retag_state(requests=waiting)}])[0]["devs"][0]
        text = self.flat(d["text"])
        self.assertIn("조치함 요청이 접수되어", text)
        self.assertIn("반영하기를 기다리는 중입니다", text)
        self.assertNotIn("태그 변경 요청이 접수되어", text)

    def test_retag_false_with_fix_names_the_concrete_tag(self):
        text = self.flat(self.hub1(self.cverdict("vulnerable", version="11.6.0", fix="11.6.1-security-01", retag=False))["text"])
        self.assertIn("할 일: secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 11.6.1-security-01로 바꾼 뒤 이미지 갱신을 누르세요.", text)
        self.assertNotIn("보다 높은 버전", text)
        d = self.hub1(self.cverdict("vulnerable", version="11.6.0", fix="11.6.1-security-01", retag=False))
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    def test_retag_false_without_fix_keeps_the_old_guidance(self):
        text = self.flat(self.hub1(self.cverdict("vulnerable", version="11.6.0", retag=False))["text"])
        self.assertIn("image 태그를 12.0.0보다 높은 버전이나 같은 갈래의 수정판으로 바꾼 뒤 이미지 갱신을 누르세요.", text)

    def test_retag_true_without_fix_has_no_retag_button(self):
        d = self.hub1(self.retag_verdict(fix=None))
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    def test_two_verdict_rows_for_one_container_show_no_retag_button(self):
        v = self.retag_verdict()
        v["containers"].append(dict(v["containers"][0], name="secdash-grafana-2"))
        d = self.hub1(v)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    def test_retag_button_label_without_security_tag(self):
        d = self.hub1(self.retag_verdict(fix="11.6.1"))
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["태그를 11.6.1로 바꾸고 갱신", "이미 조치함"])
        self.assertNotIn("보안판", d["vulnButtons"][0]["text"])

    def test_retag_confirmation_dialog_text(self):
        c = {"name": "secdash-grafana-1", "project": "secdash", "service": "grafana", "image": "grafana/grafana-oss:11.6.0",
             "version": "11.6.0", "fix": "11.6.1-security-01", "retag": True}
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "image_retag", "target": "hub1",
                               "ctx": {"container": c, "vuln": {"cve": "CVE-2025-4123", "product": "Grafana"}}}])[0]
        self.assertEqual(got["confirm"], "태그 변경 요청")
        self.assertIn("태그 변경", got["title"])
        self.assertIn("secdash/grafana", got["title"])
        first = got["lines"][0]["text"]
        self.assertIn("secdash/grafana 태그를 11.6.0에서 11.6.1-security-01 기준으로 바꾸고 다시 띄웁니다.", first)
        self.assertIn("실제 태그는 레지스트리에서 고릅니다(보안판 번호는 확인하지 않음).", first)
        self.assertIn("데이터 백업 없이 진행합니다.", first)
        notes = [x["text"] for x in got["lines"][1:]]
        self.assertTrue(any("다시 띄우기 전에 실패하면 파일만 되돌리고 다시 띄운 뒤 실패하면 파일을 되돌린 다음 컨테이너를 이전 이미지로 되돌립니다. 파일을 되돌리지 못하면 컨테이너는 그대로 두고 백업 위치를 알립니다" in t for t in notes), notes)
        self.assertTrue(any("시간 초과로 상태를 확인하지 못했거나" in t and "백업 위치만 알립니다" in t for t in notes), notes)
        self.assertTrue(any("되돌린 옛 버전이 그 데이터를 읽지 못할 수 있습니다" in t for t in notes), notes)
        self.assertFalse(any("문제가 있으면 자동으로 되돌립니다" in t for t in notes), notes)

    def test_retag_button_is_disabled_when_the_container_status_is_not_updatable(self):
        label = "태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신"
        for status, title in (("pinned", "digest 고정"), ("error", "태그를 바꿀 수 없습니다")):
            d = self.run_cases([{"kind": "probe", "state": self.retag_state(status=status)}])[0]["devs"][0]
            b = {x["text"]: x for x in d["vulnButtons"]}[label]
            self.assertTrue(b["disabled"], status)
            self.assertEqual(b["title"], title, status)

    def test_retag_button_uses_the_right_ro_particle(self):
        # 마지막 숫자 0 3 6은 으로 1 2 4 5 7 8 9는 로를 쓴다.
        for fix, particle in (("11.6.30", "으로"), ("11.6.3", "으로"), ("11.6.6", "으로"), ("11.6.1", "로"), ("11.6.7", "로"),
                              ("11.6.8", "로"), ("11.6.2", "로"), ("11.6.9", "로"), ("11.6.x", "로")):
            d = self.hub1(self.retag_verdict(fix=fix))
            self.assertEqual([b["text"] for b in d["vulnButtons"]][0], "태그를 %s%s 바꾸고 갱신" % (fix, particle), fix)
        # 태그 변경을 허용하지 않는 안내 문장에도 같은 규칙을 쓴다.
        for fix, particle in (("11.6.30", "으로"), ("11.6.1", "로")):
            text = self.flat(self.hub1(self.cverdict("vulnerable", version="11.6.0", fix=fix, retag=False))["text"])
            self.assertIn("image 태그를 %s%s 바꾼 뒤 이미지 갱신을 누르세요." % (fix, particle), text)
        # 수정 버전을 모를 때의 문장은 받침이 있는 수정판으로 끝나 으로를 쓴다.
        text = self.flat(self.hub1(self.cverdict("vulnerable", version="11.6.0", retag=False))["text"])
        self.assertIn("같은 갈래의 수정판으로 바꾼 뒤", text)

    def test_eu_ro_helper_covers_hangul_digits_and_latin(self):
        cases = [("가", "로"), ("달", "로"), ("강", "으로"), ("집", "으로"), ("v1", "로"), ("v30", "으로"), ("abc", "로"), ("", "로")]
        got = self.run_cases([{"kind": "euro", "word": w} for w, _ in cases])
        self.assertEqual(got, [p for _, p in cases])

    def test_retag_job_shows_project_and_service_with_its_steps(self):
        job = {"id": "j1", "action": "image_retag", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123",
               "status": "running", "steps": [{"id": "pull", "label": "새 이미지 받기", "state": "active"}]}
        got = self.run_cases([{"kind": "jobtext", "state": self.retag_state(), "job": job},
                              {"kind": "jobtext", "state": page_state(), "job": dict(job, project="x", service="y")},
                              {"kind": "jobtext", "state": page_state(), "job": {"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}}])
        self.assertEqual(got[0], "태그 변경 secdash-grafana-1")
        self.assertEqual(got[1], "태그 변경 x/y")
        self.assertEqual(got[2], "조치함 표시 CVE-2025-4123")

    # 완화 버튼: 다른 갈래 태그 변경, 컨테이너 중지, 다시 시작

    STOP_CASES = pathlib.Path(__file__).resolve().parent / "stop-mitigated-cases.json"
    STOPS_KEY = "hub1|secdash|grafana"

    def test_stop_mitigated_matches_the_shared_case_table(self):
        cases = json.loads(self.STOP_CASES.read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 18)
        got = self.run_cases([{"kind": "stopcase", "node": c["node"], "cve": c["cve"], "item": c["item"], "stops": c["stops"]} for c in cases])
        self.assertEqual([(c["name"], g) for c, g in zip(cases, got)], [(c["name"], c["expect"]) for c in cases])

    def mit_verdict(self, **row):
        v = self.cverdict("vulnerable", version="11.6.0")
        v["containers"][0].update(row)
        return v

    def mit_state(self, verdict=None, **over):
        return self.retag_state(verdict or self.mit_verdict(), **over)

    @staticmethod
    def stop_rec(**over):
        rec = {"name": "secdash-grafana-1", "image": "grafana/grafana-oss:11.6.0", "id": "a" * 64, "cves": ["CVE-2025-4123"], "at": 1_800_000_000,
               "email": "", "restart": "unless-stopped", "job": "0a1b2c3d4e5f"}
        rec.update(over)
        return rec

    def stopped_state(self, verdict=None, record=None, **over):
        """컨테이너를 중지해 둔 hub1. 판정은 기본으로 없다(중지해서 행이 사라진 상태)."""
        kw = {"images": {"nodes": {"hub1": image_node()}}, "kev": self.gkev(verdict), "stops": {"stops": {self.STOPS_KEY: record or self.stop_rec()}}}
        kw.update(over)
        return page_state(**kw)

    def test_mitigated_item_title_color_and_summary(self):
        state = self.stopped_state()
        out = self.run_cases([{"kind": "probe", "state": state}])[0]
        d = out["devs"][0]
        self.assertEqual((d["vulns"], d["level"]), (["mitigated"], "green"))
        text = self.flat(d["text"])
        self.assertRegex(text, r"✓ CVE-2025-4123 Grafana: .+ 컨테이너 중지로 완화함\([^)]+\)")
        self.assertIn("중지한 컨테이너: secdash-grafana-1", text)
        self.assertIn("컨테이너 중지로 완화함 1개", text)
        self.assertIn("해당 취약점 0개", text)
        self.assertIn("ok", d["classes"])
        self.assertEqual([b["text"] for b in d["vulnButtons"]], [])  # 다시 시작 버튼은 중지한 컨테이너 절에만 있다.
        self.assertIn("다시 시작은 이 장비의 중지한 컨테이너 목록에서 합니다.", text)
        self.assertEqual([b["text"] for r in d["stopRows"] for b in r["buttons"]], ["다시 시작"])
        # 장비 색과 요약 칸은 조치함과 같게 빨강에서 빠진다.
        self.assertEqual((out["tileList"][0]["num"], out["tileList"][4]["num"]), ("0", "0"))
        self.assertNotIn("red", out["tileList"][4]["cls"])
        self.assertNotIn("해당 취약점", d["reason"] if d["level"] == "red" else "")

    def test_mitigated_reason_for_a_device_with_nothing_else(self):
        d = self.run_cases([{"kind": "probe", "state": page_state(kev=self.gkev(None), stops=self.stopped_state()["stops"])}])[0]["devs"][0]
        self.assertEqual((d["vulns"], d["level"]), (["mitigated"], "green"))
        self.assertEqual(d["reason"], "해당 취약점이 모두 조치함, 버전 확인으로 해결됨, 컨테이너 중지로 완화함 중 하나")
        # 조치함만 있을 때 문구는 그대로다.
        acked = page_state(kev=self.gkev(None), acks={"acks": {"hub1|CVE-2025-4123": {"at": 1, "email": "a@b.c"}}})
        self.assertEqual(self.run_cases([{"kind": "probe", "state": acked}])[0]["devs"][0]["reason"], "해당 취약점이 모두 조치함이거나 버전 확인으로 해결됨")

    def test_mitigated_depends_on_the_remaining_verdict_rows(self):
        patched = self.cverdict("patched")
        self.assertEqual(self.run_cases([{"kind": "probe", "state": self.stopped_state(patched)}])[0]["devs"][0]["vulns"], ["mitigated"])
        # 같은 제품의 다른 컨테이너가 아직 취약하면 열린 항목이다.
        vulnerable = self.cverdict("vulnerable", version="11.6.0", service="other")
        self.assertEqual(self.run_cases([{"kind": "probe", "state": self.stopped_state(vulnerable)}])[0]["devs"][0]["vulns"], ["open"])
        # 다른 컨테이너를 판정하지 못했으면(unknown) 완화로 보지 않는다.
        unknown = self.cverdict("unknown", version="latest", pinned=False, project="other", service="other")
        d = self.run_cases([{"kind": "probe", "state": self.stopped_state(unknown)}])[0]["devs"][0]
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        self.assertNotIn("다시 시작", [b["text"] for b in d["vulnButtons"]])

    def test_ack_wins_over_mitigated_and_pending_record_is_ignored(self):
        acked = self.stopped_state(acks={"acks": {"hub1|CVE-2025-4123": {"at": 1_800_000_000, "email": "a@b.c"}}})
        self.assertEqual(self.run_cases([{"kind": "probe", "state": acked}])[0]["devs"][0]["vulns"], ["ack"])
        pending = self.stopped_state(record=self.stop_rec(pending=True))
        self.assertEqual(self.run_cases([{"kind": "probe", "state": pending}])[0]["devs"][0]["vulns"], ["open"])
        other_cve = self.stopped_state(record=self.stop_rec(cves=["CVE-2024-0001"]))
        self.assertEqual(self.run_cases([{"kind": "probe", "state": other_cve}])[0]["devs"][0]["vulns"], ["open"])

    def test_broken_or_missing_stops_never_raise(self):
        for stops in (None, [], ["x"], "oops", 5, {}, {"stops": None}, {"stops": "oops"}, {"stops": ["x"]}, {"stops": {"hub1|secdash|grafana": "x"}},
                      {"stops": {"hub1|secdash|grafana": None}}, {"stops": {"hub1|secdash|grafana": self.stop_rec(cves="CVE-2025-4123")}},
                      {"stops": {"hub1|secdash|grafana": self.stop_rec(id="zz")}}, {"stops": {"hub1|bad name|grafana": self.stop_rec()}},
                      {"stops": {"hub1|secdash|grafana": self.stop_rec(at="1")}}):
            d = self.run_cases([{"kind": "probe", "state": self.stopped_state(stops=stops)}])[0]["devs"][0]
            self.assertEqual((d["vulns"], d["level"]), (["open"], "red"), stops)
            self.assertNotIn("다시 시작", [b["text"] for b in d["vulnButtons"]], stops)
        # stops 키가 아예 없는 옛 상태도 같다.
        state = self.stopped_state()
        del state["stops"]
        self.assertEqual(self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]["vulns"], ["open"])

    def test_start_button_sends_target_project_service_and_cve(self):
        r = self.run_cases([{"kind": "click", "state": self.stopped_state(), "id": "hub1", "text": "다시 시작", "cls": "stoprow"}])[0]
        self.assertTrue(r["clicked"])
        self.assertEqual(r["sent"], [{"action": "container_start", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}])

    def test_start_button_is_disabled_while_the_service_has_a_request_or_job(self):
        base = {"target": "hub1", "project": "secdash", "service": "grafana"}
        waits = [
            ("requests", [dict(base, action="container_start", cve="CVE-2025-4123")]),
            ("requests", [dict(base, action="image_update")]),  # cve가 없는 다른 동작도 같은 서비스면 막는다.
            ("jobs", {"jobs": [dict(base, action="image_retag", status="running", cve="CVE-2025-4123")]}),
            ("jobs", {"jobs": [dict(base, action="container_stop", status="queued", cve="CVE-2025-4123")]}),
        ]
        for key, value in waits:
            state = self.stopped_state(**{key: value})
            d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
            b = d["stopRows"][0]["buttons"][0]
            self.assertEqual((b["text"], b["disabled"]), ("다시 시작", True), (key, value))
            self.assertIn("이미 대기 중", b["title"])
            self.assertEqual(self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "다시 시작", "cls": "stoprow"}])[0], {"found": True, "clicked": False, "sent": []})
        # 끝난 작업과 다른 서비스의 요청은 막지 않는다.
        for key, value in (("jobs", {"jobs": [dict(base, action="image_update", status="done")]}),
                           ("requests", [dict(base, action="image_update", service="web")])):
            d = self.run_cases([{"kind": "probe", "state": self.stopped_state(**{key: value})}])[0]["devs"][0]
            self.assertFalse(d["stopRows"][0]["buttons"][0]["disabled"], (key, value))

    def test_start_waiting_text_follows_the_existing_convention(self):
        waiting = [{"action": "container_start", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}]
        text = self.flat(self.run_cases([{"kind": "probe", "state": self.stopped_state(requests=waiting)}])[0]["devs"][0]["text"])
        self.assertIn("다시 시작 요청이 접수되어", text)
        self.assertIn("가져가기를 기다리는 중입니다", text)
        waiting[0]["action"] = "container_stop"
        text = self.flat(self.run_cases([{"kind": "probe", "state": self.mit_state(requests=waiting)}])[0]["devs"][0]["text"])
        self.assertIn("컨테이너 중지 요청이 접수되어", text)

    def test_waiting_text_prefers_the_service_action_over_the_ack_request(self):
        ack = {"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}
        stop = {"action": "container_stop", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}
        for waiting in ([ack, stop], [stop, ack]):
            text = self.flat(self.run_cases([{"kind": "probe", "state": self.mit_state(requests=waiting)}])[0]["devs"][0]["text"])
            self.assertIn("컨테이너 중지 요청이 접수되어", text, waiting)
            self.assertNotIn("조치함 요청이 접수되어", text, waiting)
        text = self.flat(self.run_cases([{"kind": "probe", "state": self.mit_state(requests=[ack])}])[0]["devs"][0]["text"])
        self.assertIn("조치함 요청이 접수되어", text)

    def stop_rows(self, state):
        return self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]["stopRows"]

    def test_stopped_section_shows_the_record_without_any_kev_item(self):
        for kev in (None, {"items": []}, {"items": [{"cve": "CVE-2024-0001", "matched": True, "nodes": ["nas"]}]}):
            state = self.stopped_state(kev=kev)
            d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
            self.assertEqual(d["vulns"], [], kev)
            (row,) = d["stopRows"]
            self.assertRegex(row["text"], r"^secdash/grafana \(secdash-grafana-1\), .+ 중지 다시 시작$")
            self.assertEqual([(b["text"], b["disabled"]) for b in row["buttons"]], [("다시 시작", False)])
            self.assertIn("중지한 컨테이너 1개", self.flat(d["text"]))
            r = self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "다시 시작", "cls": "stoprow"}])[0]
            self.assertTrue(r["clicked"], kev)
            self.assertEqual(r["sent"], [{"action": "container_start", "target": "hub1", "project": "secdash", "service": "grafana",
                                          "cve": "CVE-2025-4123"}])

    def test_stopped_section_uses_the_first_cve_of_the_record(self):
        state = self.stopped_state(kev=None, record=self.stop_rec(cves=["CVE-2024-0001", "CVE-2025-4123"]))
        r = self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "다시 시작", "cls": "stoprow"}])[0]
        self.assertEqual(r["sent"][0]["cve"], "CVE-2024-0001")

    def test_stopped_section_lists_each_confirmed_record_of_the_device(self):
        stops = {"stops": {"hub1|secdash|grafana": self.stop_rec(), "hub1|secdash|web": self.stop_rec(name="secdash-web-1")}}
        rows = self.stop_rows(self.stopped_state(kev=None, stops=stops))
        self.assertEqual(len(rows), 2)
        self.assertIn("secdash/web (secdash-web-1)", rows[1]["text"])

    def test_stopped_section_is_absent_without_a_usable_record(self):
        state = self.stopped_state()
        del state["stops"]
        cases = [
            state,
            self.stopped_state(stops={"stops": {}}),
            self.stopped_state(record=self.stop_rec(pending=True)),  # 아직 확정되지 않았다.
            self.stopped_state(stops={"stops": {"nas|secdash|grafana": self.stop_rec()}}),  # 다른 장비의 기록이다.
            self.stopped_state(stops={"stops": {"hub1|secdash|grafana": self.stop_rec(id="zz")}}),  # 깨진 기록이다.
            self.stopped_state(stops={"stops": {"hub1|bad name|grafana": self.stop_rec()}}),
            self.stopped_state(stops={"stops": {"hub1|secdash|grafana": "x"}}),
            self.stopped_state(stops={"stops": {"hub1|secdash|grafana": self.stop_rec(at="1")}}),
            self.stopped_state(stops="oops"),
        ]
        for st in cases:
            d = self.run_cases([{"kind": "probe", "state": st}])[0]["devs"][0]
            self.assertEqual(d["stopRows"], [], st.get("stops"))
            self.assertNotIn("중지한 컨테이너", self.flat(d["text"]).replace("중지한 컨테이너: ", ""), st.get("stops"))

    def test_stopped_section_only_shows_on_the_device_of_the_record(self):
        state = self.stopped_state(kev=None, images={"nodes": {"hub1": image_node(), "web2": image_node()}})
        by_id = {d["id"]: d for d in self.run_cases([{"kind": "probe", "state": state}])[0]["devs"]}
        self.assertEqual(len(by_id["hub1"]["stopRows"]), 1)
        self.assertEqual(by_id["web2"]["stopRows"], [])

    def test_stopped_section_button_is_disabled_while_the_service_is_busy(self):
        base = {"target": "hub1", "project": "secdash", "service": "grafana"}
        for key, value in (("requests", [dict(base, action="image_update")]),
                           ("jobs", {"jobs": [dict(base, action="container_stop", status="running", cve="CVE-2025-4123")]})):
            state = self.stopped_state(kev=None, **{key: value})
            (row,) = self.stop_rows(state)
            self.assertEqual([(b["text"], b["disabled"]) for b in row["buttons"]], [("다시 시작", True)], key)
            self.assertIn("이미 대기 중", row["buttons"][0]["title"])
            r = self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "다시 시작", "cls": "stoprow"}])[0]
            self.assertEqual(r, {"found": True, "clicked": False, "sent": []})
        other = self.stopped_state(kev=None, requests=[dict(base, action="image_update", service="web")])
        self.assertFalse(self.stop_rows(other)[0]["buttons"][0]["disabled"])

    def test_stopped_section_values_stay_text(self):
        (row,) = self.stop_rows(self.stopped_state(kev=None, record=self.stop_rec(name="x-1")))
        self.assertNotIn("<", row["text"])
        source = pathlib.Path(patch.PAGE).read_text(encoding="utf-8")
        body = source[source.index("function stoppedSection"):source.index("function activeOn")]
        self.assertNotIn("innerHTML", body)

    def test_start_dialog_text_and_values_stay_text(self):
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "container_start", "target": "hub1",
                               "ctx": {"stop": self.stop_rec(name="<b>x</b>"), "stopKey": self.STOPS_KEY, "vuln": {"cve": "CVE-2025-4123", "product": "Grafana"}}}])[0]
        self.assertEqual(got["confirm"], "다시 시작 요청")
        self.assertIn("다시 시작", got["title"])
        self.assertIn("secdash/grafana", got["title"])
        self.assertIn("secdash/grafana 컨테이너(<b>x</b>)를 다시 시작합니다.", got["lines"][0]["text"])
        # 컨테이너 이름 형식에 맞지 않는 기록(HTML 조각 등)은 버려져 완화로 보이지 않는다.
        d = self.run_cases([{"kind": "probe", "state": self.stopped_state(record=self.stop_rec(name="<img src=x>"))}])[0]["devs"][0]
        self.assertNotIn("img", d["tags"])
        self.assertEqual(d["vulns"], ["open"])

    # 다른 갈래 태그 변경 버튼

    NEXT_LABEL = "태그를 12.0.1로 바꾸고 갱신(다른 갈래)"

    def next_verdict(self, **row):
        kw = dict(retag=False, fix=None, retag_next=True, fix_next="12.0.1", fix_scope="minor")
        kw.update(row)
        return self.mit_verdict(**kw)

    def buttons(self, state):
        return [b["text"] for b in self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]["vulnButtons"]]

    def test_next_button_label_follows_scope_and_particle(self):
        self.assertEqual(self.buttons(self.mit_state(self.next_verdict())), [self.NEXT_LABEL, "이미 조치함"])
        self.assertEqual(self.buttons(self.mit_state(self.next_verdict(fix_next="13.0.0", fix_scope="major"))),
                         ["태그를 13.0.0으로 바꾸고 갱신(큰 버전)", "이미 조치함"])
        # 3차의 안내 문장은 그대로 두고 그 뒤에 버튼이 온다.
        d = self.run_cases([{"kind": "probe", "state": self.mit_state(self.next_verdict())}])[0]["devs"][0]
        text = self.flat(d["text"])
        self.assertIn("같은 갈래에서는 수정 기준을 찾지 못했습니다. NVD 기준으로 12.0.1 이상이 수정판입니다. 다른 갈래로 바꾸는 일이라", text)
        self.assertLess(text.index("이미지 갱신을 누르세요."), text.index(self.NEXT_LABEL))

    def test_next_button_conditions(self):
        for row in ({"retag_next": False}, {"retag_next": "yes"}, {"fix_next": None}, {"fix_next": ""}, {"fix_next": 12}):
            self.assertEqual(self.buttons(self.mit_state(self.next_verdict(**row))), ["이미 조치함"], row)
        v = self.next_verdict()
        v["containers"].append(dict(v["containers"][0], name="secdash-grafana-2"))
        self.assertEqual(self.buttons(self.mit_state(v)), ["이미 조치함"])
        # 같은 갈래 태그 변경 버튼이 있으면 지금처럼 그 버튼만 있다.
        v = self.next_verdict(retag=True, fix="11.6.1-security-01")
        self.assertEqual(self.buttons(self.mit_state(v)), ["태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신", "이미 조치함"])

    def test_next_button_sends_mode_next(self):
        r = self.run_cases([{"kind": "click", "state": self.mit_state(self.next_verdict()), "id": "hub1", "text": self.NEXT_LABEL}])[0]
        self.assertTrue(r["clicked"])
        self.assertEqual(r["sent"], [{"action": "image_retag", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123", "mode": "next"}])
        # 같은 갈래 버튼의 요청 본문에는 mode가 없다.
        r = self.run_cases([{"kind": "click", "state": self.mit_state(self.next_verdict(retag=True, fix="11.6.1")), "id": "hub1", "text": "태그를 11.6.1로 바꾸고 갱신"}])[0]
        self.assertNotIn("mode", r["sent"][0])

    def test_next_button_is_disabled_while_the_service_waits(self):
        base = {"target": "hub1", "project": "secdash", "service": "grafana"}
        for key, value in (("requests", [dict(base, action="container_stop", cve="CVE-2025-4123")]),
                           ("jobs", {"jobs": [dict(base, action="image_update", status="running")]})):
            d = self.run_cases([{"kind": "probe", "state": self.mit_state(self.next_verdict(), **{key: value})}])[0]["devs"][0]
            b = {x["text"]: x for x in d["vulnButtons"]}[self.NEXT_LABEL]
            self.assertTrue(b["disabled"], key)
            self.assertIn("이미 대기 중", b["title"])

    NEXT_WARNING = "다른 갈래(또는 큰 버전)로 바꿉니다. 새 버전이 데이터 구조를 바꾸면 실패했을 때 되돌린 옛 버전이 데이터를 읽지 못할 수 있습니다. 중요한 데이터는 먼저 백업하세요."

    def test_next_confirmation_adds_the_branch_warning_to_the_retag_sentence(self):
        c = {"name": "secdash-grafana-1", "project": "secdash", "service": "grafana", "image": "grafana/grafana-oss:11.6.0", "version": "11.6.0",
             "fix": None, "retag": False, "retag_next": True, "fix_next": "12.0.1", "fix_scope": "minor"}
        vuln = {"cve": "CVE-2025-4123", "product": "Grafana"}
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "image_retag", "target": "hub1", "ctx": {"container": c, "vuln": vuln, "mode": "next"}},
                              {"kind": "describe", "state": page_state(), "action": "image_retag", "target": "hub1",
                               "ctx": {"container": dict(c, fix="11.6.1-security-01"), "vuln": vuln}}])
        nxt, plain_ = got
        self.assertEqual(nxt["confirm"], "태그 변경 요청")
        self.assertIn("secdash/grafana 태그를 11.6.0에서 12.0.1 기준으로 바꾸고 다시 띄웁니다.", nxt["lines"][0]["text"])
        self.assertIn("데이터 백업 없이 진행합니다.", nxt["lines"][0]["text"])
        self.assertEqual(nxt["lines"][-1]["text"], self.NEXT_WARNING)
        self.assertEqual(len(nxt["lines"]), len(plain_["lines"]) + 1)
        self.assertNotIn(self.NEXT_WARNING, [x["text"] for x in plain_["lines"]])
        self.assertIn("11.6.1-security-01 기준으로", plain_["lines"][0]["text"])

    # 컨테이너 중지 버튼

    def stop_verdict(self, **row):
        kw = dict(retag=False, fix=None, stoppable=True)
        kw.update(row)
        return self.mit_verdict(**kw)

    def test_stop_button_shows_with_the_ack_button_and_sends_the_request(self):
        state = self.mit_state(self.stop_verdict())
        self.assertEqual(self.buttons(state), ["컨테이너 중지", "이미 조치함"])
        r = self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "컨테이너 중지"}])[0]
        self.assertTrue(r["clicked"])
        self.assertEqual(r["sent"], [{"action": "container_stop", "target": "hub1", "project": "secdash", "service": "grafana", "cve": "CVE-2025-4123"}])
        # 이미 조치함 버튼은 한 번만 보인다.
        self.assertEqual(self.buttons(state).count("이미 조치함"), 1)

    def test_stop_button_conditions(self):
        for row in ({"stoppable": False}, {"stoppable": "yes"}, {"stoppable": None}):
            self.assertEqual(self.buttons(self.mit_state(self.stop_verdict(**row))), ["이미 조치함"], row)
        # 같은 갈래 태그 변경 버튼이 있으면 중지 버튼은 없다.
        v = self.stop_verdict(retag=True, fix="11.6.1-security-01")
        self.assertEqual(self.buttons(self.mit_state(v)), ["태그를 11.6.1-security-01 이상 보안판으로 바꾸고 갱신", "이미 조치함"])
        # 판정 행이 둘이면 서버가 거절하므로 버튼이 없다.
        v = self.stop_verdict()
        v["containers"].append(dict(v["containers"][0], name="secdash-grafana-2"))
        self.assertEqual(self.buttons(self.mit_state(v)), ["이미 조치함"])
        # 다른 서비스의 행은 세지 않는다.
        v = self.stop_verdict()
        v["containers"].append(dict(v["containers"][0], name="secdash-web-1", service="web", stoppable=False))
        self.assertEqual(self.buttons(self.mit_state(v)), ["컨테이너 중지", "이미 조치함"])
        # 첫 번째 조건에 맞는 행의 서비스를 쓴다.
        v = self.stop_verdict(stoppable=False)
        v["containers"].append(dict(v["containers"][0], name="secdash-web-1", service="web", stoppable=True))
        r = self.run_cases([{"kind": "click", "state": self.mit_state(v), "id": "hub1", "text": "컨테이너 중지"}])[0]
        self.assertEqual(r["sent"][0]["service"], "web")

    def test_stop_and_next_buttons_come_together_before_the_ack_button(self):
        v = self.next_verdict(stoppable=True)
        self.assertEqual(self.buttons(self.mit_state(v)), [self.NEXT_LABEL, "컨테이너 중지", "이미 조치함"])

    def test_stop_button_without_a_pinned_guidance_branch(self):
        # 태그가 고정되지 않은 컨테이너는 안내 문장이 "NVD에서 확인하세요"이고 중지 버튼은 그 뒤에 온다.
        v = self.cverdict("vulnerable", version="11.6", pinned=False)
        v["containers"][0]["stoppable"] = True
        d = self.run_cases([{"kind": "probe", "state": self.mit_state(v)}])[0]["devs"][0]
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["컨테이너 중지", "이미 조치함"])
        self.assertIn("수정 버전은 NVD에서 확인하세요.", self.flat(d["text"]))

    def test_stop_button_is_disabled_while_the_service_waits(self):
        base = {"target": "hub1", "project": "secdash", "service": "grafana"}
        for key, value in (("requests", [dict(base, action="image_retag", cve="CVE-2025-4123")]),
                           ("requests", [dict(base, action="container_stop", cve="CVE-2025-4123")]),
                           ("jobs", {"jobs": [dict(base, action="container_start", status="running")]})):
            state = self.mit_state(self.stop_verdict(), **{key: value})
            d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
            b = {x["text"]: x for x in d["vulnButtons"]}["컨테이너 중지"]
            self.assertTrue(b["disabled"], (key, value))
            self.assertIn("이미 대기 중", b["title"])
            self.assertEqual(self.run_cases([{"kind": "click", "state": state, "id": "hub1", "text": "컨테이너 중지"}])[0], {"found": True, "clicked": False, "sent": []})

    def test_stop_confirmation_dialog_text(self):
        c = {"name": "secdash-grafana-1", "project": "secdash", "service": "grafana", "image": "grafana/grafana-oss:11.6.0", "stoppable": True}
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "container_stop", "target": "hub1",
                               "ctx": {"container": c, "vuln": {"cve": "CVE-2025-4123", "product": "Grafana"}}}])[0]
        self.assertEqual(got["confirm"], "컨테이너 중지 요청")
        self.assertIn("컨테이너 중지", got["title"])
        self.assertIn("secdash/grafana", got["title"])
        self.assertEqual([x["text"] for x in got["lines"]], [
            "secdash/grafana 컨테이너를 멈춥니다. 이 서비스와 그것을 쓰는 화면이나 도메인은 멈춘 동안 쓸 수 없습니다. compose 파일은 바꾸지 않고 이 화면에서 다시 시작할 수 있습니다."])

    def test_container_jobs_show_project_and_service_and_the_branch_mode(self):
        base = {"target": "hub1", "project": "x", "service": "y", "status": "running", "cve": "CVE-2025-4123"}
        got = self.run_cases([{"kind": "jobtext", "state": page_state(), "job": dict(base, action="container_stop")},
                              {"kind": "jobtext", "state": page_state(), "job": dict(base, action="container_start")},
                              {"kind": "jobtext", "state": page_state(), "job": dict(base, action="image_retag", mode="next")},
                              {"kind": "jobtext", "state": page_state(), "job": dict(base, action="image_retag")},
                              {"kind": "jobtext", "state": self.retag_state(), "job": dict(base, action="container_stop", project="secdash", service="grafana")}])
        self.assertEqual(got, ["컨테이너 중지 x/y", "다시 시작 x/y", "태그 변경(다른 갈래) x/y", "태그 변경 x/y", "컨테이너 중지 secdash-grafana-1"])

    def test_retag_values_from_outside_stay_text_nodes(self):
        v = self.retag_verdict(fix="<img src=x onerror=alert(1)>", project="<b>p</b>", service="<i>s</i>")
        d = self.hub1(v)
        self.assertNotIn("img", d["tags"])
        self.assertIn("<b>p</b> 프로젝트 compose 파일의 <i>s</i> 서비스 태그를", self.flat(d["text"]))
        self.assertIn("<img src=x onerror=alert(1)>", [b["text"] for b in d["vulnButtons"]][0])

    def latest_state(self, **over):
        v = self.cverdict("unknown", version="latest", pinned=False, reason="태그가 버전이 아님", patched_by=None)
        return self.mac_state(v, image="grafana/grafana-oss:latest", status="update_available", **over)

    def test_container_unknown_latest_with_update_offers_image_update(self):
        d = {x["id"]: x for x in self.run_cases([{"kind": "probe", "state": self.latest_state()}])[0]["devs"]}["hub1"]
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        text = self.flat(d["text"])
        self.assertIn("우리 장비: Grafana latest 사용 중. 판정하지 못했습니다: 태그가 버전이 아님", text)
        self.assertNotIn("버전을 확인하지 못했습니다", text)
        self.assertIn("할 일: 이미지 갱신으로 고쳐질 수 있습니다.", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미지 갱신", "이미 조치함"])  # 이미 조치함은 펼친 곳에 되풀이하지 않는다.
        self.assertNotIn("제품 이름으로만 판정", text)

    def test_unknown_update_button_sends_project_and_service(self):
        r = self.click(self.latest_state(), "이미지 갱신")
        self.assertTrue(r["clicked"])
        self.assertEqual(r["sent"], [{"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"}])
        r = self.click(self.latest_state(), "이미 조치함")
        self.assertEqual(r["sent"], [{"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}])

    def test_unknown_update_button_is_disabled_while_the_request_waits(self):
        waiting = [{"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"}]
        state = self.latest_state(requests=waiting)
        d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
        b = {x["text"]: x for x in d["vulnButtons"]}
        self.assertTrue(b["이미지 갱신"]["disabled"])
        self.assertIn("이미 대기 중", b["이미지 갱신"]["title"])
        self.assertFalse(b["이미 조치함"]["disabled"])
        r = self.click(state, "이미지 갱신")
        self.assertEqual(r, {"found": True, "clicked": False, "sent": []})

    def test_unknown_acknowledge_button_is_disabled_while_the_ack_waits(self):
        waiting = [{"action": "vuln_ack", "target": "hub1", "cve": "CVE-2025-4123"}]
        state = self.latest_state(requests=waiting)
        d = self.run_cases([{"kind": "probe", "state": state}])[0]["devs"][0]
        b = {x["text"]: x for x in d["vulnButtons"]}
        self.assertTrue(b["이미 조치함"]["disabled"])
        self.assertFalse(b["이미지 갱신"]["disabled"])
        self.assertIn("조치함 요청이 접수되어", d["text"])
        self.assertEqual(self.click(state, "이미 조치함")["sent"], [])

    def test_unknown_without_the_update_branch_keeps_only_acknowledge_button(self):
        reason = "NVD 영향 범위 사이의 버전이라 판단할 수 없음"
        # 고정 태그(pinned)는 새 이미지가 있어도 이미지 갱신으로 고쳐지지 않는다.
        v = self.cverdict("unknown", version="11.1.5", reason=reason)
        d = self.hub1(v, image="grafana/grafana-oss:11.1.5", status="update_available")
        text = self.flat(d["text"])
        self.assertIn("우리 장비: Grafana 11.1.5 사용 중. 판정하지 못했습니다: " + reason, text)
        self.assertNotIn("이미지 갱신으로 고쳐질 수 있습니다", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])
        # 태그가 버전이 아니어도 새 이미지가 없으면 안내하지 않는다.
        v = self.cverdict("unknown", version="latest", pinned=False, reason="태그가 버전이 아님")
        d = self.hub1(v, image="grafana/grafana-oss:latest", status="up_to_date")
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])
        # digest 이미지는 version이 빈 문자열이라 이미지 갱신 대상이 아니다.
        v = self.cverdict("unknown", version="", pinned=False, reason="태그가 버전이 아님", image="grafana/grafana-oss@sha256:" + "a" * 64)
        d = self.hub1(v, image="grafana/grafana-oss@sha256:" + "a" * 64, status="update_available")
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])
        text = self.flat(d["text"])
        self.assertIn("우리 장비: 판정하지 못했습니다: 태그가 버전이 아님", text)
        self.assertNotIn("사용 중. 판정", text)
        # 컨테이너가 unknown이 아니면(다른 컨테이너 때문에 노드가 unknown) 그 컨테이너로 안내하지 않는다.
        v = self.cverdict("unknown", version="latest", pinned=False, reason="x")
        v["containers"][0]["state"] = "patched"
        d = self.hub1(v, image="grafana/grafana-oss:latest", status="update_available")
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    def test_container_ack_wins_over_verdict(self):
        acks = {"acks": {"hub1|CVE-2025-4123": {"at": 1_800_000_000 - 5, "email": "o@example.com"}}}
        d = self.hub1(self.cverdict("vulnerable", version="11.6.0"), acks=acks)
        self.assertEqual((d["vulns"], d["level"]), (["ack"], "green"))

    def test_no_verdict_keeps_the_old_wording_and_red(self):
        d = self.hub1(None)
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        text = self.flat(d["text"])
        self.assertIn("화면은 제품 이름으로만 판정해 버전을 확인하지 못합니다", text)
        self.assertNotIn("우리 장비:", text)
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])

    def test_vulnerability_title_translates_types_once(self):
        def title(name, **item):
            kev = self.gkev(None, name=name)
            kev["items"][0].update(item)
            return self.flat(self.hub1(None, kev=kev)["text"])
        self.assertIn("CVE-2025-4123 Grafana: 악성 스크립트 실행, 다른 사이트로 유도", title("Grafana Open Redirect and Cross-site Scripting Vulnerability"))
        # 같은 번역이 두 번 나오지 않고 표 순서대로 보인다.
        t = title("Cross-site scripting (XSS) and Open Redirect, stored XSS")
        self.assertIn("Grafana: 악성 스크립트 실행, 다른 사이트로 유도", t)
        self.assertEqual(t.count("악성 스크립트 실행"), 1)
        # 하이픈이 없거나 공백인 표기도 같은 유형이다.
        self.assertIn("CVE-2025-4123 Grafana: 악성 스크립트 실행", title("Grafana Cross Site Scripting Vulnerability"))
        self.assertIn("CVE-2025-4123 Grafana: 요청 위조", title("Grafana Cross Site Request Forgery"))
        # 제품이 비면 software 첫 값을 쓴다.
        self.assertIn("CVE-2025-4123 Zed: 서비스 중단", title("Denial of Service in Zed", product="", software=["Zed"]))

    def test_unmatched_vulnerability_name_is_shown_once_as_the_title(self):
        name = "Grafana Frobnication Flaw"
        text = self.flat(self.hub1(None, kev=self.gkev(None, name=name))["text"])
        self.assertIn("CVE-2025-4123 " + name, text)
        self.assertNotIn("Grafana:", text)
        self.assertEqual(text.count(name), 1)
        # 번역이 있으면 원문은 펼친 곳에 남는다.
        text = self.flat(self.hub1(None)["text"])
        self.assertEqual(text.count("Grafana Open Redirect and Cross-site Scripting (XSS) Vulnerability"), 1)

    def test_dsm_verdict_behavior_is_unchanged(self):
        versions = {"nodes": {"nas": {"kind": "synology_dsm", "product": "Synology DSM", "version": "7.2.2-72806-9", "read_at": 1_800_000_000 - 60, "error": ""}}}
        def dsm(state, **over):
            v = {"state": state, "product": "Synology DSM", "version": "7.2.2-72806-9", "fixed": ["7.2.2-72806-9"], "read_at": 1_800_000_000 - 60}
            v.update(over)
            item = {"cve": "CVE-2024-10441", "matched": True, "nodes": ["nas"], "software": ["Synology DSM"], "os_package": False,
                    "vendor": "Synology", "product": "Synology DSM", "name": "Synology DiskStation Manager Remote Code Execution", "added": "2026-01-01",
                    "verdicts": {"nas": v}}
            return self.one("nas", kev={"items": [item]}, versions=versions)
        d = dsm("patched")
        self.assertEqual((d["vulns"], d["level"]), (["patched"], "green"))
        self.assertIn("우리 장비: DSM 7.2.2-72806-9, 수정 버전 7.2.2-72806-9 이상", self.flat(d["text"]))
        d = dsm("vulnerable", fixed=["7.2.3-1"])
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        text = self.flat(d["text"])
        self.assertIn("우리 장비: DSM 7.2.2-72806-9는 수정 버전 7.2.3-1보다 낮습니다. DSM을 업데이트하세요", text)
        self.assertIn("제품 이름으로만 판정", text)  # DSM은 기존 화면 그대로다.
        self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"])
        d = dsm("unknown", reason="수정 갈래 사이의 버전이라 판단할 수 없음")
        self.assertEqual((d["vulns"], d["level"]), (["open"], "red"))
        self.assertIn("우리 장비: 버전을 확인하지 못했습니다: 수정 갈래 사이의 버전이라 판단할 수 없음", self.flat(d["text"]))

    def test_container_verdict_values_are_text_only(self):
        evil = "<img src=x onerror=alert(1)>"
        v = self.cverdict("vulnerable", version=evil, product=evil, project=evil, service=evil)
        d = self.hub1(v)
        self.assertIn(evil, d["text"])  # 글자 그대로 보일 뿐 태그로 해석하지 않는다.
        self.assertNotIn("img", d["tags"])

    def test_security_zero_with_unknown_other_is_not_green(self):
        d = self.one("db1", patch=self.patch_of(db1=os_node(0, None)))
        self.assertEqual(d["level"], "gray")
        self.assertEqual(d["reason"], "보류 중인 업데이트 수를 알 수 없어 확인 불가")
        self.assertIn("알 수 없음", d["text"])
        self.assertIn("unk", d["classes"])

    def test_both_unknown_and_both_known(self):
        self.assertEqual(self.one("db1", patch=self.patch_of(db1=os_node(None, None)))["level"], "gray")
        self.assertEqual(self.one("db1", patch=self.patch_of(db1=os_node(0, 0)))["level"], "green")
        d = self.one("db1", patch=self.patch_of(db1=os_node(0, 4)))
        self.assertEqual((d["level"], d["reason"]), ("orange", "일반 업데이트 4건 때문에 업데이트 있음"))
        self.assertEqual(self.one("db1", patch=self.patch_of(db1=os_node(2, None)))["level"], "red")

    def test_os_vulnerability_resolves_when_security_is_zero_even_if_other_is_unknown(self):
        d = self.one("db1", patch=self.patch_of(db1=os_node(0, None)), kev=self.kev("db1"))
        self.assertEqual(d["vulns"], ["resolved"])
        self.assertEqual(d["level"], "gray")  # 취약점은 풀렸지만 일반 건수를 몰라 초록은 아니다.
        d = self.one("db1", patch=self.patch_of(db1=os_node(None, None)), kev=self.kev("db1"))
        self.assertEqual(d["vulns"], ["open"])
        self.assertEqual(d["level"], "red")
        d = self.one("db1", patch=self.patch_of(db1=os_node(0, 0)), kev=self.kev("db1"))
        self.assertEqual((d["vulns"], d["level"]), (["resolved"], "green"))

    def test_unknown_security_makes_the_tile_gray(self):
        out = self.probe(patch=self.patch_of(db1=os_node(None, None), web=os_node(0, 0)))
        self.assertIn("보안 업데이트(모르는 장비 있음)", out["tiles"])
        self.assertIn("컨테이너 업데이트", out["tiles"])
        self.assertNotIn("앱 업데이트", out["tiles"])

    def test_installed_packages_only_make_the_card_orange_with_reason(self):
        node = pkg_node({"brew": src(count=2), "macos": src(count=1)},
                        [{"source": "brew", "name": "node", "from": "22.1.0", "to": "22.2.0"},
                         {"source": "cask", "name": "iterm2", "from": "3.5.0,1", "to": "3.5.1,2"},
                         {"source": "macos", "name": "macOS 27.3", "from": "", "to": "27.3"}])
        d = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("web", "nginx:1", "up_to_date"))}}, packages={"nodes": {"mgmt": node}})
        self.assertEqual(d["level"], "orange")
        self.assertEqual(d["reason"], "설치 패키지 3건 때문에 업데이트 있음")
        for text in ("설치 패키지", "Homebrew: 2건", "macOS: 1건", "brew upgrade node", "brew upgrade iterm2",
                     "시스템 설정의 소프트웨어 업데이트에서 설치하세요", "22.1.0 → 22.2.0", "27.3"):
            self.assertIn(text, d["text"])
        self.assertLess(d["text"].index("설치 패키지"), d["text"].index("컨테이너"))  # 설치 패키지 구역이 컨테이너 구역 앞이다.
        self.assertNotIn("brew upgrade macOS", d["text"])

    def test_packages_card_has_no_action_buttons_of_its_own(self):
        node = pkg_node({"brew": src(count=1)}, [{"source": "brew", "name": "node", "from": "1", "to": "2"}])
        d = self.one("mgmt", packages={"nodes": {"mgmt": node}})
        self.assertEqual(d["buttons"], 0)

    def test_failed_or_missing_source_is_gray_not_green_and_never_red(self):
        failed = pkg_node({"brew": src(False, error="brew 종료 코드 1"), "macos": src(count=0)})
        d = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("web", "nginx:1", "up_to_date"))}}, packages={"nodes": {"mgmt": failed}})
        self.assertEqual(d["level"], "gray")
        self.assertEqual(d["reason"], "설치 패키지를 일부 조회하지 못해 확인 불가")
        self.assertIn("Homebrew: 조회하지 못했습니다(brew 종료 코드 1)", d["text"])
        for broken in (pkg_node({}), {"scanned_at": 1_800_000_000 - 60}, pkg_node({"macos": {"ok": True}}), pkg_node({"macos": src(False)})):
            self.assertEqual(self.one("mgmt", packages={"nodes": {"mgmt": broken}})["level"], "gray")
        # 실패한 출처가 있어도 다른 이유로 주황이면 주황이다.
        mixed = pkg_node({"brew": src(False, error="x"), "macos": src(count=1)}, [{"source": "macos", "name": "m", "from": "", "to": "1"}])
        self.assertEqual(self.one("mgmt", packages={"nodes": {"mgmt": mixed}})["level"], "orange")

    def test_stale_packages_are_unknown(self):
        old = pkg_node({"brew": src(count=0), "macos": src(count=0)}, scanned_at=1_800_000_000 - 40 * 3600)
        d = self.one("mgmt", packages={"nodes": {"mgmt": old}})
        self.assertEqual(d["level"], "gray")
        self.assertIn("오래돼", d["text"])

    def test_zero_packages_everywhere_is_green(self):
        ok = pkg_node({"brew": src(count=0), "macos": src(count=0)})
        self.assertEqual(self.one("mgmt", packages={"nodes": {"mgmt": ok}})["level"], "green")

    def test_dropped_items_are_reported_and_untrusted_text_stays_text(self):
        evil = "<img src=x onerror=alert(1)>"
        node = pkg_node({"brew": src(count=3, dropped=2)}, [{"source": "brew", "name": evil, "from": "1", "to": "2"}])
        d = self.one("mgmt", packages={"nodes": {"mgmt": node}})
        self.assertIn("이름을 표시할 수 없는 항목 2개", d["text"])
        self.assertIn(evil, d["text"])
        self.assertNotIn("img", d["tags"])

    def test_dnf_card_shows_list_time_and_package_without_old_version(self):
        node = os_node(1, 0, metadata_at=1_800_000_000 - 3 * 3600,
                       packages=[{"name": "openssl.x86_64", "class": "security", "from": "", "to": "3.0.7-1.el9"}])
        d = self.one("db1", patch=self.patch_of(db1=node))
        self.assertIn("목록 기준 시각", d["text"])
        self.assertIn("3.0.7-1.el9", d["text"])
        self.assertNotIn("- → 3.0.7", d["text"])
        d = self.one("db1", patch=self.patch_of(db1=os_node(None, None, metadata_at=None)))
        self.assertIn("목록 기준 시각을 알 수 없습니다", d["text"])

    def test_base_image_detection_and_reason(self):
        images = {"nodes": {"mgmt": image_node(
            ctr("cards", "python:3.12-alpine"), ctr("guard", "python:3.12-alpine"), ctr("patch", "docker.io/library/node:22"),
            ctr("db", "postgres:17-alpine"), ctr("mine", "ghcr.io/example/python:3"), ctr("other", "example/python:3"),
            ctr("cache", "redis:7"))}}
        d = self.one("mgmt", images=images)
        self.assertEqual((d["base"], d["images"]), (3, 4))
        self.assertEqual(d["reason"], "컨테이너 이미지 4건과 기반 이미지 3건 때문에 업데이트 있음")
        self.assertIn("기반 이미지 업데이트", d["text"])
        self.assertIn("직접 만든 앱의 코드가 아니라 그 앱이 쓰는 공식 Python 3.12 이미지에 새 버전이 나왔습니다. 갱신하면 같은 코드로 컨테이너만 다시 만듭니다.", d["text"])
        self.assertIn("공식 Node.js 22 이미지", d["text"])
        self.assertIn("PostgreSQL 17 (공식 이미지)", d["text"])
        for name, image, expected in (("python:3.12-alpine", "python:3.12-alpine", True), ("postgres", "postgres:17-alpine", False),
                                      ("bare", "python", True), ("library", "library/ruby:3.3", True), ("digest", "alpine@sha256:" + "a" * 64, True),
                                      ("hub", "docker.io/python:3", False), ("ns", "myorg/python:3", False), ("ghcr", "ghcr.io/python/python:3", False)):
            with self.subTest(image=name):
                got = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("c", image))}})
                self.assertEqual(got["base"], 1 if expected else 0)

    def test_only_base_images_say_base_image_only(self):
        d = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("db", "postgres:17-alpine"))}})
        self.assertEqual(d["reason"], "컨테이너 이미지 1건 때문에 업데이트 있음")
        self.assertNotIn("기반 이미지", d["text"])
        d = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("cards", "python:3.12-alpine"))}})
        self.assertEqual(d["reason"], "기반 이미지 1건 때문에 업데이트 있음")

    def test_image_update_button_and_confirm_use_new_name(self):
        c = ctr("cards", "python:3.12-alpine")
        images = {"nodes": {"mgmt": image_node(c)}}
        d = self.one("mgmt", images=images)
        self.assertIn("이미지 갱신", d["text"])
        self.assertNotIn("앱 업데이트", d["text"])
        got = self.run_cases([{"kind": "describe", "state": page_state(images=images), "action": "image_update", "target": "mgmt", "ctx": {"container": c}}])[0]
        self.assertIn("이미지 갱신", got["title"])
        self.assertNotIn("앱 업데이트", got["title"])

    # ---- 이미지 모두 갱신

    def bulk_state(self, *containers, **over):
        return page_state(images={"nodes": {"mgmt": image_node(*containers)}}, **over)

    def bulk(self, state, **extra):
        return self.run_cases([dict({"kind": "bulk", "state": state, "id": "mgmt"}, **extra)])[0]

    def mixed(self):
        return [dict(ctr("a-gate", "python:3.12-alpine"), caution=True), ctr("z-db", "postgres:17-alpine"), ctr("b-web", "nginx:1"),
                ctr("ok", "nginx:1", "up_to_date"), ctr("own", "own:latest", "local_build"), ctr("odd", "x:1", "unknown")]

    def test_bulk_targets_only_updates_and_puts_caution_last(self):
        got = self.bulk(self.bulk_state(*self.mixed()))
        self.assertEqual(got["names"], ["b-web", "z-db", "a-gate"])
        self.assertEqual(got["button"], {"text": "이미지 모두 갱신(3개)", "disabled": False, "title": ""})

    def test_bulk_button_needs_two_updates(self):
        self.assertIsNone(self.bulk(self.bulk_state(ctr("a", "nginx:1"), ctr("b", "nginx:1", "up_to_date")))["button"])

    def test_bulk_skips_active_requests_and_same_service(self):
        job = {"action": "image_update", "target": "mgmt", "project": "p", "service": "b-web", "status": "running"}
        req = {"action": "image_update", "target": "mgmt", "project": "p", "service": "z-db"}
        twin = dict(ctr("a-gate-2", "python:3.12-alpine"), service="a-gate", caution=True)
        got = self.bulk(self.bulk_state(*self.mixed(), twin, jobs={"jobs": [job]}, requests=[req]))
        self.assertEqual(got["names"], ["a-gate"])
        # 다른 장비의 같은 이름 작업은 이 장비를 막지 않는다.
        got = self.bulk(self.bulk_state(*self.mixed(), jobs={"jobs": [dict(job, target="web1")]}))
        self.assertIn("b-web", got["names"])

    def test_bulk_button_is_off_when_all_active_or_sending(self):
        jobs = [{"action": "image_update", "target": "mgmt", "project": "p", "service": s, "status": "queued"} for s in ("a", "b")]
        state = self.bulk_state(ctr("a", "nginx:1"), ctr("b", "nginx:1"), jobs={"jobs": jobs})
        self.assertEqual(self.bulk(state)["button"], {"text": "이미지 모두 갱신(0개)", "disabled": True, "title": "모두 이미 대기 중이거나 실행 중입니다"})
        self.assertTrue(self.bulk(self.bulk_state(ctr("a", "nginx:1"), ctr("b", "nginx:1")), busy=True)["button"]["disabled"])

    def test_bulk_dialog_lists_order_and_warnings(self):
        lines = self.bulk(self.bulk_state(*self.mixed(), ctr("free-db", "redis:latest")))["dialog"]["lines"]
        items = [x["text"] for x in lines if x.get("kind") == "item"]
        self.assertEqual(items, ["1. b-web (nginx:1)", "2. free-db (redis:latest)", "3. z-db (postgres:17-alpine)", "4. a-gate (python:3.12-alpine)"])
        text = " ".join(x["text"] for x in lines)
        self.assertIn("큰 버전이 바뀔 수 있는 데이터베이스가 있습니다: free-db", text)
        self.assertIn("데이터는 볼륨에 남습니다", text)
        self.assertIn("화면 접속이 끊길 수 있지만", text)
        quiet = " ".join(x["text"] for x in self.bulk(self.bulk_state(ctr("a", "nginx:1"), ctr("b", "nginx:1")))["dialog"]["lines"])
        self.assertNotIn("데이터베이스", quiet)
        self.assertNotIn("화면 접속", quiet)

    def send(self, *replies):
        return self.run_cases([{"kind": "send", "state": self.bulk_state(*self.mixed()), "id": "mgmt", "replies": list(replies)}])[0]

    def test_bulk_send_keeps_order_and_body_shape(self):
        got = self.send(201, 201, 201)
        self.assertEqual(got["sent"], [{"action": "image_update", "target": "mgmt", "project": "p", "service": s} for s in ("b-web", "z-db", "a-gate")])
        self.assertEqual(got["kind"], "ok")
        self.assertIn("3개 요청을 접수했습니다", got["text"])

    def test_bulk_send_continues_after_duplicate_or_single_refusal(self):
        got = self.send(409, 400, 201)
        self.assertEqual(len(got["sent"]), 3)
        self.assertEqual(got["kind"], "err")
        for text in ("1개 요청을 접수했습니다", "1개는 이미 대기 중", "z-db: E400"):
            self.assertIn(text, got["text"])
        self.assertEqual(self.send(409, 409, 409)["kind"], "ok")

    def test_bulk_send_stops_when_the_rest_would_fail_too(self):
        for status in (0, 403, 500):
            with self.subTest(status=status):
                got = self.send(201, status, 201)
                self.assertEqual(len(got["sent"]), 2)
                self.assertEqual(got["kind"], "err")
                self.assertIn("나머지 1개는 보내지 않았습니다", got["text"])
                self.assertIn("1개 요청을 접수했습니다", got["text"])

    def test_buttons_come_back_after_sending(self):
        for bulk in (True, False):
            for replies in ([201, 201, 201], [0], [500]):
                with self.subTest(bulk=bulk, replies=replies):
                    case = {"kind": "flow", "state": self.bulk_state(*self.mixed()), "id": "mgmt", "bulk": bulk, "agree": True, "replies": replies}
                    got = self.run_cases([case])[0]
                    self.assertEqual(got["during"], [True])
                    self.assertFalse(got["after"])
                    self.assertIn("접수했습니다" if replies[0] == 201 else ("연결하지 못했습니다" if replies[0] == 0 else "E500"), got["msg"])

    def test_cancelled_dialog_sends_nothing(self):
        for bulk in (True, False):
            got = self.run_cases([{"kind": "flow", "state": self.bulk_state(*self.mixed()), "id": "mgmt", "bulk": bulk, "agree": False, "replies": []}])[0]
            self.assertEqual((got["sent"], got["during"], got["after"]), (0, [], False))

    # ---- 화면 테마

    def test_theme_choice_is_applied_and_remembered(self):
        got = self.run_cases([{"kind": "theme"}, {"kind": "theme", "value": "dark"}, {"kind": "theme", "value": "light"}, {"kind": "theme", "value": "auto"}])
        self.assertEqual([(g["attr"], g["pressed"], g["reread"]) for g in got],
                         [(None, ["auto"], "auto"), ("dark", ["dark"], "dark"), ("light", ["light"], "light"), (None, ["auto"], "auto")])

    def test_theme_applies_even_when_storage_is_blocked(self):
        got = self.run_cases([{"kind": "theme", "value": "dark", "blockStore": True}])[0]
        self.assertEqual((got["attr"], got["pressed"]), ("dark", ["dark"]))

    def test_confirm_window_uses_unknown_count_text(self):
        node = os_node(None, None)
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "os_all", "target": "db1", "ctx": {"node": node}},
                              {"kind": "describe", "state": page_state(), "action": "os_all", "target": "db1",
                               "ctx": {"node": os_node(3, None)}},
                              {"kind": "describe", "state": page_state(), "action": "os_all", "target": "db1", "ctx": {"node": os_node(3, 4)}}])
        self.assertIn("보안 알 수 없음, 일반 알 수 없음", got[0]["lines"][0]["text"])
        self.assertIn("보안 3개, 일반 알 수 없음", got[1]["lines"][0]["text"])
        self.assertIn("보안 3개, 일반 4개", got[2]["lines"][0]["text"])
        self.assertNotIn("undefined", json.dumps(got, ensure_ascii=False))
        self.assertNotIn("null", json.dumps(got, ensure_ascii=False))

    # ---- 위쪽 타일: 모르는 값은 초록 0으로 보이지 않는다.

    def full(self, **over):
        state = dict(patch=self.patch_of(db1=os_node(0, 0)), images={"nodes": {"db1": image_node(ctr("web", "nginx:1", "up_to_date"))}},
                     kev={"items": []})
        state.update(over)
        return self.probe(**state)["tileList"]

    def test_tiles_are_green_zero_only_when_everything_is_known(self):
        tiles = self.full()
        self.assertEqual([(t["cls"].split()[1], t["num"]) for t in tiles], [("green", "0")] * 5)
        self.assertFalse(any("모르는" in t["lab"] for t in tiles))

    def test_tiles_without_any_file_show_question_marks(self):
        tiles = self.probe()["tileList"]
        self.assertEqual([t["num"] for t in tiles], ["0", "?", "?", "?", "?"])
        self.assertTrue(all("gray" in t["cls"] for t in tiles))
        self.assertTrue(all(t["lab"].endswith("(모르는 장비 있음)") for t in tiles))  # 장비가 하나도 없는 조치 필요 칸도 같다.

    def test_security_tile_unknown_cases(self):
        for name, patch_json in (("nodes 없음", {"generated_at": 1}), ("sec null", self.patch_of(db1=os_node(None, None))),
                                 ("조회 실패", self.patch_of(db1=os_node(None, None, scan_ok=False)))):
            with self.subTest(name):
                t = self.full(patch=patch_json)[1]
                self.assertEqual((t["num"], "gray" in t["cls"], t["lab"]), ("0", True, "보안 업데이트(모르는 장비 있음)"))
        t = self.full(patch=self.patch_of(db1=os_node(2, 0), web1=os_node(None, None)))[1]
        self.assertEqual((t["num"], "red" in t["cls"], t["lab"]), ("2", True, "보안 업데이트(모르는 장비 있음)"))
        t = self.full(patch=self.patch_of(db1=os_node(0, 0)))[1]  # 모두 알면 표시가 없다.
        self.assertEqual(t["lab"], "보안 업데이트")

    def test_container_tile_unknown_cases(self):
        up = image_node(ctr("web", "nginx:1", "up_to_date"))
        bad = dict(image_node(ctr("web", "nginx:1", "up_to_date")), scan_ok=False)
        for name, images in (("nodes 없음", {"generated_at": 1}), ("조회 실패", {"nodes": {"db1": bad}}),
                             ("unknown", {"nodes": {"db1": image_node(ctr("a", "x:1", "unknown"))}}),
                             ("rate_limited", {"nodes": {"db1": image_node(ctr("a", "x:1", "rate_limited"))}})):
            with self.subTest(name):
                t = self.full(images=images)[2]
                self.assertEqual((t["num"], "gray" in t["cls"], t["lab"]), ("0", True, "컨테이너 업데이트(모르는 장비 있음)"))
        t = self.full(images={"nodes": {"db1": image_node(ctr("a", "x:1"), ctr("b", "y:1", "unknown"))}})[2]
        self.assertEqual((t["num"], "orange" in t["cls"], t["lab"]), ("1", True, "컨테이너 업데이트(모르는 장비 있음)"))
        self.assertEqual(self.full(images={"nodes": {"db1": up}})[2]["lab"], "컨테이너 업데이트")

    def test_reboot_tile_unknown_cases(self):
        for name, patch_json in (("nodes 없음", {"generated_at": 1}), ("값 없음", self.patch_of(db1=os_node(0, 0, reboot_required=None))),
                                 ("문자열", self.patch_of(db1=os_node(0, 0, reboot_required="no")))):
            with self.subTest(name):
                t = self.full(patch=patch_json)[3]
                self.assertEqual((t["num"], "gray" in t["cls"], t["lab"]), ("0", True, "재부팅 필요 장비(모르는 장비 있음)"))
        t = self.full(patch=self.patch_of(db1=os_node(0, 0, reboot_required=True), web1=os_node(0, 0, reboot_required=None)))[3]
        self.assertEqual((t["num"], "red" in t["cls"], t["lab"]), ("1", True, "재부팅 필요 장비(모르는 장비 있음)"))
        self.assertEqual(self.full()[3]["lab"], "재부팅 필요 장비")

    def test_vulnerability_and_attention_tiles_unknown_cases(self):
        t = self.full(kev={"generated_at": 1})[4]
        self.assertEqual((t["num"], "gray" in t["cls"], t["lab"]), ("0", True, "해당 취약점(모르는 장비 있음)"))
        t = self.full(kev={"items": [{"cve": "CVE-2026-0001", "matched": True, "nodes": ["db1"], "software": ["OpenSSH"], "os_package": False,
                                      "vendor": "v", "product": "OpenSSH", "name": "n", "added": "2026-01-01"}]})[4]
        self.assertEqual((t["num"], "red" in t["cls"], t["lab"]), ("1", True, "해당 취약점"))
        t = self.full(patch={"nodes": {}}, images={"nodes": {}})[0]  # 장비가 하나도 없으면 조치 필요 0을 믿을 수 없다.
        self.assertEqual((t["num"], "gray" in t["cls"], t["lab"]), ("0", True, "조치 필요 장비(모르는 장비 있음)"))
        self.assertEqual(self.full()[0]["lab"], "조치 필요 장비")

    # ---- 확인하지 못한 컨테이너는 최신이 아니다.

    def test_unverified_containers_make_the_card_gray_with_reason(self):
        images = {"nodes": {"mgmt": image_node(ctr("a", "x:1", "unknown"), ctr("b", "y:1", "rate_limited"), ctr("c", "z:1", "up_to_date"))}}
        d = self.one("mgmt", images=images)
        self.assertEqual(d["level"], "gray")
        self.assertEqual(d["reason"], "컨테이너 2개의 새 버전을 확인하지 못해 확인 불가")
        self.assertIn("새 버전을 확인하지 못한 컨테이너가 2개 있습니다.", d["text"])
        self.assertNotIn("업데이트할 컨테이너가 없습니다.", d["text"])

    def test_unverified_containers_do_not_hide_red_or_orange(self):
        images = {"nodes": {"mgmt": image_node(ctr("a", "x:1", "unknown"), ctr("b", "y:1"))}}
        self.assertEqual(self.one("mgmt", images=images)["level"], "orange")
        both = dict(images=images, patch=self.patch_of(mgmt=os_node(2, 0)))
        self.assertEqual(self.one("mgmt", **both)["level"], "red")

    def test_gray_reasons_are_joined(self):
        images = {"nodes": {"mgmt": image_node(ctr("a", "x:1", "unknown"))}}
        failed = pkg_node({"brew": src(False, error="brew 종료 코드 1"), "macos": src(count=0)})
        d = self.one("mgmt", images=images, patch=self.patch_of(mgmt=os_node(0, None)), packages={"nodes": {"mgmt": failed}})
        self.assertEqual(d["level"], "gray")
        self.assertEqual(d["reason"], "보류 중인 업데이트 수를 알 수 없고 설치 패키지를 일부 조회하지 못하고 컨테이너 1개의 새 버전을 확인하지 못해 확인 불가")
        d = self.one("mgmt", images=images, packages={"nodes": {"mgmt": failed}})
        self.assertEqual(d["reason"], "설치 패키지를 일부 조회하지 못하고 컨테이너 1개의 새 버전을 확인하지 못해 확인 불가")
        d = self.one("mgmt", patch=self.patch_of(mgmt=os_node(0, None)), images={"nodes": {"mgmt": image_node(ctr("a", "x:1", "unknown"))}})
        self.assertEqual(d["reason"], "보류 중인 업데이트 수를 알 수 없고 컨테이너 1개의 새 버전을 확인하지 못해 확인 불가")

    def test_container_section_says_none_to_update_only_when_all_checked(self):
        d = self.one("mgmt", images={"nodes": {"mgmt": image_node(ctr("c", "z:1", "up_to_date"))}})
        self.assertIn("업데이트할 컨테이너가 없습니다.", d["text"])
        self.assertNotIn("업데이트할 앱이 없습니다.", d["text"])
        self.assertNotIn("새 버전을 확인하지 못한", d["text"])

    # ---- 설치 패키지 목록이 잘렸을 때와 전체 업데이트 확인 창

    def test_installed_list_cut_notice(self):
        items = [{"source": "brew", "name": "p%d" % i, "from": "1", "to": "2"} for i in range(3)]
        d = self.one("mgmt", packages={"nodes": {"mgmt": pkg_node({"brew": src(count=203)}, items)}})
        self.assertIn("목록은 3개까지만 보입니다.", d["text"])
        d = self.one("mgmt", packages={"nodes": {"mgmt": pkg_node({"brew": src(count=5, dropped=2)}, items)}})
        self.assertNotIn("까지만 보입니다", d["text"])  # 버린 수를 빼면 목록과 맞는다.
        d = self.one("mgmt", packages={"nodes": {"mgmt": pkg_node({"brew": src(count=3)}, items)}})
        self.assertNotIn("까지만 보입니다", d["text"])

    def os_all_lines(self, node):
        got = self.run_cases([{"kind": "describe", "state": page_state(), "action": "os_all", "target": "db1", "ctx": {"node": node}}])[0]
        return got["lines"]

    def test_os_all_docker_absence_is_stated_only_for_a_complete_list(self):
        pk = [{"name": "vim.x86_64", "class": "other", "from": "", "to": "9"}, {"name": "bash.x86_64", "class": "security", "from": "", "to": "5"}]
        lines = self.os_all_lines(os_node(1, 1, packages=pk))
        self.assertIn("docker와 containerd와 runc는 이번 목록에 들어 있지 않습니다.", [l["text"] for l in lines])
        unknown = "전체 목록을 몰라 Docker 관련 패키지가 들어 있는지 알 수 없습니다. 컨테이너가 다시 시작될 수 있습니다."
        for name, node in (("목록이 짧다", os_node(1, 5, packages=pk)), ("일반을 모른다", os_node(1, None, packages=pk)),
                           ("모두 모른다", os_node(None, None, packages=pk)), ("건수만 있다", os_node(2, 3, packages=[])),
                           ("목록이 길다", os_node(0, 0, packages=pk))):
            with self.subTest(name):
                lines = self.os_all_lines(node)
                self.assertEqual([l for l in lines if l["text"] == unknown], [{"text": unknown, "kind": "emph"}])
                self.assertNotIn("docker와 containerd와 runc는 이번 목록에 들어 있지 않습니다.", [l["text"] for l in lines])

    def test_os_all_docker_found_and_nothing_pending(self):
        pk = [{"name": "docker-ce.x86_64", "class": "other", "from": "", "to": "27"}]
        lines = self.os_all_lines(os_node(0, 1, packages=pk))
        self.assertTrue(any(l.get("kind") == "emph" and "docker-ce.x86_64" in l["text"] for l in lines))
        lines = self.os_all_lines(os_node(0, 0, packages=[]))  # 합이 0이고 목록도 비었으면 아무 줄도 더하지 않는다.
        self.assertFalse(any("docker" in l["text"] for l in lines))
        self.assertFalse(any("Docker" in l["text"] for l in lines))

    def test_no_response_threshold_is_480_seconds(self):
        now = 1_800_000_000
        cases = [{"kind": "stale", "state": page_state(now=now), "job": {"heartbeat": now - age}} for age in (170, 400, 480, 481, 700)]
        self.assertEqual(self.run_cases(cases), [False, False, False, True, True])


    # 수정판이 없을 때의 공지 안내(CISA 권고 문장, 제조사 공지 링크, 다음 수정 기준)

    def card(self, verdict, acks=None, **extra):
        """kev 항목에 새 필드를 더해 hub1 카드를 그린다."""
        kev = self.gkev(verdict)
        kev["items"][0].update(extra)
        over = {"images": self.gimages("grafana/grafana-oss:11.6.0"), "kev": kev}
        if acks is not None:
            over["acks"] = acks
        return self.one("hub1", **over)

    def open_card(self, **extra):
        """열린 항목이다. 수정판(fix)이 있어 할 일 줄에는 공지 링크가 붙지 않으므로 링크는 펼친 곳의 공지 줄에서만 나온다."""
        return self.card(self.cverdict("vulnerable", version="11.6.0", fix="11.6.1-security-01"), **extra)

    def tidy(self, text):
        """시험용 노드는 자식 사이에 공백을 끼워 합치므로 쉼표 앞 공백을 지운다."""
        return self.flat(text).replace(" ,", ",")

    def todo(self, d):
        m = re.search(r"할 일: (.*?)(?: 우리 장비:|$)", self.tidy(d["text"]))
        self.assertTrue(m, d["text"])
        return m.group(1)

    def links_of(self, d):
        """NVD 기본 링크 둘(펼친 곳과 할 일 줄)을 뺀 공지 링크들이다."""
        return [a for a in d["anchors"] if not a["href"].startswith("https://nvd.nist.gov/")]

    # 권고 문장

    def test_required_action_translations(self):
        table = [
            ("Apply updates per vendor instructions or discontinue use of the product if updates are unavailable.",
             "제조사 안내대로 업데이트합니다. 업데이트가 없으면 제품 사용 중단을 권고합니다."),
            ("Apply updates per vendor instructions.", "제조사 안내대로 업데이트합니다."),
            ("Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.",
             "제조사 안내대로 완화 조치를 적용합니다. 클라우드 서비스는 BOD 22-01 지침을 따르고 완화 방법이 없으면 제품 사용 중단을 권고합니다."),
            ("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
             "제조사 안내대로 완화 조치를 적용합니다. 완화 방법이 없으면 제품 사용 중단을 권고합니다."),
            ("Apply mitigations in accordance with vendor instructions. Follow BOD 26-04 for federal agencies.",
             "제조사 안내대로 완화 조치를 적용합니다. 미국 연방기관용 BOD 26-04 지침도 함께 안내합니다. 완화 방법이 없으면 제품 사용 중단을 권고합니다."),
            ("The impacted product is end-of-life (EoL) and/or end-of-service (EoS). Users should discontinue utilization of the product. Other text.",
             "지원이 끝난 제품입니다. 사용 중단을 권고합니다."),
            ("The impacted product is end-of-life and may be in use.", "지원이 끝난 제품입니다. 아직 쓰고 있으면 연결을 끊으라고 권고합니다."),
        ]
        for original, ko in table:
            d = self.open_card(required_action=original)
            self.assertIn("CISA 권고: " + ko, self.flat(d["text"]), original)
            self.assertNotIn("Apply", d["text"])
            self.assertIn({"title": original, "text": "CISA 권고: " + ko}, d["titled"], original)

    def test_required_action_other_text_is_kept_without_title(self):
        d = self.open_card(required_action="Patch it now.")
        self.assertIn("CISA 권고: Patch it now.", self.flat(d["text"]))
        self.assertEqual([t for t in d["titled"] if t["text"].startswith("CISA 권고")], [])

    def test_required_action_prefix_order_picks_the_longer_row_first(self):
        d = self.open_card(required_action="Apply updates per vendor instructions or discontinue use of the product if updates are unavailable.")
        self.assertNotIn("CISA 권고: 제조사 안내대로 업데이트합니다. 제품", d["text"])
        self.assertEqual(d["text"].count("제품 사용 중단을 권고합니다"), 1)

    # 링크 검사와 합치기

    def notice(self, **extra):
        return self.links_of(self.open_card(**extra))

    def test_links_reject_unsafe_urls(self):
        bad = ['https://a.example/x"y', "https://a.example/x y", "https://a.example/x\ny", "https://a.example/x\n", 'https://a.example/<b>',
               "https://a.example/x'y", "https://a.example/x`y", "http://a.example/x", "javascript:alert(1)", "https://a.example/" + "a" * 300,
               "ftp://a.example/x", "//a.example/x", "https://", "https://./x"]
        self.assertEqual(self.notice(vendor_links=bad), [])
        self.assertEqual(self.notice(advisories=[{"url": u, "mitigation": True} for u in bad]), [])
        self.assertEqual(self.notice(vendor_links=["https://a.example/" + "a" * 282])[0]["href"], "https://a.example/" + "a" * 282)  # 300자는 통과한다.
        self.assertEqual(self.notice(vendor_links=["https://a.example/" + "a" * 283]), [])
        self.assertEqual(self.notice(vendor_links=["https://a.example/x\\y", "https://localhost/x", "https://a..b/x", "https://-/x"]), [])
        self.assertEqual([a["text"] for a in self.notice(advisories=[{"url": "https://a.example/", "mitigation": "yes"}])], ["a.example"])

    def test_links_exclude_nvd_and_cisa_hosts_but_keep_lookalikes(self):
        urls = ["https://nvd.nist.gov/vuln/detail/CVE-1", "https://CISA.gov/x", "https://www.cisa.gov/x", "https://WWW.CISA.GOV./x",
                "https://cisa.gov./x", "https://evilcisa.gov/x", "https://cisa.gov.evil.example/x", "https://notcisa.gov/x"]
        got = [a["text"] for a in self.notice(vendor_links=urls)]
        self.assertEqual(got, ["evilcisa.gov", "cisa.gov.evil.example", "notcisa.gov"])
        d = self.open_card(vendor_links=urls)
        self.assertEqual([a["href"] for a in d["anchors"] if a["href"] in urls],
                         ["https://evilcisa.gov/x", "https://cisa.gov.evil.example/x", "https://notcisa.gov/x"])

    def test_links_are_built_as_safe_anchors_with_host_text(self):
        got = self.notice(vendor_links=["https://Vendor.Example.com./security/advisory?id=1", "https://b.example:8443/x"])
        self.assertEqual(got, [
            {"href": "https://Vendor.Example.com./security/advisory?id=1", "text": "vendor.example.com", "target": "_blank", "rel": "noopener noreferrer"},
            {"href": "https://b.example:8443/x", "text": "b.example", "target": "_blank", "rel": "noopener noreferrer"}])

    def test_links_dedupe_limit_and_mitigation_first(self):
        d = self.open_card(
            advisories=[{"url": "https://a.example/1", "mitigation": False}, {"url": "https://b.example/2", "mitigation": True},
                        {"url": "https://c.example/3", "mitigation": False}, {"url": "https://a.example/1", "mitigation": True}],
            vendor_links=["https://c.example/3", "https://d.example/4", "https://e.example/5", "https://f.example/6"])
        got = [(a["href"], a["text"]) for a in self.links_of(d)]
        self.assertEqual(got, [("https://b.example/2", "완화 방법(b.example)"), ("https://a.example/1", "완화 방법(a.example)"),
                               ("https://c.example/3", "c.example"), ("https://d.example/4", "d.example"), ("https://e.example/5", "e.example")])
        self.assertIn("공지: 완화 방법(b.example), 완화 방법(a.example), c.example, d.example, e.example", self.tidy(d["text"]))
        self.assertNotIn("·", d["text"])

    def test_links_limit_is_five_over_valid_ones_only(self):
        bad = [{"url": "http://x.example/%d" % i, "mitigation": True} for i in range(3)]
        good = [{"url": "https://h%d.example/" % i, "mitigation": False} for i in range(7)]
        self.assertEqual(len(self.notice(advisories=bad + good)), 5)

    def test_notice_line_only_when_a_link_survives(self):
        text = self.flat(self.open_card(vendor_links=["http://a.example/x"], required_action="Patch it now.")["text"])
        self.assertIn("CISA 권고: Patch it now.", text)
        self.assertNotIn("공지:", text)
        text = self.flat(self.open_card(vendor_links=["https://a.example/x"])["text"])
        self.assertIn("공지: a.example", text)
        self.assertNotIn("CISA 권고", text)
        text = self.flat(self.open_card(required_action="   ")["text"])
        self.assertNotIn("CISA 권고", text)

    # 닫힌 항목과 옛 파일

    FULL = {"required_action": "Apply updates per vendor instructions.", "vendor_links": ["https://a.example/x"],
            "advisories": [{"url": "https://b.example/y", "mitigation": True}]}

    def test_closed_items_have_no_guidance_or_notice_lines(self):
        patched = self.card(self.cverdict("patched"), **self.FULL)
        self.assertEqual(patched["vulns"], ["patched"])
        acked = self.card(self.cverdict("vulnerable", version="11.6.0"), acks={"acks": {"hub1|CVE-2025-4123": {"at": 1_800_000_000 - 5, "email": "o@example.com"}}}, **self.FULL)
        self.assertEqual(acked["vulns"], ["ack"])
        for d in (patched, acked):
            self.assertNotIn("CISA 권고", d["text"])
            self.assertNotIn("공지:", d["text"])
            self.assertEqual(self.links_of(d), [])
        self.assertIn("CISA 권고", self.open_card(**self.FULL)["text"])

    def test_old_kev_item_without_new_fields_renders_without_guidance(self):
        d = self.row_card()
        self.assertEqual(d["vulns"], ["open"])
        self.assertNotIn("CISA 권고", d["text"])
        self.assertNotIn("공지:", d["text"])
        self.assertIn("image 태그를 12.0.0보다 높은 버전이나 같은 갈래의 수정판으로 바꾼 뒤 이미지 갱신을 누르세요.", self.flat(d["text"]))
        d = self.hub1(None)  # 판정이 없는 항목도 마찬가지다.
        self.assertNotIn("CISA 권고", d["text"])

    def test_non_string_values_do_not_break_the_screen(self):
        weird = [None, 0, 7, 1.5, True, [], {}, {"a": 1}, [1, None, {"x": 1}], "", " "]
        for w in weird:
            d = self.open_card(required_action=w, vendor_links=w, advisories=w)
            self.assertEqual(d["vulns"], ["open"], w)
            self.assertNotIn("공지:", d["text"], w)
        d = self.open_card(required_action={"a": 1}, vendor_links=[1, None, {"url": "https://a.example/"}, ["https://b.example/"]],
                           advisories=["https://c.example/", 5, None, {"url": 5, "mitigation": "yes"}, {"url": {"x": 1}}, {"mitigation": True}])
        self.assertEqual(d["vulns"], ["open"])
        self.assertNotIn("CISA 권고", d["text"])
        self.assertNotIn("공지:", d["text"])
        for w in weird:  # 컨테이너 행의 새 값도 같다.
            v = self.cverdict("vulnerable", version="11.6.0")
            v["containers"][0].update(fix_next=w, fix_scope=w, fix_note=w)
            d = self.card(v)
            self.assertEqual(d["vulns"], ["open"], w)
            self.assertIn("image 태그를", d["text"], w)

    # 할 일 줄

    def row_card(self, version="11.6.0", extra_row=None, **row):
        v = self.cverdict("vulnerable", version=version)
        v["containers"][0].update(row)
        return self.card(v, **(extra_row or {}))

    def test_todo_with_fix_keeps_the_existing_sentence(self):
        d = self.row_card(fix="11.6.1-security-01", fix_next="12.1.0", fix_scope="minor", fix_note="open_ended",
                          extra_row=dict(vendor_links=["https://a.example/x"]))
        self.assertEqual(self.todo(d), "secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 11.6.1-security-01로 바꾼 뒤 이미지 갱신을 누르세요. NVD에서 자세히 보기")
        self.assertEqual(d["links"].count("https://nvd.nist.gov/vuln/detail/CVE-2025-4123"), 2)

    def test_todo_fix_next_same_branch(self):
        d = self.row_card(fix_next="11.6.3", fix_scope="branch")
        self.assertEqual(self.todo(d), "NVD 기준으로 같은 갈래의 11.6.3 이상이 수정판입니다. secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 바꾼 뒤 이미지 갱신을 누르세요. NVD에서 자세히 보기")

    def test_todo_fix_next_other_minor_and_major(self):
        head = "같은 갈래에서는 수정 기준을 찾지 못했습니다. NVD 기준으로 %s 이상이 수정판입니다. %s 호환성을 확인한 뒤 secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 바꾸고 이미지 갱신을 누르세요."
        d = self.row_card(fix_next="11.8.0", fix_scope="minor")
        self.assertIn(head % ("11.8.0", "다른 갈래로 바꾸는 일이라"), self.todo(d))
        d = self.row_card(fix_next="12.0.1", fix_scope="major")
        self.assertIn(head % ("12.0.1", "큰 버전 변경이라"), self.todo(d))
        self.assertNotIn("다른 갈래로 바꾸는 일", self.todo(d))

    def test_todo_fix_next_with_unknown_scope_is_treated_as_the_non_branch_wording(self):
        for scope in (None, "weird", 3):
            d = self.row_card(fix_next="12.0.1", fix_scope=scope)
            self.assertIn("같은 갈래에서는 수정 기준을 찾지 못했습니다. NVD 기준으로 12.0.1 이상이 수정판입니다. 다른 갈래로 바꾸는 일이라", self.todo(d), scope)

    def test_todo_fix_next_without_service_uses_the_image_wording(self):
        v = self.cverdict("vulnerable", version="11.6.0", service="")
        v["containers"][0].update(fix_next="11.6.3", fix_scope="branch")
        self.assertIn("같은 갈래의 11.6.3 이상이 수정판입니다. grafana/grafana-oss:11.6.0 이미지를 쓰는 설정에서 image 태그를 바꾼 뒤 이미지 갱신을 누르세요.", self.todo(self.card(v)))

    def test_todo_open_ended_shows_notice_links_or_nvd(self):
        d = self.row_card(fix_note="open_ended", extra_row=dict(vendor_links=["https://a.example/x"], advisories=[{"url": "https://b.example/y", "mitigation": True}]))
        self.assertEqual(self.todo(d), "NVD에 수정 버전이 아직 없습니다. 공지의 완화 방법을 따르세요. 완화 방법(b.example), a.example")
        self.assertEqual([a["text"] for a in self.links_of(d)], ["완화 방법(b.example)", "a.example", "완화 방법(b.example)", "a.example"])  # 펼친 곳과 할 일 줄 둘이다.
        d = self.row_card(fix_note="open_ended")
        self.assertEqual(self.todo(d), "NVD에 수정 버전이 아직 없습니다. 공지의 완화 방법을 따르세요. NVD에서 자세히 보기")

    def test_todo_unknown_keeps_the_sentence_and_appends_links(self):
        old = "secdash 프로젝트 compose 파일에서 grafana 서비스의 image 태그를 12.0.0보다 높은 버전이나 같은 갈래의 수정판으로 바꾼 뒤 이미지 갱신을 누르세요."
        for note in ("unknown", None, "weird"):
            d = self.row_card(fix_note=note, extra_row=dict(vendor_links=["https://a.example/x"]))
            self.assertEqual(self.todo(d), old + " 공지: a.example", note)
            d = self.row_card(fix_note=note)
            self.assertEqual(self.todo(d), old + " NVD에서 자세히 보기", note)

    def test_fix_next_alone_does_not_make_a_retag_button(self):
        for scope in ("branch", "minor", "major"):
            d = self.row_card(fix_next="11.6.3", fix_scope=scope, retag=True)
            self.assertEqual([b["text"] for b in d["vulnButtons"]], ["이미 조치함"], scope)
            self.assertNotIn("태그를", " ".join(b["text"] for b in d["vulnButtons"]))

    def test_unchanged_branches_stay_as_they_were(self):
        d = self.hub1(self.cverdict("vulnerable", version="11.6", pinned=False))  # 움직이는 태그: c가 없다.
        self.assertIn("할 일: 수정 버전은 NVD에서 확인하세요.", self.flat(d["text"]))
        v = self.cverdict("vulnerable", version="11.6", pinned=False)
        v["containers"][0].update(fix_next="12.0.1", fix_scope="major", fix_note="open_ended")
        d = self.card(v, vendor_links=["https://a.example/x"])
        self.assertEqual(self.todo(d), "수정 버전은 NVD에서 확인하세요. NVD에서 자세히 보기")

    def test_guidance_values_are_text_only(self):
        evil = "<img src=x onerror=alert(1)>"
        d = self.row_card(fix_next=evil, fix_scope="major", extra_row=dict(required_action=evil))
        self.assertIn(evil, d["text"])
        self.assertNotIn("img", d["tags"])

    def test_guidance_text_follows_the_style_rules(self):
        d = self.row_card(fix_next="11.8.0", fix_scope="minor", extra_row=dict(required_action="Apply mitigations in accordance with vendor instructions.",
                          vendor_links=["https://a.example/x", "https://b.example/y"]))
        for ch in ("·", "—"):
            self.assertNotIn(ch, d["text"])


class HomeUiConfigTest(unittest.TestCase):
    """운영 화면 설정 파일(patch-ui.json)이 있으면 형식과 아이콘 이름을 확인한다. 공개판에는 이 파일이 없다."""
    PATH = pathlib.Path(__file__).with_name("patch-ui.json")

    @unittest.skipUnless(PATH.exists(), "patch-ui.json이 없다")
    def test_file_matches_page_expectations(self):
        ui = json.loads(self.PATH.read_text(encoding="utf-8"))
        self.assertLessEqual(self.PATH.stat().st_size, patch.MAX_STATE_BYTES)
        self.assertTrue(isinstance(ui["host_name"], str) and ui["host_name"])
        icons = set(re.findall(r"^  (\w+): \[", patch.PAGE.read_text(encoding="utf-8").split("const ICONS = {", 1)[1].split("};", 1)[0], re.M))
        self.assertIn("server", icons)
        for dev_id, dev in ui["devices"].items():
            self.assertRegex(dev_id, patch.NAME_RE.pattern)
            self.assertTrue(set(dev) <= {"title", "subtitle", "icon", "note"}, dev_id)
            self.assertIn(dev.get("icon", "server"), icons, dev_id)
        for name, text in ui["apps"].items():
            self.assertRegex(name, patch.NAME_RE.pattern)
            self.assertTrue(isinstance(text, str) and text)
        for rule in ui["cautions"]:
            self.assertTrue(isinstance(rule["text"], str) and rule["text"])
            conditions = set(rule) - {"text"}
            self.assertTrue(conditions and conditions <= {"image_contains", "name", "name_prefix"}, rule)


if __name__ == "__main__":
    unittest.main()
