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

    def test_page_icons_fall_back_to_server(self):
        source = patch.PAGE.read_text(encoding="utf-8")
        self.assertIn("own(ICONS, d.icon) ? d.icon : 'server'", source)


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
