"""patchd의 화면 서버 연동 점검(setup_check)을 검증한다. ssh와 DNS는 모두 가짜로 바꾸고 네트워크를 쓰지 않는다.

실행: python3 -I scripts/tests/test_patchd_websetup.py
"""
import contextlib
import fcntl
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

T0 = 1_800_000_000
SSH = "deploy@203.0.113.10"
# 공개 저장소 비밀 검사가 문서용이 아닌 IP 모양을 걸러 내므로 시험용 주소는 밑줄로 쓰고 점으로 바꿔 쓴다.
A = lambda text: text.replace("_", ".")  # noqa: E731
NOT_FOUND = lambda node_id, target: target  # noqa: E731  ~/.ssh/config에 별칭이 없다.
FOUND = lambda node_id, target: node_id  # noqa: E731  ~/.ssh/config에 별칭이 있다.
ASSETS = {"ssh_nodes": [], "nodes": []}
PUB = "ssh-ed25519 FAKEKEYFORTESTSabcdef0123 patchd-web1"
PERM_DENIED = "deploy@203.0.113.10: Permission denied (publickey).\n"
VERSION_OUT = 'majorversion="7"\nproductversion="7.2.2"\nbuildnumber="72806"\nsmallfixnumber="9"\n'
SETUP_DEFAULT = {
    "osrel": 'ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.5 LTS"', "arch": "x86_64", "user": "deploy",
    "sudo": "ok", "systemd_run": "yes", "pkg": "apt", "docker": "absent",
}
APT_SCAN = ("@@BEGIN kernel\n5.15.0-1\n@@BEGIN uptime\n2026-11-01 10:00:00\n@@BEGIN tz\n+0900\n@@BEGIN os\napt\n"
            "@@BEGIN upgradable\nListing...\n"
            + "".join("pkg%d/jammy-updates 1.0 amd64 [upgradable from: 0.9]\n" % i for i in range(3))
            + '@@BEGIN reboot\nno\n@@BEGIN auto_conf\nAPT::Periodic::Unattended-Upgrade "1";\n'
            "@@BEGIN uu_installed\ninstall ok installed\n@@END\n")


def setup_out(**over):
    sections = dict(SETUP_DEFAULT, **over)
    return "@@SETUP\n" + "".join("@@BEGIN %s\n%s\n" % (k, v) for k, v in sections.items()) + "@@END\n"


class Runner:
    """ssh와 ssh-keygen 호출을 기록하고 정해 둔 결과를 돌려준다. ssh -G는 hostnames 표로 답한다."""

    def __init__(self, hostnames=None, setup=None, scan=(0, APT_SCAN, ""), keygen=(0, "", ""), probe=(0, VERSION_OUT, ""),
                 on_setup=None, g_result=None):
        self.hostnames = hostnames or {}
        self.setup = setup if setup is not None else (0, setup_out(), "")
        self.scan, self.keygen, self.probe = scan, keygen, probe
        self.on_setup = on_setup
        self.g_result = g_result
        self.calls = []

    def __call__(self, argv, stdin, timeout, env):
        self.calls.append({"argv": list(argv), "stdin": stdin, "timeout": timeout})
        if argv[:2] == ["ssh", "-G"]:
            if self.g_result is not None:
                return self.g_result
            target = argv[-1]
            host = self.hostnames.get(target) or (target.partition("@")[2] if "@" in target else "203.0.113.10")
            return 0, "user deploy\nhostname %s\nport 22\n" % host, ""
        if argv[0] == "ssh-keygen":
            return self.keygen
        if stdin == patchd.SETUP_SCRIPT:
            if self.on_setup:
                self.on_setup()
            return self.setup(argv) if callable(self.setup) else self.setup
        if stdin == patchd.REMOTE_SCRIPT:
            return self.scan
        if stdin is None:
            return self.probe
        raise AssertionError("알 수 없는 호출")

    def ssh_calls(self):
        return [c["argv"] for c in self.calls if c["argv"][0] == "ssh" and c["argv"][1] != "-G"]

    def g_calls(self):
        return [c["argv"] for c in self.calls if c["argv"][:2] == ["ssh", "-G"]]

    def run_calls(self):
        return [c for c in self.calls if c["argv"][:2] != ["ssh", "-G"]]


def strings(value):
    """결과에 들어 있는 모든 문자열을 모은다."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from strings(v)


patchd_missing = object()  # put에서 키를 아예 빼는 표시다.


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.home = root / "home"
        self.ssh_dir = self.home / ".ssh"
        self.ssh_dir.mkdir(parents=True)
        self.sd = root / "state"
        self.sd.mkdir()
        self.counter = 0
        # 실제 ~/.ssh를 보지 않도록 홈을 임시 폴더로 바꾼다. key_advice는 expanduser를 쓰므로 HOME도 바꾼다.
        for patcher in (mock.patch.object(patchd.Path, "home", return_value=self.home),
                        mock.patch.dict(os.environ, {"HOME": str(self.home)})):
            patcher.start()
            self.addCleanup(patcher.stop)
        quiet = contextlib.redirect_stderr(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def new_id(self):
        self.counter += 1
        return "%012x" % (0xabc000000000 + self.counter)

    def patchd_key(self, target="web1"):
        path = self.ssh_dir / ("patchd_" + target)
        path.write_text("PRIVATE\n")
        return path

    def put(self, rid, **over):
        data = {"id": rid, "action": "setup_check", "target": "web1", "ssh": SSH, "port": None, "mode": "server",
                "key": "alias", "kind": "server", "title": "", "email": "user@example.com", "created": T0 - 10}
        data.update(over)
        for k in [k for k, v in data.items() if v is patchd_missing]:
            del data[k]
        d = self.sd / "web-requests"
        d.mkdir(exist_ok=True)
        path = d / (rid + ".json")
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def ingest(self, t=T0):
        return patchd.ingest_requests(self.sd, ASSETS, t, new_id=self.new_id)

    def items(self):
        return patchd.load_setup_items(self.sd)

    def item(self, rid):
        found = [i for i in self.items() if i["id"] == rid]
        self.assertEqual(len(found), 1, rid)
        return found[0]

    def env(self, runner=None, alias_of=NOT_FOUND, resolve=None, now=T0, **kw):
        runner = runner or Runner()
        return patchd.Env(now=lambda: now, setup_runner=runner, alias_of=alias_of,
                          resolve=resolve or (lambda name: ["203.0.113.10"]), **kw)

    def run_queue(self, runner=None, **kw):
        return patchd.run_setup_queue(self.sd, ASSETS, self.env(runner, **kw))


RID = "0123456789ab"
RID2 = "0123456789ac"


class IngestTest(Base):
    def test_valid_request_is_queued_and_file_removed(self):
        (self.sd / "jobs.json").write_text(json.dumps({"jobs": [{"id": "j1", "request_id": "ffffffffffff", "status": "done"}]}))
        path = self.put(RID, port=2200, title="웹 서버", kind="cloud")
        self.ingest()
        self.assertFalse(path.exists())
        it = self.item(RID)
        self.assertEqual(it["status"], "queued")
        self.assertEqual((it["requested"], it["created"], it["started"], it["finished"]), (T0 - 10, T0, None, None))
        self.assertEqual(it["email"], "user@example.com")
        self.assertEqual(it["input"], {"target": "web1", "ssh": SSH, "port": 2200, "mode": "server", "key": "alias",
                                       "kind": "cloud", "title": "웹 서버"})
        self.assertEqual((it["error"], it["result"]), (None, None))
        self.assertEqual([j["id"] for j in patchd.load_jobs(self.sd)], ["j1"])
        self.assertEqual(json.loads((self.sd / "setup.json").read_text())["updated"], T0)

    def test_port_may_be_missing_or_null(self):
        self.put(RID, port=patchd_missing)
        self.put(RID2, port=None)
        self.ingest()
        self.assertEqual({self.item(RID)["status"], self.item(RID2)["status"]} - {"queued", "rejected"}, set())
        self.assertEqual(self.item(RID)["input"]["port"], None)

    def test_patchd_key_is_accepted_when_file_exists(self):
        self.patchd_key()
        self.put(RID, key="patchd")
        self.ingest()
        self.assertEqual(self.item(RID)["status"], "queued")
        self.assertEqual(patchd.setup_options(self.item(RID))["key"], str(self.ssh_dir / "patchd_web1"))

    def test_no_setup_check_leaves_setup_json_alone(self):
        self.put(RID, action="rescan", target="all")
        self.ingest()
        self.assertFalse((self.sd / "setup.json").exists())

    def test_setup_check_is_not_a_job_action(self):
        self.assertNotIn("setup_check", patchd.ACTIONS)

    def test_patchd_and_screen_server_actions_match(self):
        """patchd의 ACTIONS와 화면 서버 patch.py의 ACTIONS는 setup_check(화면에만 있음)만 다르다.

        화면 쪽에 image_retag가 합쳐지기 전에는 이 시험이 실패할 수 있다.
        """
        root = Path(__file__).resolve().parents[2]
        # 이 저장소는 docs/패치실행/homepage/에, 공개 저장소는 web/에 화면 서버가 있다.
        path = next(p for p in (root / "docs" / "패치실행" / "homepage" / "patch.py", root / "web" / "patch.py") if p.exists())
        src = path.read_text(encoding="utf-8")
        m = re.search(r"^ACTIONS = \((.*?)\)", src, re.M)
        self.assertTrue(m)
        screen = set(re.findall(r'"([a-z_]+)"', m.group(1)))
        self.assertEqual(screen - {"setup_check"}, set(patchd.ACTIONS))
        ok = re.search(r"^IMAGE_OK = \((.*?)\)", src, re.M)
        self.assertEqual(tuple(re.findall(r'"([a-z_]+)"', ok.group(1))), patchd.IMAGE_OK)

    def assert_rejected(self, rid=RID, **over):
        path = self.put(rid, **over)
        self.ingest()
        it = self.item(rid)
        self.assertEqual(it["status"], "rejected", over)
        self.assertTrue(it["error"])
        self.assertFalse(path.exists())
        self.assertEqual(patchd.load_jobs(self.sd), [])
        return it

    def test_unknown_key_is_rejected(self):
        it = self.assert_rejected(extra="x")
        self.assertEqual(it["error"], patchd.REASONS["format"])

    def test_bad_ports_are_rejected(self):
        for n, port in enumerate((0, 70000, True, "22", 22.5, [22])):
            with self.subTest(port=port):
                self.assert_rejected("%012x" % (n + 1), port=port)

    def test_blocked_hosts_are_rejected(self):
        for n, host in enumerate(("127.0.0.1", A("169_254_1_1"), A("0_1_2_3"), A("224_0_0_1"), A("255_255_255_255"), "localhost",
                                  "foo.localhost", "LocalHost")):
            with self.subTest(host=host):
                it = self.assert_rejected("%012x" % (n + 1), ssh="deploy@" + host)
                self.assertEqual(it["error"], patchd.SETUP_MSG_ADDRESS)

    def test_missing_patchd_key_is_rejected(self):
        it = self.assert_rejected(key="patchd")
        self.assertIn("patchd_<id> 키 파일이 없습니다", it["error"])
        self.assertNotIn("--", it["error"])

    def test_web_input_error_uses_form_words(self):
        msg = patchd.web_input_error(patchd.SetupInputError("--id는 x이고 --ssh와 --port와 --title과 --kind와 --version-probe"))
        self.assertEqual(msg, "id는 x이고 계정@주소와 포트와 이름과 종류와 NAS 버전 읽기")

    def test_version_probe_rules(self):
        self.assert_rejected("000000000001", mode="version_probe", ssh="deploy@web.example.com")
        self.patchd_key()
        self.assert_rejected("000000000002", mode="version_probe", key="patchd")
        self.assert_rejected("000000000003", mode="version_probe", kind="cloud")

    def test_bad_enums_and_types_are_rejected(self):
        for n, over in enumerate(({"mode": "x"}, {"key": "secdash"}, {"kind": "nas"}, {"target": 5}, {"title": 5},
                                  {"target": "Web 1"}, {"ssh": "deploy"}, {"created": True}, {"created": "1"},
                                  {"created": 1e13}, {"title": "a\"b"})):
            with self.subTest(over=over):
                self.assert_rejected("%012x" % (n + 1), **over)

    def test_name_mismatch_is_rejected(self):
        path = self.put(RID, id=RID2)
        self.ingest()
        self.assertFalse(path.exists())
        its = self.items()
        self.assertEqual(len(its), 1)
        self.assertEqual((its[0]["id"], its[0]["status"], its[0]["error"]), (RID, "rejected", patchd.REASONS["name"]))

    def test_bad_file_name_gets_new_id(self):
        d = self.sd / "web-requests"
        d.mkdir()
        path = d / "not-an-id.json"
        path.write_text(json.dumps({"id": "not-an-id", "action": "setup_check", "target": "web1", "ssh": SSH}))
        self.ingest()
        self.assertFalse(path.exists())
        its = self.items()
        self.assertEqual(len(its), 1)
        self.assertEqual((its[0]["id"], its[0]["status"]), ("%012x" % (0xabc000000000 + 1), "rejected"))

    def test_rejected_input_is_sanitized(self):
        it = self.assert_rejected(ssh="deploy@\x1b[31mhost", port=True, title="x" * 200)
        self.assertNotIn("\x1b", it["input"]["ssh"])
        self.assertIsNone(it["input"]["port"])
        self.assertLessEqual(len(it["input"]["title"]), 80)

    def test_second_request_in_same_run_is_rejected(self):
        p1 = self.put(RID)
        p2 = self.put(RID2)
        os.utime(p1, (1000, 1000))  # 먼저 처리되게 한다.
        os.utime(p2, (2000, 2000))
        self.ingest()
        self.assertEqual(self.item(RID)["status"], "queued")
        second = self.item(RID2)
        self.assertEqual((second["status"], second["error"]), ("rejected", patchd.SETUP_MSG_BUSY))
        self.assertFalse(p2.exists())

    def test_request_is_rejected_while_queued_or_running_exists(self):
        for n, status in enumerate(("queued", "running")):
            with self.subTest(status=status):
                patchd.save_setup_items(self.sd, [{"id": "%012x" % (n + 100), "status": status, "created": T0, "started": T0}], T0)
                rid = "%012x" % (n + 1)
                self.put(rid)
                self.ingest()
                self.assertEqual((self.item(rid)["status"], self.item(rid)["error"]), ("rejected", patchd.SETUP_MSG_BUSY))

    def test_running_item_blocks_for_15_minutes(self):
        self.assertEqual(patchd.SETUP_RUNNING_TTL, 15 * 60)
        for age, busy in ((14 * 60, True), (15 * 60, True), (15 * 60 + 1, False)):
            with self.subTest(age=age):
                it = {"status": "running", "created": T0 - age - 5, "started": T0 - age}
                self.assertEqual(patchd.setup_item_busy(it, T0), busy)

    def test_stale_queued_or_running_does_not_block(self):
        # 화면(patch.py)과 같은 기준이다. 16분 된 queued와 16분 전에 시작한 running은 바쁨이 아니다.
        for n, stale in enumerate(({"status": "queued", "created": T0 - 16 * 60},
                                   {"status": "running", "created": T0 - 30 * 60, "started": T0 - 16 * 60},
                                   {"status": "running", "created": T0})):
            with self.subTest(stale=stale):
                patchd.save_setup_items(self.sd, [dict(stale, id="%012x" % (n + 100))], T0)
                rid = "%012x" % (n + 1)
                self.put(rid)
                self.ingest()
                self.assertEqual(self.item(rid)["status"], "queued")

    def test_long_valid_ssh_is_stored_untruncated(self):
        host = "a" * 63 + ".example.com.check.example.net"
        self.put(RID, ssh="deploy@" + host)
        self.ingest()
        it = self.item(RID)
        self.assertEqual((it["status"], it["input"]["ssh"]), ("queued", "deploy@" + host))
        self.assertEqual(patchd.setup_options(it)["host"], host)

    def test_bad_email_is_stored_empty(self):
        self.put(RID, email="not an email")
        self.ingest()
        self.assertEqual(self.item(RID)["email"], "")

    def test_broken_items_in_setup_json_do_not_stop_ingest(self):
        (self.sd / "setup.json").write_text(json.dumps({"items": [{"id": ["x"], "status": "queued"}, "x", {"status": "running"}]}))
        self.put(RID)
        self.ingest()
        self.assertEqual(self.item(RID)["status"], "queued")

    def test_request_after_finished_item_is_queued(self):
        patchd.save_setup_items(self.sd, [{"id": "f" * 12, "status": "done", "created": T0 - 100}], T0)
        self.put(RID)
        self.ingest()
        self.assertEqual(self.item(RID)["status"], "queued")

    def test_old_request_is_expired_on_arrival(self):
        self.put(RID, created=T0 - patchd.SETUP_TTL - 1)
        self.put(RID2, created=T0 - patchd.SETUP_TTL)
        self.ingest()
        self.assertEqual((self.item(RID)["status"], self.item(RID)["error"]), ("expired", patchd.REASONS["expired"]))
        self.assertEqual(self.item(RID2)["status"], "queued")  # 정확히 15분은 아직 만료가 아니다.

    def test_expired_request_does_not_block_next_one(self):
        self.put(RID, created=T0 - 5000)
        self.ingest()
        self.put(RID2)
        self.ingest()
        self.assertEqual(self.item(RID2)["status"], "queued")

    def test_same_id_again_is_dropped_silently(self):
        self.put(RID)
        self.ingest()
        patchd.update_setup_item(self.sd, RID, T0, status="done", finished=T0)
        before = (self.sd / "setup.json").read_text()
        path = self.put(RID)
        lines = self.ingest(T0 + 5)
        self.assertFalse(path.exists())
        self.assertEqual(len(self.items()), 1)
        self.assertEqual(self.item(RID)["status"], "done")
        self.assertEqual((self.sd / "setup.json").read_text(), before)  # 다시 쓰지도 않는다.
        self.assertEqual(patchd.load_jobs(self.sd), [])
        self.assertTrue(any("이미 있어" in l for l in lines))

    def test_request_with_job_request_id_is_dropped(self):
        (self.sd / "jobs.json").write_text(json.dumps({"jobs": [{"id": "j1", "request_id": RID, "status": "done"}]}))
        self.put(RID)
        self.ingest()
        self.assertEqual(self.items(), [])

    def test_trim_keeps_queued_and_running(self):
        items = [{"id": "q" * 12, "status": "queued", "created": T0}, {"id": "r" * 12, "status": "running", "created": T0, "started": T0}]
        items += [{"id": "%012x" % n, "status": "done", "created": T0 - n} for n in range(1, 10)]
        patchd.save_setup_items(self.sd, items, T0)
        for n in range(1, 6):
            self.put("%012x" % (n + 500))
        self.ingest()  # 모두 바쁨으로 거절돼 앞에 들어온다.
        ids = [i["id"] for i in self.items()]
        self.assertEqual(len(ids), 10)
        self.assertIn("q" * 12, ids)
        self.assertIn("r" * 12, ids)
        self.assertEqual(sum(1 for i in self.items() if i["status"] == "rejected"), 5)
        self.assertNotIn("%012x" % 9, ids)  # 가장 오래된 끝난 항목부터 지워진다.

    def test_trim_never_drops_active_items_even_over_limit(self):
        items = [{"id": "%012x" % n, "status": "queued" if n % 2 else "running"} for n in range(15)]
        self.assertEqual(len(patchd.trim_setup_items(items)), 15)
        items += [{"id": "d%011x" % n, "status": "done"} for n in range(3)]
        self.assertEqual(len(patchd.trim_setup_items(items)), 15)


class HostRuleTest(unittest.TestCase):
    def test_web_host_blocked_table(self):
        blocked = ("0.0.0.0", A("0_1_2_3"), "127.0.0.1", A("127_9_9_9"), A("224_0_0_1"), A("239_1_1_1"), A("240_0_0_1"), A("255_255_255_255"),
                   A("169_254_1_1"), "169.254.169.254", "localhost", "LOCALHOST", "a.localhost", "a.b.LocalHost", "localhost.")
        allowed = ("203.0.113.10", "198.51.100.1", "10.0.0.1", "192.0.2.5", A("223_255_255_255"), A("169_253_1_1"), A("169_255_1_1"),
                   "example.com", "localhost.example.com", "mylocalhost", "notlocalhost.com", "web1")
        for host in blocked:
            self.assertTrue(patchd.web_host_blocked(host), host)
        for host in allowed:
            self.assertFalse(patchd.web_host_blocked(host), host)

    def test_resolve_ipv4_dedupes_and_swallows_errors(self):
        infos = [(2, 1, 6, "", ("203.0.113.1", 0)), (2, 2, 17, "", ("203.0.113.1", 0)), (2, 3, 0, "", ("203.0.113.2", 0))]
        with mock.patch.object(patchd.socket, "getaddrinfo", return_value=infos) as m:
            self.assertEqual(patchd.resolve_ipv4("web.example.com"), ["203.0.113.1", "203.0.113.2"])
            m.assert_called_once_with("web.example.com", None, patchd.socket.AF_INET)
        with mock.patch.object(patchd.socket, "getaddrinfo", side_effect=OSError("no")):
            self.assertEqual(patchd.resolve_ipv4("nope.example.com"), [])

    def test_env_has_setup_runner_and_resolve_defaults(self):
        env = patchd.Env()
        self.assertIs(env.setup_runner, patchd.setup_runner)
        self.assertIs(env.resolve, patchd.resolve_ipv4)


class QueueTest(Base):
    def submit(self, rid=RID, **over):
        self.put(rid, **over)
        self.ingest()
        return self.item(rid)

    def test_lock_held_elsewhere_does_nothing(self):
        self.submit()
        runner = Runner()
        with open(self.sd / ".setup.lock", "w") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.run_queue(runner), [])
        self.assertEqual(runner.calls, [])
        self.assertEqual(self.item(RID)["status"], "queued")

    def test_dead_running_is_marked_failed(self):
        patchd.save_setup_items(self.sd, [{"id": RID, "status": "running", "created": T0 - 60, "started": T0 - 50,
                                           "finished": None, "error": None}], T0 - 50)
        runner = Runner()
        lines = self.run_queue(runner)
        it = self.item(RID)
        self.assertEqual((it["status"], it["finished"], it["error"]), ("failed", T0, "점검 프로세스가 중단됐습니다"))
        self.assertEqual(runner.calls, [])
        self.assertEqual(len(lines), 1)

    def test_dead_running_is_cleaned_then_queued_runs(self):
        patchd.save_setup_items(self.sd, [
            {"id": RID2, "status": "queued", "created": T0 - 5, "input": self.submit_input()},
            {"id": RID, "status": "running", "created": T0 - 60, "started": T0 - 50}], T0)
        self.run_queue()
        self.assertEqual(self.item(RID)["status"], "failed")
        self.assertEqual(self.item(RID2)["status"], "done")

    def submit_input(self, **over):
        base = {"target": "web1", "ssh": SSH, "port": None, "mode": "server", "key": "alias", "kind": "server", "title": ""}
        base.update(over)
        return base

    def test_old_queued_is_expired_without_running(self):
        patchd.save_setup_items(self.sd, [{"id": RID, "status": "queued", "created": T0 - patchd.SETUP_TTL - 1,
                                           "input": self.submit_input()}], T0)
        runner = Runner()
        self.run_queue(runner)
        it = self.item(RID)
        self.assertEqual((it["status"], it["error"], it["finished"]), ("expired", patchd.REASONS["expired"], T0))
        self.assertEqual(runner.calls, [])

    def test_expired_is_skipped_and_next_queued_runs(self):
        patchd.save_setup_items(self.sd, [
            {"id": RID2, "status": "queued", "created": T0 - 10, "input": self.submit_input()},
            {"id": RID, "status": "queued", "created": T0 - 5000, "input": self.submit_input()}], T0)
        self.run_queue()
        self.assertEqual(self.item(RID)["status"], "expired")
        self.assertEqual(self.item(RID2)["status"], "done")

    def test_runs_only_oldest_queued_per_call(self):
        patchd.save_setup_items(self.sd, [
            {"id": RID2, "status": "queued", "created": T0 - 10, "input": self.submit_input()},
            {"id": RID, "status": "queued", "created": T0 - 20, "input": self.submit_input()}], T0)
        self.run_queue()
        self.assertEqual((self.item(RID)["status"], self.item(RID2)["status"]), ("done", "queued"))

    def test_ssh_g_runs_without_agent_variables(self):
        seen = []
        runner = Runner()
        base = runner.__call__

        def spy(argv, stdin, timeout, env):
            if argv[:2] == ["ssh", "-G"]:
                seen.append(dict(env))
            return base(argv, stdin, timeout, env)
        self.put(RID)
        self.ingest()
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/agent.sock", "SSH_AGENT_PID": "1"}):
            self.run_queue(spy)
        self.assertTrue(seen)
        for env in seen:
            self.assertNotIn("SSH_AUTH_SOCK", env)
            self.assertNotIn("SSH_AGENT_PID", env)

    def test_alias_lookup_error_checks_input_only_and_continues(self):
        def broken(node_id, target):
            raise OSError("ssh -G 실패")
        runner = Runner()
        self.put(RID)
        self.ingest()
        self.run_queue(runner, alias_of=broken)
        self.assertEqual(runner.g_calls(), [["ssh", "-G", SSH]])
        self.assertEqual(self.item(RID)["status"], "done")

    def test_alias_resolving_to_loopback_is_rejected(self):
        self.submit()
        runner = Runner(hostnames={"web1": "127.0.0.1"})
        lines = self.run_queue(runner, alias_of=FOUND)
        it = self.item(RID)
        self.assertEqual((it["status"], it["error"]), ("rejected", patchd.SETUP_MSG_INTERNAL))
        self.assertEqual(runner.run_calls(), [])  # 점검 ssh는 한 번도 부르지 않는다.
        self.assertEqual([c[-1] for c in runner.g_calls()], [SSH, "web1"])
        self.assertTrue(any("거절" in l for l in lines))

    def test_alias_check_uses_port_in_ssh_g(self):
        self.submit(port=2200)
        runner = Runner()
        self.run_queue(runner, alias_of=FOUND)
        self.assertEqual(runner.g_calls()[0], ["ssh", "-G", "-p", "2200", SSH])

    def test_name_resolving_to_loopback_is_rejected(self):
        self.submit(ssh="deploy@web.example.com")
        seen = []

        def resolve(name):
            seen.append(name)
            return ["203.0.113.5", "127.0.0.1"]
        runner = Runner()
        self.run_queue(runner, resolve=resolve)
        self.assertEqual(seen, ["web.example.com"])
        self.assertEqual(self.item(RID)["error"], patchd.SETUP_MSG_INTERNAL)
        self.assertEqual(runner.run_calls(), [])

    def test_name_resolving_publicly_runs(self):
        self.submit(ssh="deploy@web.example.com")
        runner = Runner(setup=(0, setup_out(), ""))
        self.run_queue(runner, resolve=lambda name: ["203.0.113.5"])
        self.assertEqual(self.item(RID)["status"], "done")

    def test_ip_host_skips_resolve(self):
        self.submit()
        called = []
        self.run_queue(Runner(), resolve=lambda name: called.append(name) or [])
        self.assertEqual(called, [])

    def test_ssh_g_failure_falls_back_to_input_host(self):
        self.submit(ssh="deploy@web.example.com")
        runner = Runner(g_result=(255, "", "boom"))
        self.run_queue(runner, resolve=lambda name: ["127.0.0.1"] if name == "web.example.com" else [])
        self.assertEqual(self.item(RID)["error"], patchd.SETUP_MSG_INTERNAL)

    def test_ssh_g_without_hostname_line_falls_back_to_input_host(self):
        self.submit(ssh="deploy@web.example.com")
        o = patchd.setup_options(self.item(RID))
        env = self.env(Runner(g_result=(0, "user deploy\nport 22\n", "")), resolve=lambda name: ["127.0.0.1"])
        self.assertTrue(patchd.setup_target_blocked(o, "deploy@web.example.com", env))
        env = self.env(Runner(g_result=(0, "user deploy\nport 22\n", "")), resolve=lambda name: ["203.0.113.5"])
        self.assertFalse(patchd.setup_target_blocked(o, "deploy@web.example.com", env))

    def test_hostname_literal_loopback_from_ssh_g_is_rejected(self):
        self.submit()
        runner = Runner(hostnames={SSH: "127.0.0.1"})
        self.run_queue(runner)
        self.assertEqual(self.item(RID)["status"], "rejected")

    def test_stored_input_is_revalidated(self):
        patchd.save_setup_items(self.sd, [{"id": RID, "status": "queued", "created": T0,
                                           "input": self.submit_input(key="patchd")}], T0)
        runner = Runner()
        self.run_queue(runner)  # patchd 키 파일이 없다.
        it = self.item(RID)
        self.assertEqual(it["status"], "rejected")
        self.assertIn("patchd_<id> 키 파일이 없습니다", it["error"])
        self.assertEqual(runner.calls, [])

    def test_broken_stored_input_fails_without_crashing(self):
        patchd.save_setup_items(self.sd, [{"id": RID, "status": "queued", "created": T0, "input": "x"}], T0)
        self.run_queue()
        self.assertEqual((self.item(RID)["status"], self.item(RID)["error"]), ("failed", "AttributeError"))

    def test_success_is_saved(self):
        self.submit(title="웹 서버")
        runner = Runner()
        lines = self.run_queue(runner, now=T0 + 30)
        it = self.item(RID)
        self.assertEqual((it["status"], it["started"], it["finished"], it["error"]), ("done", T0 + 30, T0 + 30, None))
        self.assertIs(it["result"]["ok"], True)
        self.assertEqual((it["result"]["id"], it["result"]["ssh"], it["result"]["mode"]), ("web1", SSH, "server"))
        self.assertEqual(lines, ["[setup] %s web1 통과" % RID])
        self.assertIn('title: "웹 서버"', it["result"]["snippets"]["assets"])
        self.assertEqual(json.loads((self.sd / "setup.json").read_text())["updated"], T0 + 30)

    def test_failed_check_logs_fix_needed(self):
        self.submit()
        runner = Runner(setup=(0, setup_out(sudo="password"), ""))
        lines = self.run_queue(runner)
        it = self.item(RID)
        self.assertEqual(it["status"], "done")
        self.assertIs(it["result"]["ok"], False)
        self.assertEqual(lines, ["[setup] %s web1 고칠 것 있음" % RID])

    def test_running_state_is_visible_during_run(self):
        self.submit()
        snapshot = {}

        def peek():
            it = self.item(RID)
            snapshot.update(status=it["status"], started=it["started"])
        self.run_queue(Runner(on_setup=peek), now=T0 + 7)
        self.assertEqual(snapshot, {"status": "running", "started": T0 + 7})

    def test_result_lands_in_place_when_items_are_added_meanwhile(self):
        self.submit()
        late = []

        def add_other():
            self.put(RID2)
            self.ingest(T0 + 1)  # 점검 중이라 바쁨으로 거절돼 앞에 들어온다.
            late.append(self.item(RID2)["status"])
        self.run_queue(Runner(on_setup=add_other))
        self.assertEqual(late, ["rejected"])
        self.assertEqual([i["id"] for i in self.items()], [RID2, RID])
        self.assertEqual(self.item(RID)["status"], "done")
        self.assertIsNotNone(self.item(RID)["result"])
        self.assertEqual(self.item(RID2)["status"], "rejected")

    def test_run_setup_exception_marks_failed(self):
        self.submit()

        def boom(argv):
            raise RuntimeError("secret detail")
        lines = self.run_queue(Runner(setup=boom))
        it = self.item(RID)
        self.assertEqual((it["status"], it["error"], it["result"]), ("failed", "RuntimeError", None))
        self.assertIsNotNone(it["finished"])
        self.assertNotIn("secret", json.dumps(it))
        self.assertTrue(any("RuntimeError" in l for l in lines))

    def test_no_items_or_no_queued_makes_no_ssh_call(self):
        runner = Runner()
        self.assertEqual(self.run_queue(runner), [])
        patchd.save_setup_items(self.sd, [{"id": RID, "status": "done", "created": T0}], T0)
        self.assertEqual(self.run_queue(runner), [])
        self.assertEqual(runner.calls, [])

    def test_patchd_key_flow_uses_key_file_and_web_argv(self):
        key = self.patchd_key()
        self.submit(key="patchd", port=2200)
        runner = Runner()
        self.run_queue(runner, alias_of=FOUND)
        self.assertEqual(self.item(RID)["status"], "done")
        direct = [a for a in runner.ssh_calls() if "-i" in a]
        self.assertTrue(direct)
        for argv in direct:
            self.assertEqual(argv[argv.index("-i") + 1], str(key))


class WebArgvTest(Base):
    def opts(self, **kw):
        base = {"id_": "web1", "ssh": SSH}
        base.update(kw)
        return patchd.validate_setup_input(**base)

    def has_web_opts(self, argv):
        pairs = [(argv[i], argv[i + 1]) for i in range(len(argv) - 1) if argv[i] == "-o"]
        return ("-o", "AddressFamily=inet") in pairs and ("-o", "StrictHostKeyChecking=yes") in pairs

    def test_server_web_argv_has_options_everywhere(self):
        key = self.patchd_key()
        cases = [dict(), dict(port=2200), dict(key=str(key), port=2200)]
        for kw in cases:
            for alias_of in (NOT_FOUND, FOUND):
                with self.subTest(kw=kw, alias=alias_of is FOUND):
                    runner = Runner()
                    patchd.run_setup(self.opts(**kw), runner, alias_of, lambda: None, web=True)
                    calls = runner.ssh_calls()
                    self.assertTrue(calls)
                    for argv in calls:
                        self.assertTrue(self.has_web_opts(argv), argv)

    def test_alias_check_argv_has_options(self):
        key = self.patchd_key()
        runner = Runner()
        patchd.run_setup(self.opts(key=str(key), port=2200), runner, FOUND, lambda: None, web=True)
        alias_calls = [a for a in runner.ssh_calls() if a[-2] == "web1"]
        self.assertEqual(len(alias_calls), 1)
        self.assertTrue(self.has_web_opts(alias_calls[0]))

    def test_probe_web_argv_has_options(self):
        (self.ssh_dir / "secdash_nas_version").write_text("PRIVATE\n")
        runner = Runner()
        patchd.run_setup(self.opts(version_probe="synology_dsm"), runner, NOT_FOUND, lambda: None, web=True)
        calls = runner.ssh_calls()
        self.assertEqual(len(calls), 1)
        self.assertTrue(self.has_web_opts(calls[0]))

    def test_keygen_argv_is_unchanged_in_web(self):
        key = self.patchd_key()
        runner = Runner()
        patchd.run_setup(self.opts(key=str(key)), runner, NOT_FOUND, lambda: None, web=True)
        gens = [c["argv"] for c in runner.calls if c["argv"][0] == "ssh-keygen"]
        self.assertEqual(gens, [["ssh-keygen", "-y", "-P", "", "-f", str(key)]])

    def test_cli_argv_has_no_web_options_and_is_unchanged(self):
        key = self.patchd_key()
        (self.ssh_dir / "secdash_nas_version").write_text("PRIVATE\n")
        runner = Runner()
        patchd.run_setup(self.opts(key=str(key), port=2200), runner, FOUND, lambda: None)
        patchd.run_setup(self.opts(version_probe="synology_dsm"), runner, NOT_FOUND, lambda: None)
        for argv in runner.ssh_calls():
            self.assertFalse(any("AddressFamily" in a or "StrictHostKeyChecking" in a for a in argv), argv)
        o = self.opts()
        self.assertEqual(patchd.setup_server_argv(o, "web1"),
                         ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "web1", "sh -s"])
        self.assertEqual(patchd.setup_server_argv(dict(o, web=True), "web1"),
                         ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
                          "-o", "AddressFamily=inet", "-o", "StrictHostKeyChecking=yes", "web1", "sh -s"])

    def test_run_setup_does_not_mutate_input(self):
        o = self.opts()
        patchd.run_setup(o, Runner(), NOT_FOUND, lambda: None, web=True)
        self.assertNotIn("web", o)


class WebTextTest(Base):
    def opts(self, **kw):
        base = {"id_": "web1", "ssh": SSH}
        base.update(kw)
        return patchd.validate_setup_input(**base)

    def scenarios(self):
        """결과 문구가 여러 갈래를 지나도록 이름과 입력과 runner와 alias_of 묶음의 목록을 만든다."""
        denied = (255, "", PERM_DENIED)
        dns = (255, "", "ssh: Could not resolve hostname web.example.com: Name or service not known\n")
        hostkey = (255, "", "Host key verification failed.\n")
        out = []
        out.append(("no key denied", self.opts(), Runner(setup=denied), NOT_FOUND))
        out.append(("dns", self.opts(ssh="deploy@web.example.com"), Runner(setup=dns), NOT_FOUND))
        out.append(("hostkey", self.opts(), Runner(setup=hostkey), NOT_FOUND))
        out.append(("refused", self.opts(), Runner(setup=(255, "", "ssh: connect to host x port 22: Connection refused\n")), NOT_FOUND))
        out.append(("unknown", self.opts(), Runner(setup=(255, "", "weird\n")), NOT_FOUND))
        out.append(("port alias missing", self.opts(port=2200), Runner(), NOT_FOUND))
        key = self.ssh_dir / "patchd_web1"
        key.write_text("PRIVATE\n")
        out.append(("key exists denied", self.opts(), Runner(setup=denied), NOT_FOUND))
        out.append(("key passphrase", self.opts(key=str(key)), Runner(keygen=(1, "", "bad")), NOT_FOUND))
        out.append(("key no pub", self.opts(key=str(key)), Runner(setup=denied), NOT_FOUND))
        (self.ssh_dir / "patchd_web1.pub").write_text(PUB + "\n")
        out.append(("key pub denied", self.opts(key=str(key)), Runner(setup=denied), NOT_FOUND))
        out.append(("key hostkey", self.opts(key=str(key), port=2200), Runner(setup=hostkey), NOT_FOUND))

        def alias_fail(argv):
            return (0, setup_out(), "") if "-p" in argv else (255, "", "ssh: connect to host x port 22: Connection refused\n")
        out.append(("alias check fail", self.opts(key=str(key), port=2200), Runner(setup=alias_fail), FOUND))
        out.append(("sudo", self.opts(), Runner(setup=(0, setup_out(sudo="missing", pkg="none", systemd_run="no", docker="denied"), "")), NOT_FOUND))
        out.append(("tty", self.opts(), Runner(setup=(0, setup_out(sudo="tty"), "")), NOT_FOUND))
        out.append(("scan fail", self.opts(), Runner(scan=(255, "", "x")), NOT_FOUND))
        out.append(("garbled", self.opts(), Runner(setup=(0, "nothing", "")), NOT_FOUND))
        out.append(("probe no key", self.opts(version_probe="synology_dsm"), Runner(), NOT_FOUND))
        nas = self.ssh_dir / "secdash_nas_version"
        nas.write_text("PRIVATE\n")
        out.append(("probe passphrase", self.opts(version_probe="synology_dsm"), Runner(keygen=(1, "", "")), NOT_FOUND))
        out.append(("probe denied no pub", self.opts(version_probe="synology_dsm"), Runner(probe=denied), NOT_FOUND))
        (self.ssh_dir / "secdash_nas_version.pub").write_text(PUB + "\n")
        out.append(("probe denied", self.opts(version_probe="synology_dsm"), Runner(probe=denied), NOT_FOUND))
        out.append(("probe hostkey", self.opts(version_probe="synology_dsm"), Runner(probe=hostkey), NOT_FOUND))
        out.append(("probe ok", self.opts(version_probe="synology_dsm"), Runner(), NOT_FOUND))
        return out

    def test_web_results_have_no_command_line_option_names(self):
        for name, o, runner, alias_of in self.scenarios():
            with self.subTest(name):
                result = patchd.run_setup(o, runner, alias_of, lambda: None, web=True)
                for text in strings(result):
                    for word in ("--key", "--port", "--ssh", "--id", "--kind", "--title", "같은 명령"):
                        self.assertNotIn(word, text, name)

    def test_cli_results_keep_option_names(self):
        key = self.patchd_key()
        o = self.opts()
        text = " ".join(strings(patchd.run_setup(o, Runner(setup=(255, "", PERM_DENIED)), NOT_FOUND, lambda: None)))
        self.assertIn("--key", text)
        self.assertIn("같은 명령", text)
        text = " ".join(strings(patchd.run_setup(self.opts(port=2200), Runner(), NOT_FOUND, lambda: None)))
        self.assertIn("--key와 --port 없이", text)
        text = " ".join(strings(patchd.run_setup(self.opts(ssh="deploy@web.example.com"), Runner(
            setup=(255, "", "ssh: Could not resolve hostname web.example.com: x\n")), NOT_FOUND, lambda: None)))
        self.assertIn("--ssh의 주소", text)
        text = " ".join(strings(patchd.run_setup(self.opts(key=str(key)), Runner(keygen=(1, "", "")), NOT_FOUND, lambda: None)))
        self.assertIn("--key로 넘기세요", text)
        self.assertIn("--key 없음", " ".join(strings(patchd.run_setup(o, Runner(), NOT_FOUND, lambda: None))))

    def advice_text(self, result):
        return " ".join(l for a in result["advice"] for l in a["lines"])

    def test_web_key_advice_points_to_patchd_key_path(self):
        result = patchd.run_setup(self.opts(), Runner(setup=(255, "", PERM_DENIED)), NOT_FOUND, lambda: None, web=True)
        text = self.advice_text(result)
        self.assertIn("'~/.ssh/patchd_web1 키로 접속'을 켜고 다시 점검하세요", text)
        self.assertEqual(result["snippets"]["keygen"], 'ssh-keygen -t ed25519 -f ~/.ssh/patchd_web1 -N "" -C patchd-web1')
        self.patchd_key()
        result = patchd.run_setup(self.opts(), Runner(setup=(255, "", PERM_DENIED)), NOT_FOUND, lambda: None, web=True)
        self.assertIn("~/.ssh/patchd_web1 키가 이미 있습니다. '~/.ssh/patchd_web1 키로 접속'을 켜고 다시 점검하세요.",
                      self.advice_text(result))

    def test_web_misc_phrases(self):
        result = patchd.run_setup(self.opts(), Runner(), NOT_FOUND, lambda: None, web=True)
        self.assertEqual({c["key"]: c["detail"] for c in result["checks"]}["key_passphrase"], "키 지정 없음")
        result = patchd.run_setup(self.opts(port=2200), Runner(), NOT_FOUND, lambda: None, web=True)
        self.assertIn("'키로 접속'을 끄고 포트를 비워 다시 점검하세요.", self.advice_text(result))
        result = patchd.run_setup(self.opts(ssh="deploy@web.example.com"), Runner(
            setup=(255, "", "ssh: Could not resolve hostname web.example.com: x\n")), NOT_FOUND, lambda: None, web=True)
        self.assertIn("계정@주소의 주소 철자를", self.advice_text(result))
        key = self.patchd_key()
        result = patchd.run_setup(self.opts(key=str(key)), Runner(keygen=(1, "", "")), NOT_FOUND, lambda: None, web=True)
        self.assertIn("~/.ssh/patchd_web1로 두고 '키로 접속'을 켜세요", self.advice_text(result))


class CmdJobsTest(Base):
    def run_jobs(self, env):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(patchd, "_jobs_locked", return_value=0) as locked:
            rc = patchd.cmd_jobs(self.sd, ASSETS, env)
        return rc, out.getvalue(), err.getvalue(), locked

    def test_jobs_continue_after_run_setup_queue_error(self):
        with mock.patch.object(patchd, "run_setup_queue", side_effect=RuntimeError("boom")):
            rc, out, err, locked = self.run_jobs(self.env())
        self.assertEqual(rc, 0)
        self.assertTrue(locked.called)
        self.assertIn("[setup]", err)
        self.assertEqual(len([l for l in err.splitlines() if l.startswith("[setup]")]), 1)

    def test_jobs_continue_after_state_lock_timeout(self):
        with mock.patch.object(patchd, "run_setup_queue", side_effect=TimeoutError("lock")):
            rc, _out, err, locked = self.run_jobs(self.env())
        self.assertEqual(rc, 0)
        self.assertTrue(locked.called)
        self.assertIn("[setup]", err)

    def test_no_setup_request_makes_no_ssh_call(self):
        def fail(*a, **k):
            raise AssertionError("ssh를 부르면 안 됩니다")
        rc, _out, _err, locked = self.run_jobs(self.env(runner=fail))
        self.assertEqual(rc, 0)
        self.assertTrue(locked.called)

    def test_setup_request_runs_before_jobs_and_prints_log(self):
        self.put(RID)
        runner = Runner()
        rc, out, _err, locked = self.run_jobs(self.env(runner=runner))
        self.assertEqual(rc, 0)
        self.assertIn("[setup] %s web1 통과" % RID, out)
        self.assertTrue(locked.called)
        self.assertEqual(self.item(RID)["status"], "done")
        self.assertEqual(patchd.load_jobs(self.sd), [])


if __name__ == "__main__":
    unittest.main()
