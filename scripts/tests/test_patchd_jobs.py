"""patchd의 작업 큐(jobs)와 동작 실행을 검증한다. 시각과 sleep과 ssh와 docker와 HTTP는 모두 가짜로 바꾼다.

실행: python3 -I scripts/tests/test_patchd_jobs.py
"""
import contextlib
import fcntl
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

# 이 파일의 시험은 로컬 노드 mgmt와 프록시 노드 edge를 쓴다(실제 설정 파일에는 기대지 않는다).
TEST_SETTINGS = {"local_node": "mgmt", "proxy_node": "edge", "timezone": "Asia/Seoul", "cli_image": None,
                 "caution": {"name_prefixes": [], "image_contains": []},
                 "health_units": ["fail2ban", "nginx"], "health_nft_table": "geo_filter"}
_settings_patch = mock.patch.dict(patchd.SETTINGS, TEST_SETTINGS)


def setUpModule():
    _settings_patch.start()


def tearDownModule():
    _settings_patch.stop()


T0 = 1_800_000_000
JOB = "0123456789ab"
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
ID1 = "sha256:" + "1" * 64
ID2 = "sha256:" + "2" * 64
HASH = "c" * 64
CTR = "abc123def456"

ASSETS = {
    "ssh_nodes": [{"id": "edge", "ssh": "u@p"}, {"id": "web1", "ssh": "u@o"}, {"id": "web2", "ssh": "u@a"}],
    "nodes": [{"id": "edge"}, {"id": "mgmt"}, {"id": "db1"}, {"id": "nas", "schedule": True},
              {"id": "sensor", "powered": False}],
    "domains": [
        {"name": "home.example.com", "node": "mgmt", "upstream": "192.0.2.20:8080", "auth": "oauth2"},
        {"name": "docker.example.com", "node": "edge", "upstream": "192.0.2.30:8082", "auth": "oauth2"},
        {"name": "nas.example.com", "node": "nas", "upstream": "198.51.100.10:8443", "auth": "app"},
        {"name": "sensor.example.com", "node": "sensor", "upstream": "198.51.100.40:8000", "auth": "app"},
        {"name": "me.example.com", "node": "db1", "upstream": "", "auth": "public"},
    ],
}

SCAN_APT = "@@BEGIN os\napt\n@@BEGIN reboot\nno\n@@BEGIN uu_installed\ninstall ok installed\n@@END\n"
SCAN_DNF = "@@BEGIN os\ndnf\n@@END\n"
HEALTH_A = "boot_id=aaa\nfail2ban=active\nnginx=absent\ndocker=3\ngeo=yes\nsshd=ok\n"
HEALTH_B = "boot_id=aaa\nfail2ban=active\nnginx=absent\ndocker=2\ngeo=yes\nsshd=ok\n"
POLL_OK = "0\n@@UNIT\nActiveState=inactive\n"
BREW = "/opt/homebrew/bin/brew"
BREW_ARGV = ["/usr/bin/env", "HOMEBREW_AUTO_UPDATE_SECS=3600", "HOMEBREW_NO_ENV_HINTS=1", BREW, "outdated", "--json=v2"]
LIST_AT = T0 - 3600  # 가짜 Homebrew 목록 파일의 수정 시각이다. 시험은 실제 홈 폴더를 읽지 않는다.
BREW_NONE = '{"formulae": [], "casks": []}'
MACOS_NONE = "Software Update Tool\n\nFinding available software\nNo new software available.\n"


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.clock = Clock()
        self.sent = []
        self.counter = 0
        self.packages_calls = []
        self.write("patch.json", {"generated_at": T0, "nodes": {"edge": {"os": "apt"}, "web1": {"os": "dnf"}}})
        self.write("images.json", {"generated_at": T0, "nodes": {"mgmt": {"scan_ok": True, "containers": []},
                                                                   "web2": {"scan_ok": True, "containers": []}}})

    def tearDown(self):
        self.td.cleanup()

    def write(self, name, data):
        (self.sd / name).write_text(json.dumps(data), encoding="utf-8")

    def new_id(self):
        self.counter += 1
        return "%012x" % self.counter

    def fake_packages(self, argv, timeout):
        """진짜 brew와 softwareupdate를 실행하지 않는다. 다른 명령이 오면 시험이 실패한다."""
        self.packages_calls.append((list(argv), timeout))
        if argv == BREW_ARGV:
            return 0, BREW_NONE, ""
        if argv == ["/usr/sbin/softwareupdate", "-l"]:
            return 0, "", MACOS_NONE
        self.fail("예상하지 못한 패키지 명령 %r" % (argv,))

    def env(self, **kw):
        base = dict(now=self.clock.now, packages_runner=self.fake_packages, packages_platform="darwin",
                    brew_finder=lambda: BREW, brew_list_time=lambda: LIST_AT, sleep=self.clock.sleep,
                    send=lambda text, creds, buttons=None: self.sent.append(text),
                    creds_loader=lambda: ("1:a", "2"), alias_of=lambda i, t: t, runner=lambda alias: SCAN_APT,
                    images_runner=lambda node, alias: "@@BEGIN docker\nabsent\n@@END\n",
                    http=lambda m, u, h: (200, {"docker-content-digest": D2}, b""),
                    http_status=lambda url, timeout=10: 200, docker_ready=lambda: True,
                    realpath=lambda p: p, new_id=self.new_id,
                    ssh=lambda *a, **k: self.fail("예상하지 못한 ssh 호출 %r" % (a,)),
                    local=lambda *a, **k: self.fail("예상하지 못한 로컬 명령 %r" % (a,)))
        base.update(kw)
        return patchd.Env(**base)

    def jobs(self):
        return patchd.load_jobs(self.sd)

    def put(self, rid, mtime=None, **over):
        data = {"id": rid, "action": "os_all", "target": "edge", "email": "user@example.com", "created": T0 - 10}
        data.update(over)
        d = self.sd / "web-requests"
        d.mkdir(exist_ok=True)
        p = d / (rid + ".json")
        p.write_text(json.dumps(data), encoding="utf-8")
        if mtime:
            os.utime(p, (mtime, mtime))
        return p

    def ingest(self):
        return patchd.ingest_requests(self.sd, ASSETS, T0, new_id=self.new_id)


    def capture(self):
        """update_job 호출마다 넘어간 필드를 모은다. (호출 목록, 패치 컨텍스트)를 돌려준다."""
        calls = []
        real = patchd.update_job

        def spy(sd, jid, t, **fields):
            calls.append(fields)
            return real(sd, jid, t, **fields)
        return calls, mock.patch.object(patchd, "update_job", side_effect=spy)

    @staticmethod
    def actives(calls):
        """기록된 순서대로 active였던 단계 키를 중복 없이 모은다."""
        seq = []
        for f in calls:
            for st in f.get("steps") or []:
                if st["state"] == "active" and (not seq or seq[-1] != st["key"]):
                    seq.append(st["key"])
        return seq

    def queue(self, action, target, project="", service=""):
        job = patchd.make_job("aaaaaaaaaaaa", {"action": action, "target": target, "project": project,
                                               "service": service}, "queued", T0, "", self.new_id)
        patchd.save_jobs(self.sd, [job], T0)
        return job

    def step_states(self):
        return [(st["key"], st["state"]) for st in self.jobs()[0]["steps"]]

    def run_progress(self, job, env):
        calls, patcher = self.capture()
        with patcher, contextlib.redirect_stdout(io.StringIO()):
            patchd.run_job(env, self.sd, ASSETS, job)
        return calls


class IngestTest(Base):
    def test_valid_request_is_queued_and_file_removed(self):
        p = self.put("aaaaaaaaaaaa")
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["status"], j["action"], j["target"], j["email"], j["request_id"]),
                         ("queued", "os_all", "edge", "user@example.com", "aaaaaaaaaaaa"))
        self.assertEqual(j["created"], T0)
        self.assertFalse(p.exists())

    def test_name_mismatch_rejected(self):
        p = self.put("aaaaaaaaaaaa", id="bbbbbbbbbbbb")
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["status"], j["result"]), ("rejected", patchd.REASONS["name"]))
        self.assertFalse(p.exists())

    def test_unknown_action_and_untrusted_text_not_stored(self):
        self.put("aaaaaaaaaaaa", action="<script>x</script>", target="rm -rf", email="evil")
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual(j["result"], patchd.REASONS["action"])
        self.assertEqual((j["action"], j["target"], j["email"]), ("", "", ""))

    def test_targets(self):
        self.put("aaaaaaaaaaaa", target="nope")
        self.put("bbbbbbbbbbbb", action="rescan", target="edge")
        self.put("cccccccccccc", action="image_update", target="edge", project="p", service="s")
        self.put("dddddddddddd", action="image_update", target="mgmt", project="x;y", service="s")
        self.put("eeeeeeeeeeee", action="image_update", target="mgmt", project="p", service="s")
        self.put("ffffffffffff", action="rescan", target="all")
        self.ingest()
        by = {j["request_id"]: j for j in self.jobs()}
        self.assertEqual(by["aaaaaaaaaaaa"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["bbbbbbbbbbbb"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["cccccccccccc"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["dddddddddddd"]["result"], patchd.REASONS["format"])
        self.assertEqual(by["eeeeeeeeeeee"]["status"], "queued")
        self.assertEqual(by["ffffffffffff"]["status"], "queued")

    def test_expiry_uses_first_seen_not_file_created(self):
        self.put("aaaaaaaaaaaa", created=T0 - 99999)
        self.put("bbbbbbbbbbbb", action="reboot", created=T0 + 999999)
        self.put("cccccccccccc", action="os_security", created=1)
        self.ingest()
        by = {j["request_id"]: j for j in self.jobs()}
        self.assertEqual({k: v["status"] for k, v in by.items()},
                         {"aaaaaaaaaaaa": "queued", "bbbbbbbbbbbb": "queued", "cccccccccccc": "queued"})
        self.assertTrue(all(v["created"] == T0 for v in by.values()))  # 처음 본 시각이다.
        self.assertEqual(by["aaaaaaaaaaaa"]["requested"], T0 - 99999)  # 파일의 created는 기록용이다.

    def test_non_finite_or_missing_created_rejected(self):
        d = self.sd / "web-requests"
        d.mkdir()
        (d / "aaaaaaaaaaaa.json").write_text('{"id": "aaaaaaaaaaaa", "action": "rescan", "target": "all", "created": 1e999}')
        self.put("bbbbbbbbbbbb", action="rescan", target="all", created="soon")
        self.ingest()
        self.assertEqual({j["result"] for j in self.jobs()}, {patchd.REASONS["format"]})

    def test_unlink_failure_is_logged(self):
        self.put("aaaaaaaaaaaa")
        with mock.patch.object(patchd.os, "unlink", side_effect=OSError("읽기 전용")):
            lines = self.ingest()
        self.assertTrue(any("지우지 못했습니다" in l for l in lines))
        self.assertEqual(len(self.jobs()), 1)

    def test_rejected_jobs_keep_latest_10(self):
        jobs = [{"id": "r%d" % i, "status": "rejected"} for i in range(15)] + [{"id": "d", "status": "done"}]
        out = patchd.trim_jobs(jobs, T0)
        self.assertEqual([x["id"] for x in out if x["status"] == "rejected"], ["r%d" % i for i in range(10)])
        self.assertIn("d", [x["id"] for x in out])

    def test_recent_reboot_job_is_never_trimmed(self):
        jobs = [{"id": "d%d" % i, "status": "done", "action": "rescan"} for i in range(60)]
        jobs += [{"id": "rb", "status": "done", "action": "reboot", "started": T0 - 100},
                 {"id": "rbold", "status": "done", "action": "reboot", "started": T0 - 9999}]
        out = [x["id"] for x in patchd.trim_jobs(jobs, T0)]
        self.assertEqual(len(out), 50)
        self.assertIn("rb", out)
        self.assertNotIn("rbold", out)
        rej = [{"id": "x%d" % i, "status": "rejected", "action": "reboot", "created": T0 - 10} for i in range(12)]
        self.assertEqual(len(patchd.trim_jobs(rej, T0)), 12)

    def test_duplicate_dropped(self):
        a, b = self.put("aaaaaaaaaaaa"), self.put("bbbbbbbbbbbb")
        lines = self.ingest()
        self.assertEqual(len(self.jobs()), 1)
        self.assertTrue(any("이미 있어 버렸습니다" in l for l in lines))
        self.assertFalse(a.exists() or b.exists())
        self.put("cccccccccccc")  # 큐에 같은 요청이 남아 있는 동안은 계속 버린다.
        self.ingest()
        self.assertEqual(len(self.jobs()), 1)

    def test_same_request_id_not_run_twice(self):
        self.put("aaaaaaaaaaaa")
        self.ingest()
        j = self.jobs()[0]
        patchd.update_job(self.sd, j["id"], T0, status="done")
        self.put("aaaaaaaaaaaa")  # 파일 삭제가 안 된 채 다시 읽힌 경우
        self.ingest()
        self.assertEqual(len(self.jobs()), 1)

    def test_symlink_rejected_and_target_untouched(self):
        outside = self.sd / "outside.json"
        outside.write_text(json.dumps({"id": "aaaaaaaaaaaa", "action": "rescan", "target": "all", "created": T0}))
        d = self.sd / "web-requests"
        d.mkdir()
        os.symlink(str(outside), str(d / "aaaaaaaaaaaa.json"))
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["status"], j["result"]), ("rejected", patchd.REASONS["unreadable"]))
        self.assertTrue(outside.exists())
        self.assertFalse((d / "aaaaaaaaaaaa.json").is_symlink())

    def test_too_big_and_not_json(self):
        d = self.sd / "web-requests"
        d.mkdir()
        (d / "aaaaaaaaaaaa.json").write_text(json.dumps({"id": "aaaaaaaaaaaa", "pad": "x" * 5000}))
        (d / "bbbbbbbbbbbb.json").write_text("not json")
        self.ingest()
        by = {j["request_id"]: j for j in self.jobs()}
        self.assertEqual(by["aaaaaaaaaaaa"]["result"], patchd.REASONS["unreadable"])
        self.assertEqual(by["bbbbbbbbbbbb"]["result"], patchd.REASONS["format"])

    def test_at_most_20_per_run(self):
        for i in range(25):
            self.put("%012x" % (0x100 + i), action="image_update", target="mgmt", project="p", service="s%d" % i,
                     mtime=T0 - 1000 + i)
        self.ingest()
        self.assertEqual(len(self.jobs()), 20)
        self.assertEqual(len(list((self.sd / "web-requests").iterdir())), 5)

    def test_jobs_trimmed_to_50_keeping_active(self):
        jobs = [{"id": "q%d" % i, "status": "queued", "request_id": "r%d" % i} for i in range(3)]
        jobs += [{"id": "d%d" % i, "status": "done", "request_id": "x%d" % i} for i in range(60)]
        out = patchd.trim_jobs(jobs)
        self.assertEqual(len(out), 50)
        self.assertEqual([j["id"] for j in out[:3]], ["q0", "q1", "q2"])


class QueueTest(Base):
    def run_jobs(self, executors, env=None):
        with mock.patch.dict(patchd.EXECUTORS, executors):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = patchd.cmd_jobs(self.sd, ASSETS, env or self.env())
        return rc, out.getvalue()

    def test_runs_oldest_first_and_records(self):
        self.put("aaaaaaaaaaaa", action="os_security", target="web1", mtime=T0 - 50)
        self.put("bbbbbbbbbbbb", action="rescan", target="all", mtime=T0 - 40)
        order = []

        def rec(env, sd, assets, job, note):
            order.append((job["action"], job["target"]))
            note("줄\x1b[31m하나\x1b[0m" + "x" * 300)
            return "done", "끝"
        ex = {k: rec for k in patchd.ACTIONS}
        rc, out = self.run_jobs(ex)
        self.assertEqual(rc, 0)
        self.assertEqual(order, [("os_security", "web1"), ("rescan", "all")])
        jobs = self.jobs()
        self.assertEqual([j["status"] for j in jobs], ["done", "done"])
        self.assertEqual(jobs[0]["action"], "rescan")  # 최신이 앞이다.
        self.assertTrue(all(j["started"] and j["finished"] for j in jobs))
        self.assertTrue(all(len(l) <= 200 and "\x1b" not in l for j in jobs for l in j["log"]))
        self.assertEqual(len(self.sent), 4)  # 작업마다 시작과 결과
        self.assertIn("os_security", out)

    def test_ingest_works_while_action_lock_is_held(self):
        self.put("aaaaaaaaaaaa", action="rescan", target="all")
        calls = []
        ex = {k: (lambda env, sd, assets, job, note: (calls.append(1), ("done", "ok"))[1]) for k in patchd.ACTIONS}
        with open(self.sd / ".actions.lock", "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rc, out = self.run_jobs(ex)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, [])
            self.assertEqual([j["status"] for j in self.jobs()], ["queued"])
        rc, out = self.run_jobs(ex)  # 잠금을 놓은 뒤 다음 분에 실행된다.
        self.assertEqual(calls, [1])
        self.assertEqual([j["status"] for j in self.jobs()], ["done"])

    def test_paused_queues_without_running(self):
        (self.sd / "patch-paused").write_text("")
        self.put("aaaaaaaaaaaa", action="rescan", target="all")
        rc, _ = self.run_jobs({k: (lambda *a: self.fail("실행되면 안 됩니다")) for k in patchd.ACTIONS})
        self.assertEqual([j["status"] for j in self.jobs()], ["queued"])
        self.assertTrue(json.loads((self.sd / "jobs.json").read_text())["paused"])

    def test_running_left_over_becomes_interrupted(self):
        self.write("jobs.json", {"updated_at": T0, "paused": False, "jobs": [
            {"id": "old", "request_id": "x", "action": "os_all", "target": "edge", "status": "running",
             "created": T0 - 100, "started": T0 - 90}]})
        rc, out = self.run_jobs({})
        (j,) = self.jobs()
        self.assertEqual(j["status"], "interrupted")
        self.assertTrue(j["finished"])
        self.assertTrue(any("중단" in m for m in self.sent))

    def test_interrupted_marks_active_step_failed(self):
        steps = [{"key": "prepare", "label": "사전 확인", "state": "done"},
                 {"key": "install", "label": "패키지 설치", "state": "active"},
                 {"key": "verify", "label": "상태 확인", "state": "pending"}]
        self.write("jobs.json", {"updated_at": T0, "paused": False, "jobs": [
            {"id": "old", "request_id": "x", "action": "os_all", "target": "edge", "status": "running",
             "created": T0 - 100, "started": T0 - 90, "steps": steps, "step_detail": "패키지 3/9개 설치", "progress": 33}]})
        self.run_jobs({})
        (j,) = self.jobs()
        self.assertEqual(j["status"], "interrupted")
        self.assertEqual([st["state"] for st in j["steps"]], ["done", "failed", "pending"])
        self.assertEqual((j["step_detail"], j["progress"]), (None, None))

    def test_interrupted_not_set_when_lock_held(self):
        self.write("jobs.json", {"updated_at": T0, "paused": False, "jobs": [
            {"id": "old", "action": "os_all", "target": "edge", "status": "running", "created": T0}]})
        with open(self.sd / ".actions.lock", "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.run_jobs({})
        self.assertEqual(self.jobs()[0]["status"], "running")

    def test_budget_leaves_next_job_queued(self):
        self.put("aaaaaaaaaaaa", action="rescan", target="all", mtime=T0 - 50)
        self.put("bbbbbbbbbbbb", action="os_security", target="web1", mtime=T0 - 40)
        ex = {"rescan": lambda env, sd, assets, job, note: (self.clock.sleep(2400), ("done", "ok"))[1],
              "os_security": lambda *a: self.fail("시간 예산을 넘겨 실행되면 안 됩니다")}
        self.run_jobs(dict(ex))
        by = {j["action"]: j["status"] for j in self.jobs()}
        self.assertEqual(by, {"rescan": "done", "os_security": "queued"})

    def test_stale_queued_job_expires(self):
        self.write("jobs.json", {"updated_at": T0, "paused": False, "jobs": [
            {"id": "old", "request_id": "x", "action": "rescan", "target": "all", "status": "queued",
             "created": T0 - 4000}]})
        self.run_jobs({k: (lambda *a: self.fail("만료된 작업은 실행되면 안 됩니다")) for k in patchd.ACTIONS})
        j = self.jobs()[0]
        self.assertEqual((j["status"], j["result"]), ("rejected", patchd.REASONS["expired"]))

    def test_local_docker_down_postpones_only_that_job(self):
        self.put("aaaaaaaaaaaa", action="image_update", target="mgmt", project="p", service="s", mtime=T0 - 50)
        self.put("bbbbbbbbbbbb", action="rescan", target="all", mtime=T0 - 40)
        ran = []
        ex = {k: (lambda env, sd, assets, job, note: (ran.append(job["action"]), ("done", "ok"))[1]) for k in patchd.ACTIONS}
        self.run_jobs(ex, self.env(docker_ready=lambda: False))
        by = {j["action"]: j["status"] for j in self.jobs()}
        self.assertEqual(by, {"image_update": "queued", "rescan": "done"})
        self.assertEqual(ran, ["rescan"])

    def test_without_local_node_docker_state_is_not_checked(self):
        self.put("aaaaaaaaaaaa", action="image_update", target="mgmt", project="p", service="s", mtime=T0 - 50)
        ran = []
        ex = {k: (lambda env, sd, assets, job, note: (ran.append(job["action"]), ("done", "ok"))[1]) for k in patchd.ACTIONS}
        with mock.patch.dict(patchd.SETTINGS, {"local_node": None}):
            self.run_jobs(ex, self.env(docker_ready=lambda: self.fail("로컬 노드가 없으면 Docker 대기를 보지 않습니다")))
        self.assertEqual([j["status"] for j in self.jobs()], ["done"])
        self.assertEqual(ran, ["image_update"])

    def test_executor_exception_marks_failed_and_continues(self):
        self.put("aaaaaaaaaaaa", action="os_security", target="web1", mtime=T0 - 50)
        self.put("bbbbbbbbbbbb", action="rescan", target="all", mtime=T0 - 40)

        def boom(env, sd, assets, job, note):
            raise RuntimeError("ssh 종료 코드 255")
        self.run_jobs({"os_security": boom, "rescan": lambda *a: ("done", "ok")})
        by = {j["action"]: j for j in self.jobs()}
        self.assertEqual(by["os_security"]["status"], "failed")
        self.assertIn("RuntimeError", by["os_security"]["result"])
        self.assertEqual(by["rescan"]["status"], "done")

    def test_telegram_failure_does_not_stop_job(self):
        self.put("aaaaaaaaaaaa", action="rescan", target="all")

        def bad_send(text, creds, buttons=None):
            raise RuntimeError("텔레그램 전송 실패")
        with contextlib.redirect_stderr(io.StringIO()):
            self.run_jobs({"rescan": lambda *a: ("done", "ok")}, self.env(send=bad_send))
        self.assertEqual(self.jobs()[0]["status"], "done")

    def test_quiet_when_nothing_to_do(self):
        rc, out = self.run_jobs({})
        self.assertEqual((rc, out), (0, ""))

    def test_rescan_end_to_end(self):
        self.put("aaaaaaaaaaaa", action="rescan", target="all")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            patchd.cmd_jobs(self.sd, ASSETS, self.env())
        (j,) = self.jobs()
        self.assertEqual(j["status"], "done")
        self.assertEqual(sorted(json.loads((self.sd / "patch.json").read_text())["nodes"]), ["edge", "web1", "web2"])
        self.assertIn("nodes", json.loads((self.sd / "images.json").read_text()))

    def test_refresh_after_rescans_only_that_node(self):
        self.write("patch.json", {"generated_at": 1, "nodes": {"edge": {"os": "apt", "marker": 1}, "web1": {"os": "dnf"}}})
        self.put("aaaaaaaaaaaa", action="os_security", target="web1")
        self.run_jobs({"os_security": lambda *a: ("done", "ok")})
        nodes = json.loads((self.sd / "patch.json").read_text())["nodes"]
        self.assertEqual(nodes["edge"]["marker"], 1)
        self.assertTrue(nodes["web1"]["scan_ok"])

    def test_unknown_env_argument(self):
        with self.assertRaises(TypeError):
            patchd.Env(nope=1)

    def test_help(self):
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stdout(io.StringIO()):
            patchd.main(["jobs", "--help"])
        self.assertEqual(cm.exception.code, 0)


BREW_JSON = json.dumps({
    "formulae": [
        {"name": "node", "installed_versions": ["22.1.0"], "current_version": "22.2.0", "pinned": False},
        {"name": "zlib", "installed_versions": ["1.3", "1.2"], "current_version": "1.3.1", "pinned": False},
        {"name": "tap/sub/pkg", "installed_versions": ["1.0"], "current_version": "1.1", "pinned": False},
        {"name": "held", "installed_versions": ["1"], "current_version": "2", "pinned": True},
        {"name": "evil;reboot", "installed_versions": ["1"], "current_version": "2", "pinned": False},
        {"name": "bad$(id)", "installed_versions": ["1"], "current_version": "2", "pinned": False},
        {"name": "a b", "installed_versions": ["1"], "current_version": "2", "pinned": False},
        {"name": "okname", "installed_versions": ["1"], "current_version": "2;x", "pinned": False},
        "문자열 항목",
    ],
    "casks": [
        {"name": "visual-studio-code", "installed_versions": ["1.95.0,abc123"], "current_version": "1.96.0,def456"},
        {"name": "old-cask", "installed_versions": "1.0", "current_version": "2.0"},
    ],
})
SOFTWAREUPDATE_OUT = (
    "Software Update Tool\n\nFinding available software\n"
    "Software Update found the following new or updated software:\n"
    "* Label: macOS Sequoia 15.3-24D60\n\tTitle: macOS Sequoia 15.3, Version: 15.3, Size: 3000000KiB, Recommended: YES, Action: restart, \n"
    "* Label: Command Line Tools for Xcode-16.2\n\tTitle: Command Line Tools for Xcode, Version: 16.2, Size: 700000KiB, Recommended: YES,\n")


class InstalledPackagesTest(Base):
    """관리 호스트(macOS)에 설치된 패키지 조회. 진짜 brew와 softwareupdate는 실행하지 않는다."""

    def run_cmd(self, brew=(0, BREW_JSON, ""), macos=(0, "", MACOS_NONE), platform="darwin", finder=lambda: BREW,
                progress=None, local="mgmt", list_time=lambda: LIST_AT):
        calls = []

        def runner(argv, timeout):
            calls.append((list(argv), timeout))
            if BREW in argv:
                return brew
            if argv[0] == "/usr/sbin/softwareupdate":
                return macos
            self.fail("예상하지 못한 명령 %r" % (argv,))
        out = io.StringIO()
        with mock.patch.dict(patchd.SETTINGS, {"local_node": local}), contextlib.redirect_stdout(out):
            rc = patchd.cmd_packages(self.sd, runner, platform, finder, progress, self.clock.now, list_time)
        self.calls = calls
        self.stdout = out.getvalue()
        return rc

    def node(self):
        return json.loads((self.sd / "packages.json").read_text(encoding="utf-8"))["nodes"]["mgmt"]

    def test_brew_formulae_casks_and_filters(self):
        self.assertEqual(self.run_cmd(), 0)
        n = self.node()
        self.assertEqual(self.calls, [(BREW_ARGV, 300), (["/usr/sbin/softwareupdate", "-l"], 180)])
        self.assertEqual(set(n), {"scanned_at", "sources", "items"})
        self.assertEqual(n["scanned_at"], T0)
        # pinned(held)는 세지 않는다. 센 10개 가운데 이름이나 버전이 규칙에 어긋난 5개는 센 뒤에 버린다.
        self.assertEqual(n["sources"]["brew"], {"ok": True, "error": "", "count": 10, "dropped": 5})
        self.assertEqual(n["sources"]["macos"], {"ok": True, "error": "", "count": 0, "dropped": 0})
        self.assertEqual([(i["source"], i["name"], i["from"], i["to"]) for i in n["items"]], [
            ("brew", "node", "22.1.0", "22.2.0"), ("brew", "tap/sub/pkg", "1.0", "1.1"), ("brew", "zlib", "1.2", "1.3.1"),
            ("cask", "old-cask", "1.0", "2.0"), ("cask", "visual-studio-code", "1.95.0,abc123", "1.96.0,def456")])
        top = json.loads((self.sd / "packages.json").read_text(encoding="utf-8"))
        self.assertEqual(top["generated_at"], T0)

    def test_shell_metacharacters_never_reach_the_file(self):
        self.run_cmd()
        text = (self.sd / "packages.json").read_text(encoding="utf-8")
        for bad in (";", "$(", "reboot", "evil", "a b"):
            self.assertNotIn(bad, text)

    def test_text_before_json_is_skipped(self):
        out = "==> Auto-updated Homebrew!\nUpdated 2 taps.\n" + BREW_JSON
        self.assertEqual(self.run_cmd(brew=(0, out, "Warning: something")), 0)
        self.assertEqual(self.node()["sources"]["brew"]["count"], 10)

    def test_brew_zero_outdated_is_zero(self):
        self.assertEqual(self.run_cmd(brew=(0, BREW_NONE, "")), 0)
        self.assertEqual(self.node()["sources"]["brew"], {"ok": True, "error": "", "count": 0, "dropped": 0})
        self.assertEqual(self.node()["items"], [])

    def test_brew_failures_are_unknown_not_zero(self):
        for brew in ((1, "", "Error: boom"), (124, "", ""), (127, "", ""), (0, "", ""), (0, "not json", ""),
                     (0, "{}", ""), (0, '{"formulae": [], "casks": "x"}', ""), (0, '{"formulae": []}', "")):
            with self.subTest(brew=brew):
                self.assertEqual(self.run_cmd(brew=brew), 1)
                src = self.node()["sources"]["brew"]
                self.assertFalse(src["ok"])
                self.assertIsNone(src["count"])
                self.assertTrue(src["error"])
                self.assertEqual(self.node()["sources"]["macos"]["ok"], True)  # 다른 출처는 영향이 없다.

    def test_brew_failure_keeps_macos_items(self):
        self.assertEqual(self.run_cmd(brew=(1, "", "x"), macos=(0, SOFTWAREUPDATE_OUT, "")), 1)
        n = self.node()
        self.assertEqual([i["name"] for i in n["items"]], ["macOS Sequoia 15.3", "Command Line Tools for Xcode"])
        self.assertEqual(n["sources"]["macos"], {"ok": True, "error": "", "count": 2, "dropped": 0})

    def test_without_brew_the_source_is_absent(self):
        self.assertEqual(self.run_cmd(finder=lambda: None), 0)
        self.assertEqual(self.node()["sources"], {"macos": {"ok": True, "error": "", "count": 0, "dropped": 0}})
        self.assertEqual([c[0] for c in self.calls], [["/usr/sbin/softwareupdate", "-l"]])

    def test_macos_items(self):
        self.assertEqual(self.run_cmd(brew=(0, BREW_NONE, ""), macos=(0, SOFTWAREUPDATE_OUT, "")), 0)
        n = self.node()
        self.assertEqual(n["items"], [
            {"source": "macos", "name": "macOS Sequoia 15.3", "from": "", "to": "15.3"},
            {"source": "macos", "name": "Command Line Tools for Xcode", "from": "", "to": "16.2"}])

    def test_macos_label_without_title_is_dropped_but_counted(self):
        out = SOFTWAREUPDATE_OUT + "* Label: Something-1.0\n"
        self.run_cmd(brew=(0, BREW_NONE, ""), macos=(0, out, ""))
        self.assertEqual(self.node()["sources"]["macos"], {"ok": True, "error": "", "count": 3, "dropped": 1})

    def test_macos_title_is_cleaned_and_cut(self):
        out = "* Label: x\n\tTitle: " + "가" * 100 + "\x1b[31m, Version: 1.0, Size: 1KiB\n"
        self.run_cmd(brew=(0, BREW_NONE, ""), macos=(0, out, ""))
        name = self.node()["items"][0]["name"]
        self.assertEqual(len(name), patchd.MACOS_TITLE_MAX)
        self.assertNotIn("\x1b", name)

    def test_macos_no_update_phrases(self):
        for phrase in ("No new software available.", "No updates are available."):
            for where in (0, 1):
                with self.subTest(phrase=phrase, where=where):
                    macos = (0, phrase, "") if where == 0 else (0, "", phrase)
                    self.assertEqual(self.run_cmd(macos=macos), 0)
                    self.assertEqual(self.node()["sources"]["macos"], {"ok": True, "error": "", "count": 0, "dropped": 0})

    def test_macos_output_without_phrase_or_items_is_failure(self):
        for macos in ((0, "", ""), (0, "Software Update Tool\n\nFinding available software\n", ""), (0, "무슨 말", "x"),
                      (1, "", MACOS_NONE), (1, SOFTWAREUPDATE_OUT, ""), (124, "", ""), (127, "", "")):
            with self.subTest(macos=macos):
                self.assertEqual(self.run_cmd(macos=macos), 1)
                src = self.node()["sources"]["macos"]
                self.assertFalse(src["ok"])
                self.assertIsNone(src["count"])
                self.assertEqual(self.node()["sources"]["brew"]["ok"], True)

    def test_error_text_never_contains_stderr(self):
        secret = "SECRET-TOKEN /srv/someone/path"
        self.run_cmd(brew=(1, "", secret), macos=(2, "", secret))
        text = (self.sd / "packages.json").read_text(encoding="utf-8")
        self.assertNotIn("SECRET", text)
        self.assertNotIn("someone", text)
        self.assertEqual(self.node()["sources"]["brew"]["error"], "brew 종료 코드 1")
        self.assertEqual(self.node()["sources"]["macos"]["error"], "softwareupdate 종료 코드 2")

    def test_stderr_last_line_goes_to_log_even_on_success(self):
        self.run_cmd(brew=(0, BREW_NONE, "Warning: first\nWarning: last line\n"))
        self.assertIn("[packages] brew: stderr 끝 줄: Warning: last line", self.stdout)

    def test_not_macos_or_no_local_node_does_not_touch_the_file(self):
        (self.sd / "packages.json").write_text('{"keep": 1}', encoding="utf-8")
        for platform, local in (("linux", "mgmt"), ("win32", "mgmt"), ("darwin", None)):
            with self.subTest(platform=platform, local=local):
                self.assertEqual(self.run_cmd(platform=platform, local=local), 0)
                self.assertEqual(self.calls, [])
                self.assertEqual((self.sd / "packages.json").read_text(encoding="utf-8"), '{"keep": 1}')
        (self.sd / "packages.json").unlink()
        self.run_cmd(platform="linux")
        self.assertFalse((self.sd / "packages.json").exists())

    def test_stale_or_unknown_list_time_makes_brew_count_unknown(self):
        cases = [(T0 - 36 * 3600 - 1, "Homebrew 목록이 오래돼 건수를 알 수 없습니다"),
                 (T0 - 400 * 3600, "Homebrew 목록이 오래돼 건수를 알 수 없습니다"),
                 (None, "Homebrew 목록의 시각을 알 수 없습니다")]
        for listed, error in cases:
            with self.subTest(listed=listed):
                self.assertEqual(self.run_cmd(brew=(0, BREW_JSON, ""), list_time=lambda listed=listed: listed), 1)
                n = self.node()
                self.assertEqual(n["sources"]["brew"], {"ok": False, "error": error, "count": None, "dropped": 0})
                self.assertEqual([i["source"] for i in n["items"]], [])  # 낡은 목록의 항목은 넣지 않는다.
                self.assertTrue(n["sources"]["macos"]["ok"])

    def test_stale_list_with_zero_outdated_is_not_zero(self):
        self.assertEqual(self.run_cmd(brew=(0, BREW_NONE, ""), list_time=lambda: T0 - 72 * 3600), 1)
        self.assertIsNone(self.node()["sources"]["brew"]["count"])

    def test_list_time_exactly_36_hours_old_is_fresh(self):
        self.assertEqual(self.run_cmd(brew=(0, BREW_NONE, ""), list_time=lambda: T0 - 36 * 3600), 0)
        self.assertEqual(self.node()["sources"]["brew"]["count"], 0)

    def test_list_time_is_not_read_when_brew_failed(self):
        def boom():
            raise AssertionError("brew가 실패했으면 목록 시각은 읽지 않는다")
        self.assertEqual(self.run_cmd(brew=(1, "", ""), list_time=boom), 1)
        self.assertEqual(self.node()["sources"]["brew"]["error"], "brew 종료 코드 1")

    def test_brew_list_mtime_reads_newest_internal_file_then_formula(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            api = home / "Library" / "Caches" / "Homebrew" / "api"
            (api / "internal").mkdir(parents=True)
            self.assertIsNone(patchd.brew_list_mtime({}, str(home)))
            (api / "formula.jws.json").write_text("{}")
            os.utime(api / "formula.jws.json", (T0 - 500, T0 - 500))
            self.assertEqual(patchd.brew_list_mtime({}, str(home)), T0 - 500)
            for name, at in (("packages.aaa.jws.json", T0 - 300), ("packages.bbb.jws.json", T0 - 100), ("other.json", T0)):
                (api / "internal" / name).write_text("{}")
                os.utime(api / "internal" / name, (at, at))
            self.assertEqual(patchd.brew_list_mtime({}, str(home)), T0 - 100)  # internal이 있으면 formula는 보지 않는다.

    def test_brew_list_mtime_honors_homebrew_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            (cache / "api").mkdir(parents=True)
            (cache / "api" / "formula.jws.json").write_text("{}")
            os.utime(cache / "api" / "formula.jws.json", (T0 - 42, T0 - 42))
            self.assertEqual(patchd.brew_list_mtime({"HOMEBREW_CACHE": str(cache)}, str(Path(tmp) / "nohome")), T0 - 42)

    def test_brew_runs_with_env_wrapper(self):
        self.run_cmd()
        argv = self.calls[0][0]
        self.assertEqual(argv[:3], ["/usr/bin/env", "HOMEBREW_AUTO_UPDATE_SECS=3600", "HOMEBREW_NO_ENV_HINTS=1"])
        self.assertEqual(argv[3:], [BREW, "outdated", "--json=v2"])
        self.assertEqual(patchd.BREW_LIST_MAX_AGE, 36 * 3600)

    def test_names_and_versions_ending_in_newline_are_dropped(self):
        for name, old, new in (("node\n", "1.0", "1.1"), ("node", "1.0\n", "1.1"), ("node", "1.0", "1.1\n")):
            with self.subTest(name=name, old=old, new=new):
                self.assertIsNone(patchd._pkg_item("brew", name, old, new))
        self.assertIsNotNone(patchd._pkg_item("brew", "node", "1.0", "1.1"))
        out = json.dumps({"formulae": [{"name": "zlib\n", "installed_versions": ["1.0"], "current_version": "1.1"},
                                       {"name": "ok", "installed_versions": ["1.0"], "current_version": "1.1"}],
                          "casks": []})
        items, count, dropped = patchd.parse_brew_outdated(out)
        self.assertEqual((count, dropped, [i["name"] for i in items]), (2, 1, ["ok"]))
        self.assertIsNone(patchd.PKG_VERSION_RE.fullmatch("15.3\n"))

    def test_progress_is_reported_between_the_two_commands(self):
        texts = []
        self.run_cmd(progress=texts.append)
        self.assertEqual(texts, ["macOS 업데이트를 조회하는 중"])

    def test_default_runner_wraps_failures(self):
        self.assertEqual(patchd.run_packages_cmd(["/nonexistent/definitely-not-here"], 5), (127, "", ""))
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 1)):
            self.assertEqual(patchd.run_packages_cmd(["x"], 1), (124, "", ""))

    def test_find_brew(self):
        self.assertEqual(patchd.find_brew(("/a", "/b"), lambda p: p == "/b"), "/b")
        self.assertIsNone(patchd.find_brew(("/a", "/b"), lambda p: False))
        self.assertEqual(patchd.BREW_PATHS, ("/opt/homebrew/bin/brew", "/usr/local/bin/brew"))

    def test_rescan_runs_packages_after_images_and_reports_failure_as_warning(self):
        job = self.queue("rescan", "all")
        calls = self.run_progress(job, self.env())
        self.assertEqual(self.jobs()[0]["status"], "done")
        self.assertEqual([c[0] for c in self.packages_calls], [BREW_ARGV, ["/usr/sbin/softwareupdate", "-l"]])
        self.assertIn("nodes", json.loads((self.sd / "packages.json").read_text()))
        details = [str(f["step_detail"]) for f in calls]
        self.assertTrue(any(d.startswith("서버 조회 중: edge") for d in details))
        self.assertTrue(any(d.startswith("컨테이너 조회 중: mgmt") for d in details))
        self.assertIn("macOS 업데이트를 조회하는 중", details)

        def failing(argv, timeout):
            return (1, "", "x") if BREW in argv else (0, "", MACOS_NONE)
        job = self.queue("rescan", "all")
        self.run_progress(job, self.env(packages_runner=failing))
        j = self.jobs()[0]
        self.assertEqual(j["status"], "warning")
        self.assertIn("설치 패키지", j["result"])

    def test_rescan_survives_an_exception_in_packages(self):
        def boom(argv, timeout):
            raise RuntimeError("stderr 원문 SECRET")
        job = self.queue("rescan", "all")
        with contextlib.redirect_stderr(io.StringIO()):
            self.run_progress(job, self.env(packages_runner=boom))
        j = self.jobs()[0]
        self.assertEqual(j["status"], "warning")
        self.assertNotIn("SECRET", json.dumps(j, ensure_ascii=False))
        self.assertTrue((self.sd / "patch.json").exists() and (self.sd / "images.json").exists())

    def test_rescan_estimate_and_steps(self):
        self.assertEqual(patchd.estimate_seconds(self.sd, {"action": "rescan"}), 1800)
        self.assertEqual([k for k, _ in patchd.STEPS["rescan"]], ["scan", "images", "packages"])
        self.assertEqual(dict(patchd.STEPS["rescan"])["packages"], "설치 패키지 조회")
        self.assertEqual(dict(patchd.STEPS["rescan"])["images"], "컨테이너 조회")

    def test_env_defaults_and_unknown_argument(self):
        env = patchd.Env()
        self.assertIs(env.packages_runner, patchd.run_packages_cmd)
        self.assertIs(env.brew_finder, patchd.find_brew)
        self.assertIsNone(env.packages_platform)

    def test_main_has_packages_subcommand_and_run_calls_it(self):
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stdout(io.StringIO()):
            patchd.main(["packages", "--help"])
        self.assertEqual(cm.exception.code, 0)
        order = []
        names = ("cmd_scan", "cmd_kev", "cmd_images", "cmd_packages", "cmd_notify")
        patches = [mock.patch.object(patchd, n, side_effect=lambda *a, _n=n, **k: order.append(_n) or 0) for n in names]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(patchd, "apply_settings"):
            self.assertEqual(patchd.main(["--state-dir", str(self.sd), "run"]), 0)
            self.assertEqual(patchd.main(["--state-dir", str(self.sd), "packages"]), 0)
        self.assertEqual(order, list(names) + ["cmd_packages"])

    def test_cmd_scan_and_images_report_each_server(self):
        seen = []
        with contextlib.redirect_stdout(io.StringIO()):
            patchd.cmd_scan(self.sd, ASSETS, lambda alias: SCAN_APT, lambda i, t: t, lambda: T0, progress=seen.append)
            patchd.cmd_images(self.sd, ASSETS, lambda node, alias: "@@BEGIN docker\nabsent\n@@END\n", lambda i, t: t,
                              lambda m, u, h: (200, {}, b""), lambda: T0, progress=seen.append)
        self.assertEqual(seen, ["edge", "web1", "web2", "mgmt", "edge", "web1", "web2"])


class FakeRemote:
    """패키지 적용에 쓰는 원격 서버를 흉내 낸다."""

    def __init__(self, units="", healths=(HEALTH_A, HEALTH_A), poll=POLL_OK, poll_seq=None,
                 tail="한 줄\n\x1b[31m두 줄\x1b[0m\n"):
        self.units, self.healths, self.poll = units, list(healths), poll
        self.poll_seq, self.tail = list(poll_seq or []), tail
        self.calls = []

    def __call__(self, alias, cmd, stdin=None, timeout=60):
        self.calls.append((alias, cmd, stdin))
        if cmd.startswith("systemctl list-units"):
            return self.units
        if cmd == "sh -s":
            return self.healths.pop(0) if len(self.healths) > 1 else self.healths[0]
        if "@@UNIT" in cmd:
            return self.poll_seq.pop(0) if self.poll_seq else self.poll
        if cmd.startswith("sudo -n grep -avE") and "| tail -n" in cmd:
            return self.tail
        return ""


class PackagesTest(Base):
    JOBREC = {"id": JOB, "action": "os_security", "target": "web1", "project": "", "service": "",
              "email": "evil@example.com; reboot"}

    def act(self, remote, action="os_security", target="web1", runner=None, **envkw):
        job = dict(self.JOBREC, action=action, target=target)
        notes = []
        env = self.env(ssh=remote, runner=runner or (lambda alias: SCAN_APT), **envkw)
        return patchd.act_packages(env, self.sd, ASSETS, job, notes.append), notes

    def test_security_success_and_command_shapes(self):
        remote = FakeRemote()
        (status, result), notes = self.act(remote)
        self.assertEqual(status, "done")
        cmds = [c[1] for c in remote.calls]
        upload = next(c for c in remote.calls if c[1].startswith("sudo -n sh -c"))
        self.assertEqual(upload[2], patchd.build_apply_script("apt", "security", JOB))
        self.assertIn("/var/lib/secdash/patch-%s.sh" % JOB, upload[1])
        self.assertIn("sudo -n systemd-run --unit=secdash-patch-%s /bin/sh /var/lib/secdash/patch-%s.sh" % (JOB, JOB), cmds)
        self.assertFalse(any("--collect" in c or "TimeoutStartSec" in c for c in cmds))
        self.assertFalse(any("evil" in c or "reboot" in c.replace("secdash-reboot", "") for c in cmds))
        self.assertTrue(any("두 줄" in n for n in notes))  # 제어 문자 제거는 run_job의 note가 맡는다.

    def test_script_has_env_and_rc_file_and_no_request_values(self):
        for kind in ("apt", "dnf"):
            for scope in ("security", "all"):
                body = patchd.build_apply_script(kind, scope, JOB)
                for needle in ("DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1",
                               "JOB=" + JOB, '/var/log/secdash/patch-$JOB.rc', "exit \"$rc\""):
                    self.assertIn(needle, body, (kind, scope, needle))
        self.assertIn("unattended-upgrade -v", patchd.build_apply_script("apt", "security", JOB))
        self.assertIn("--with-new-pkgs", patchd.build_apply_script("apt", "all", JOB))
        self.assertIn("--force-confold", patchd.build_apply_script("apt", "all", JOB))
        self.assertIn("DPkg::Lock::Timeout=600", patchd.build_apply_script("apt", "all", JOB))
        self.assertIn("upgrade --security", patchd.build_apply_script("dnf", "security", JOB))
        self.assertNotIn("--security", patchd.build_apply_script("dnf", "all", JOB))
        self.assertIn("install_weak_deps=False", patchd.build_apply_script("dnf", "all", JOB))
        self.assertIn("rc=75", patchd.build_apply_script("dnf", "all", JOB))
        with self.assertRaises(ValueError):
            patchd.build_apply_script("apt", "all", "x; reboot")
        with self.assertRaises(ValueError):
            patchd.build_apply_script("apt", "everything", JOB)

    def test_dnf_nonzero_rc_and_memory_guard(self):
        remote = FakeRemote(poll="1\n@@UNIT\nActiveState=failed\n")
        (status, result), _ = self.act(remote, runner=lambda a: SCAN_DNF)
        self.assertEqual(status, "failed")
        self.assertIn("종료 코드 1", result)
        remote = FakeRemote(poll="75\n@@UNIT\nActiveState=failed\n")
        (status, result), _ = self.act(remote, action="os_all", runner=lambda a: SCAN_DNF)
        self.assertEqual(status, "failed")
        self.assertIn("메모리", result)

    def test_no_rc_but_unit_ended_is_warning(self):
        remote = FakeRemote(poll="\n@@UNIT\nActiveState=inactive\n")
        (status, result), _ = self.act(remote)
        self.assertEqual(status, "warning")
        self.assertIn("결과를 알 수 없습니다", result)

    def test_timeout_is_warning_and_dnf_waits_longer(self):
        remote = FakeRemote(poll="\n@@UNIT\nActiveState=active\n")
        (status, result), _ = self.act(remote)
        self.assertEqual(status, "warning")
        self.assertIn("45분", result)
        self.assertIn("계속 실행 중", result)
        self.clock.t = T0
        remote = FakeRemote(poll="\n@@UNIT\nActiveState=active\n")
        (status, result), _ = self.act(remote, runner=lambda a: SCAN_DNF)
        self.assertIn("120분", result)

    def test_connection_drop_while_waiting_is_tolerated(self):
        state = {"n": 0}

        class Flaky(FakeRemote):
            def __call__(self, alias, cmd, stdin=None, timeout=60):
                if "@@UNIT" in cmd:
                    state["n"] += 1
                    if state["n"] < 3:
                        raise RuntimeError("ssh 종료 코드 255")
                return super().__call__(alias, cmd, stdin, timeout)
        (status, _), _ = self.act(Flaky())
        self.assertEqual(status, "done")

    def test_active_unit_rejects_apply(self):
        remote = FakeRemote(units="secdash-patch-aaaaaaaaaaaa.service loaded active running x\n")
        (status, result), _ = self.act(remote, action="os_all")
        self.assertEqual(status, "rejected")
        self.assertFalse(any(c[1].startswith("sudo -n sh -c") for c in remote.calls))

    def test_security_refused_without_uu_or_with_auto_reboot(self):
        no_uu = "@@BEGIN os\napt\n@@BEGIN uu_installed\ndeinstall ok config-files\n@@END\n"
        (status, result), _ = self.act(FakeRemote(), runner=lambda a: no_uu)
        self.assertEqual(status, "failed")
        auto = SCAN_APT.replace("@@END", '@@BEGIN auto_reboot\nUnattended-Upgrade::Automatic-Reboot "true";\n@@END')
        (status, result), _ = self.act(FakeRemote(), runner=lambda a: auto)
        self.assertEqual(status, "failed")
        (status, _), _ = self.act(FakeRemote(), action="os_all", runner=lambda a: no_uu)  # 전체 적용은 uu 없이도 된다.
        self.assertEqual(status, "done")

    def test_scan_failure_stops(self):
        (status, result), _ = self.act(FakeRemote(), runner=lambda a: "garbage")
        self.assertEqual(status, "failed")

    def test_health_difference_is_warning(self):
        remote = FakeRemote(healths=(HEALTH_A, HEALTH_B))
        (status, result), _ = self.act(remote)
        self.assertEqual(status, "warning")
        self.assertIn("docker: 3", result)

    def test_os_all_domain_failure_is_warning_with_retries(self):
        calls = []

        def status_of(url, timeout=10):
            calls.append(url)
            return 200 if len(calls) <= len(patchd.domain_names(ASSETS, "edge")) else 502  # 적용 전 측정만 정상
        remote = FakeRemote()
        (status, result), _ = self.act(remote, action="os_all", target="edge", http_status=status_of)
        self.assertEqual(status, "warning")
        self.assertIn("docker.example.com", result)

    def test_unknown_node(self):
        (status, result), _ = self.act(FakeRemote(), target="nope")
        self.assertEqual(status, "failed")

    def test_unit_end_rereads_rc_file(self):
        remote = FakeRemote(poll_seq=["\n@@UNIT\nActiveState=inactive\n", "0\n@@UNIT\nActiveState=inactive\n"])
        (status, _), _ = self.act(remote)
        self.assertEqual(status, "done")

    def test_apt_security_error_line_fails(self):
        tail = "2026-11-30 00:00:00,000 ERROR Installing the upgrades failed!\n"
        (status, result), _ = self.act(FakeRemote(tail=tail))
        self.assertEqual(status, "failed")
        self.assertIn("ERROR", result)
        (status, _), _ = self.act(FakeRemote(tail=tail), action="os_all")  # 전체 적용은 apt-get이라 이 판정을 쓰지 않는다.
        self.assertEqual(status, "done")

    NOISY = ("== start Mon\n"
             "(Reading database ... 5%\n(Reading database ... 35%\n(Reading database ... 100%\n"
             "(Reading database ... 123456 files and directories currently installed.)\n"
             "Get:1 http://archive.example.com/ubuntu jammy InRelease [270 kB]\n"
             "Hit:2 http://archive.example.com/ubuntu jammy-updates InRelease\n"
             "Ign:3 http://archive.example.com/ubuntu jammy-backports InRelease\n"
             "Setting up openssl (3.0.2-0ubuntu1.18) ...\n"
             "2 packages have been installed but needrestart is suspended\n"
             "== end rc=0\n")

    def test_final_log_read_filters_noise_before_tail(self):
        remote = FakeRemote(tail=self.NOISY)
        (status, _), notes = self.act(remote)
        self.assertEqual(status, "done")
        cmd = next(c[1] for c in remote.calls if "| tail -n" in c[1] and "@@UNIT" not in c[1])
        self.assertTrue(cmd.startswith("sudo -n grep -avE "))
        self.assertLess(cmd.index("grep -avE"), cmd.index("| tail -n %d" % patchd.LOG_LINES))
        self.assertIn(JOB + ".log", cmd)
        shown = [n for n in notes if not n.startswith("원격 단위")]
        self.assertFalse(any("Reading database" in n or n.startswith(("Get:", "Hit:", "Ign:")) for n in shown))
        self.assertFalse(any("needrestart is suspended" in n for n in shown))
        self.assertEqual(shown, ["== start Mon", "Setting up openssl (3.0.2-0ubuntu1.18) ...", "== end rc=0"])

    def test_error_verdict_survives_the_filter(self):
        tail = self.NOISY.replace("== end rc=0", "2026-11-30 00:00:00,000 ERROR Installing the upgrades failed!\n== end rc=0")
        (status, result), notes = self.act(FakeRemote(tail=tail))
        self.assertEqual(status, "failed")
        self.assertIn("ERROR", result)
        self.assertTrue(any(" ERROR " in n for n in notes))

    def test_empty_log_result_leaves_a_notice(self):
        for tail in ("", "(Reading database ... 5%\nGet:1 x\n"):
            with self.subTest(tail=tail):
                (status, _), notes = self.act(FakeRemote(tail=tail))
                self.assertIn("원격 로그를 읽지 못했습니다", notes)
        (_, _), notes = self.act(FakeRemote(tail="한 줄\n"))
        self.assertNotIn("원격 로그를 읽지 못했습니다", notes)

    def test_noise_pattern_matches_both_grep_and_python(self):
        keep = ["== end rc=0", "== start Mon", "Setting up x (1) ...", "2026 ERROR boom", "Reading database (not at start)",
                "Getting:1", "Hits: 3", "  Get:1 indented", "Unpacking x"]
        drop = ["(Reading database ... 35%", "(Reading database ... 123 files", "Get:12 http://x InRelease", "Hit:1 http://x",
                "Ign:4 http://x", "3 packages have been installed but needrestart is suspended",
                "(Reading database ... 5%\r(Reading database ... 10%"]
        text = "\n".join(keep + drop) + "\n"
        self.assertEqual(patchd.quiet_lines(text), keep)
        grep = shutil.which("grep")
        if grep:
            out = subprocess.run([grep, "-avE", patchd.LOG_NOISE], input=text, capture_output=True, text=True).stdout
            self.assertEqual(out.splitlines(), keep)

    def test_grep_a_keeps_error_and_end_lines_in_a_file_with_nul_and_bad_utf8(self):
        grep = shutil.which("grep")
        if not grep:
            self.skipTest("grep이 없다")
        raw = (b"(Reading database ... 5%\nGet:1 http://x InRelease\n"
               b"2026-11-30 00:00:00,000 ERROR Installing the upgrades failed!\x00\xff\xfe\n"
               b"Setting up \xc3\x28 broken ...\n== end rc=0\n")
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "job.log"
            f.write_bytes(raw)
            out = subprocess.run([grep, "-avE", patchd.LOG_NOISE, str(f)], capture_output=True).stdout
        lines = out.decode("utf-8", errors="replace").splitlines()
        self.assertTrue(any(" ERROR Installing the upgrades failed!" in l for l in lines))
        self.assertEqual(lines[-1], "== end rc=0")
        self.assertFalse(any(l.startswith(("(Reading database", "Get:")) for l in lines))
        self.assertIn("-avE", patchd.poll_command(JOB))

    def test_ssh_run_decodes_bad_bytes_with_replacement(self):
        done = subprocess.CompletedProcess([], 0, stdout="x", stderr="")
        with mock.patch.object(patchd.subprocess, "run", return_value=done) as run:
            patchd.ssh_run("web1", "true")
        self.assertEqual(run.call_args.kwargs.get("errors"), "replace")

    def test_poll_command_filters_tail_only(self):
        cmd = patchd.poll_command(JOB)
        self.assertIn("sudo -n grep -avE %s " % shlex.quote(patchd.LOG_NOISE), cmd)
        self.assertEqual(cmd.count("grep -avE"), 1)
        self.assertIn("| tail -n %d; " % patchd.REMOTE_TAIL_LINES, cmd)
        # 건수를 세는 읽기는 걸러지지 않은 원본을 본다.
        self.assertIn("grep -c '^Setting up '", cmd)

    def test_parse_poll_drops_noise_from_tail(self):
        text = "\n@@UNIT\nActiveState=active\n@@TAIL\n(Reading database ... 35%\nGet:1 http://x\nSetting up a\n== end rc=0\n@@SETUP\n1\n"
        self.assertEqual(patchd.parse_poll(text)["tail"], ["Setting up a", "== end rc=0"])

    def test_security_script_checks_unattended_upgrades_log(self):
        body = patchd.build_apply_script("apt", "security", JOB)
        self.assertIn("grep -q ' ERROR '", body)
        self.assertIn("/var/log/unattended-upgrades/unattended-upgrades.log", body)
        self.assertNotIn("grep -q ' ERROR '", patchd.build_apply_script("apt", "all", JOB))

    def test_poll_command_has_only_the_job_id_as_a_variable(self):
        other = "fedcba987654"
        a, b = patchd.poll_command(JOB), patchd.poll_command(other)
        self.assertIn(JOB, a)
        self.assertEqual(a.replace(JOB, "X"), b.replace(other, "X"))
        remote = FakeRemote()
        self.act(remote)
        polls = [c[1] for c in remote.calls if "@@UNIT" in c[1]]
        self.assertTrue(polls)
        self.assertTrue(all(c == patchd.poll_command(JOB) for c in polls))

    def test_poll_markers_start_on_new_line_even_if_log_has_no_newline(self):
        # dnf 로그 끝 줄에 줄바꿈이 없으면 "630/630@@SETUP"처럼 마커가 로그 끝에 붙는다. 마커는 늘 새 줄에서 시작해야 한다.
        cmd = patchd.poll_command("0123456789ab")
        for m in ("UNIT", "TAIL", "SETUP", "TOTAL", "UU", "DNF"):
            self.assertIn("echo; echo @@" + m + ";", cmd)
        out = "0\n\n@@UNIT\nActiveState=active\n\n@@TAIL\n  Running scriptlet: x 630/630\n@@SETUP\n0\n\n@@TOTAL\n\n@@UU\n\n@@DNF\nx 630/630\n"
        r = patchd.parse_poll(out)
        self.assertEqual(r["tail"], ["  Running scriptlet: x 630/630"])
        self.assertEqual(r["rc"], 0)

    def test_parse_poll_filters_remote_values(self):
        text = "\n@@UNIT\nActiveState=active\n@@TAIL\n" + "\n".join("줄%d\x1b[31m" % i for i in range(12)) + \
               "\n@@SETUP\nabc; reboot\n@@TOTAL\n\n@@UU\n\n@@DNF\n\n"
        p = patchd.parse_poll(text)
        self.assertEqual((p["rc"], p["state"], p["setup"]), (None, "active", 0))
        self.assertEqual(len(p["tail"]), 8)
        self.assertTrue(all("\x1b" not in l for l in p["tail"]))
        self.assertEqual(patchd.parse_poll("0\n@@UNIT\nActiveState=inactive\n")["rc"], 0)
        self.assertEqual(patchd.parse_poll("")["rc"], None)

    def test_parse_apply_progress(self):
        f = patchd.parse_apply_progress
        self.assertEqual(f(37, "109 upgraded, 3 newly installed, 0 to remove and 0 not upgraded."), (37, 112))
        self.assertEqual(f(500, "5 upgraded, 0 newly installed"), (5, 5))  # 전체를 넘지 않게 자른다.
        uu = "2026-11-30 00:00:00,000 INFO Packages that will be upgraded: libc6 openssl curl a;b"
        self.assertEqual(f(1, "", uu), (1, 3))
        self.assertEqual(f(0, "", uu), (0, 3))
        self.assertEqual(f(0, "", "", "  Upgrading        : openssl-3.0.2   12/45"), (12, 45))
        self.assertIsNone(f(0, "", "", "  Installing : x 50/45"))
        self.assertEqual(f(5), (5, None))
        self.assertIsNone(f(0))
        self.assertIsNone(f(0, "garbage", "Packages that will be upgraded:", "no numbers"))

    def test_apply_progress_text(self):
        t = patchd.apply_progress_text
        self.assertEqual(t((37, 109)), ("패키지 37/109개 설치", 33))
        self.assertEqual(t((5, None)), ("설치한 패키지 5개", None))
        self.assertEqual(t(None), ("설치 진행 중", None))
        self.assertEqual(t((109, 109))[1], 100)

    def poll_with(self, body):
        return "\n@@UNIT\nActiveState=active\n" + body

    def wait_with(self, polls):
        remote = FakeRemote(poll_seq=list(polls) + [POLL_OK])
        env = self.env(ssh=remote)
        note = patchd.Progress(env, self.sd, self.queue("os_security", "web1"))
        self.assertEqual(patchd.wait_unit(env, "u@o", JOB, 600, note), (0, "finished"))
        return note

    def test_wait_unit_reports_apt_progress_and_tail(self):
        note = self.wait_with([self.poll_with("@@TAIL\nline1\nline2\n@@SETUP\n37\n@@TOTAL\n"
                                              "109 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n@@UU\n@@DNF\n")])
        self.assertEqual((note.step_detail, note.progress), ("패키지 37/109개 설치", 33))
        self.assertEqual(note.remote_tail, ["line1", "line2"])
        self.assertEqual(note.snapshot()["log"][-2:], ["line1", "line2"])

    def test_wait_unit_reports_dnf_and_unknown_total(self):
        note = self.wait_with([self.poll_with("@@TAIL\n@@SETUP\n0\n@@TOTAL\n@@UU\n@@DNF\n  Upgrading : x-1.2   12/45\n")])
        self.assertEqual((note.step_detail, note.progress), ("패키지 12/45개 설치", 26))
        note = self.wait_with([self.poll_with("@@TAIL\n@@SETUP\n5\n@@TOTAL\n@@UU\n@@DNF\n")])
        self.assertEqual((note.step_detail, note.progress), ("설치한 패키지 5개", None))

    def test_wait_unit_works_with_plain_list_note(self):
        remote = FakeRemote(poll_seq=[self.poll_with("@@SETUP\n3\n"), POLL_OK])
        self.assertEqual(patchd.wait_unit(self.env(ssh=remote), "u@o", JOB, 600, [].append), (0, "finished"))


class RebootTest(Base):
    def job(self, jid="newjob000001"):
        return {"id": jid, "action": "reboot", "target": "web1"}

    def test_reboot_uses_do_reboot(self):
        called = []
        with mock.patch.object(patchd, "do_reboot", side_effect=lambda *a: (called.append(a), (True, "정상"))[1]):
            r = patchd.act_reboot(self.env(ssh=FakeRemote()), self.sd, ASSETS, self.job(), lambda x: None)
        self.assertEqual(r, ("done", "정상"))
        self.assertEqual(called[0][0], "u@o")

    def test_active_unit_rejects_reboot(self):
        remote = FakeRemote(units="secdash-patch-aaaaaaaaaaaa.service loaded active running x\n")
        with mock.patch.object(patchd, "do_reboot", side_effect=AssertionError("재부팅하면 안 됩니다")):
            r = patchd.act_reboot(self.env(ssh=remote), self.sd, ASSETS, self.job(), lambda x: None)
        self.assertEqual(r[0], "rejected")

    def test_once_per_hour_per_node_uses_reboots_json(self):
        self.write("reboots.json", {"nodes": {"web1": T0 - 1800, "edge": T0 - 10}})
        with mock.patch.object(patchd, "do_reboot", side_effect=AssertionError("재부팅하면 안 됩니다")):
            r = patchd.act_reboot(self.env(ssh=FakeRemote()), self.sd, ASSETS, self.job(), lambda x: None)
        self.assertEqual(r[0], "rejected")
        self.write("reboots.json", {"nodes": {"web1": T0 - 4000, "edge": T0 - 10}})
        with mock.patch.object(patchd, "do_reboot", return_value=(False, "다시 접속되지 않았습니다")):
            r = patchd.act_reboot(self.env(ssh=FakeRemote()), self.sd, ASSETS, self.job(), lambda x: None)
        self.assertEqual(r, ("failed", "다시 접속되지 않았습니다"))
        nodes = json.loads((self.sd / "reboots.json").read_text())["nodes"]
        self.assertEqual(nodes, {"web1": T0, "edge": T0 - 10})  # 실패해도 시작 시각은 남는다.

    def test_active_unit_does_not_use_up_the_slot(self):
        remote = FakeRemote(units="secdash-patch-aaaaaaaaaaaa.service loaded active running x\n")
        patchd.act_reboot(self.env(ssh=remote), self.sd, ASSETS, self.job(), lambda x: None)
        self.assertFalse((self.sd / "reboots.json").exists())

    def test_claim_reboot(self):
        self.assertTrue(patchd.claim_reboot(self.sd, "web1", T0))
        self.assertFalse(patchd.claim_reboot(self.sd, "web1", T0 + 3599))
        self.assertTrue(patchd.claim_reboot(self.sd, "edge", T0 + 10))
        self.assertTrue(patchd.claim_reboot(self.sd, "web1", T0 + 3600))
        self.write("reboots.json", {"nodes": "broken"})
        self.assertTrue(patchd.claim_reboot(self.sd, "web1", T0))

    def reboot_ssh(self):
        n = {"i": 0}

        def ssh(alias, cmd, stdin=None, timeout=60):
            if cmd != "sh -s":
                return ""
            n["i"] += 1
            boot = "aaa" if n["i"] <= 2 else "bbb"
            docker = "2" if n["i"] == 3 else "3"
            return "boot_id=%s\nfail2ban=active\nnginx=absent\ndocker=%s\ngeo=yes\n" % (boot, docker)
        return ssh

    def test_do_reboot_reports_progress_in_order(self):
        seen = []
        ok, msg = patchd.do_reboot("a", self.reboot_ssh(), self.clock.sleep, self.clock.now, lambda k, d: seen.append((k, d)))
        self.assertTrue(ok)
        self.assertEqual(seen, [
            ("prepare", "재부팅 전 상태를 읽는 중"), ("reboot", "재부팅 명령을 보내는 중"),
            ("down", "꺼지기를 기다리는 중(90초)"),
            ("up", "다시 접속 시도 1회, 경과 90초 / 최대 690초"), ("up", "다시 접속 시도 2회, 경과 105초 / 최대 690초"),
            ("verify", "서비스 확인 중: docker 2/3"), ("verify", "서비스 확인 중: docker 3/3")])

    def test_do_reboot_works_without_progress_or_with_broken_callback(self):
        self.assertTrue(patchd.do_reboot("a", self.reboot_ssh(), self.clock.sleep, self.clock.now)[0])

        def broken(key, detail):
            raise RuntimeError("콜백 오류")
        self.assertTrue(patchd.do_reboot("a", self.reboot_ssh(), self.clock.sleep, self.clock.now, broken)[0])

    def test_active_patch_units_parsing(self):
        out = "secdash-patch-0123456789ab.service loaded active running x\nother.service loaded active running y\n" \
              "secdash-patch-zz.service loaded active running z\n"
        self.assertEqual(patchd.active_patch_units("a", lambda alias, cmd: out), ["secdash-patch-0123456789ab.service"])


class DomainTest(Base):
    def test_names(self):
        self.assertEqual(patchd.domain_names(ASSETS, "mgmt"), ["home.example.com"])
        # 프록시 노드(edge)는 업스트림이 있는 도메인 전부(schedule이 있거나 꺼 둔 장비의 도메인은 뺀다).
        self.assertEqual(patchd.domain_names(ASSETS, "edge"), ["home.example.com", "docker.example.com"])
        self.assertEqual(patchd.domain_names(ASSETS, "db1"), ["me.example.com"])
        self.assertEqual(patchd.domain_names(ASSETS, "nas"), [])
        self.assertEqual(patchd.domain_names(ASSETS, "sensor"), [])

    def test_names_without_proxy_node_use_only_direct_domains(self):
        with mock.patch.dict(patchd.SETTINGS, {"proxy_node": None}):
            self.assertEqual(patchd.domain_names(ASSETS, "edge"), ["docker.example.com"])
            self.assertEqual(patchd.domain_names(ASSETS, "mgmt"), ["home.example.com"])
        with mock.patch.dict(patchd.SETTINGS, {"proxy_node": "web1"}):
            self.assertEqual(patchd.domain_names(ASSETS, "web1"), ["home.example.com", "docker.example.com"])
            self.assertEqual(patchd.domain_names(ASSETS, "edge"), ["docker.example.com"])

    def test_retry_until_recovered(self):
        seq = iter([502, 502, 200])
        env = self.env(http_status=lambda url, timeout=10: next(seq))
        self.assertEqual(patchd.failed_domains(env, {"a.example.com": 200}), [])
        self.assertEqual(self.clock.t, T0 + 2 * patchd.DOMAIN_RETRY_WAIT)

    def test_persistent_failure_and_prior_failure_ignored(self):
        env = self.env(http_status=lambda url, timeout=10: 503)
        self.assertEqual(patchd.failed_domains(env, {"a.example.com": 301, "b.example.com": None, "c.example.com": 404}),
                         ["a.example.com", "c.example.com"])
        self.assertEqual(self.clock.t, T0 + 4 * patchd.DOMAIN_RETRY_WAIT)

    def test_connection_error_counts_as_failure(self):
        def boom(url, timeout=10):
            raise OSError("연결 실패")
        env = self.env(http_status=boom)
        self.assertEqual(patchd.failed_domains(env, {"a.example.com": 200}), ["a.example.com"])


class FakeDocker:
    """docker와 docker compose의 상태를 흉내 낸다. 로컬(argv)과 원격(ssh 문자열) 양쪽에서 쓴다."""

    def __init__(self, clock=None):
        self.clock = clock
        self.cmds = []
        self.ref = "eclipse-mosquitto:2"
        self.tag_id = ID1
        self.pull_gives = ID2
        self.container_image = ID1
        self.state = "running"
        self.bad_after_up = False
        self.rollback_works = True
        self.config_hash = HASH
        self.upped = False
        self.up_time = 0
        self.exit_after = None  # up 뒤 이 초가 지나면 컨테이너가 exited가 된다.
        self.health = "none"
        self.health_seq = []
        self.timeout_on = None  # "pull"이나 "up"이면 그 단계에서 시간 초과로 끝난다.
        self.rm_ok = True
        self.rm_calls = []
        self.listing = []
        self.removed = []
        self.inspects = 0
        self.created = "2026-11-01T00:00:00.123456789Z"  # 1793491200
        self.mtime = 1793491100  # 컨테이너를 만들기 전에 고친 compose 파일

    def stat_out(self, targets):
        # .env는 없는 것으로 친다.
        return "\n".join("%d %s" % (self.mtime, t) for t in targets if not t.endswith("/.env")) + "\n"

    def __call__(self, argv, timeout=120):
        self.cmds.append(list(argv))
        a = argv[1:]
        if a[0] == "run" and "--entrypoint" in a:
            return 1, self.stat_out(a[a.index(patchd.CLI_IMAGE) + 3:])
        if a[0] == "run":
            return self.compose(a[a.index(patchd.CLI_IMAGE) + 2:])
        return self.plain(a)

    @staticmethod
    def remote_args(cmd):
        args = shlex.split(cmd)
        assert args[:2] == ["sudo", "-n"], cmd
        return args[5:] if args[2] == "timeout" else args[3:]

    def remote(self, alias, cmd, stdin=None, timeout=60):
        self.cmds.append(cmd)
        if cmd.startswith("sudo -n stat "):
            return self.stat_out(shlex.split(cmd.split(" 2>/dev/null")[0])[5:])
        a = self.remote_args(cmd)
        rc, out = self.compose(a) if a[0] == "compose" else self.plain(a)
        if rc != 0:
            raise RuntimeError("ssh 종료 코드 %d" % rc)
        return out

    def compose(self, inner):
        i = inner.index("--project-directory") + 2
        while inner[i] == "-f":
            i += 2
        verb, rest = inner[i], inner[i + 1:]
        timed = verb == self.timeout_on and "--pull" not in rest
        if verb == "config":
            return 0, "%s %s\n" % (rest[-1], self.config_hash)
        if verb == "pull":
            if timed:
                return 124, "시간 제한"
            self.tag_id = self.pull_gives
        elif verb == "up" and "--pull" in rest:
            self.upped = False
            self.container_image = self.tag_id if self.rollback_works else self.container_image
            self.state = "running" if self.rollback_works else "exited"
        elif verb == "up":
            self.upped = True
            self.up_time = self.clock.now() if self.clock else 0
            self.container_image = self.tag_id
            self.state = "exited" if self.bad_after_up else "running"
            if timed:
                return 124, "시간 제한"
        return 0, ""

    def plain(self, a):
        if a[0] == "tag":
            if a[2] == self.ref:
                self.tag_id = a[1]
        elif a[0] == "images":
            return 0, "\n".join(self.listing) + "\n"
        elif a[0] == "rmi":
            self.removed.append(a[1])
        elif a[0] == "rm":
            self.rm_calls.append(list(a))
            return (0 if self.rm_ok else 1), ""
        elif a[:2] == ["image", "inspect"]:
            return 0, self.tag_id + "\n"
        elif a[0] == "ps":
            return 0, CTR + "\n"
        elif a[0] == "inspect" and "{{.Created}}" in a:
            return 0, self.created + "\n"
        elif a[0] == "inspect":
            self.inspects += 1
            state = self.state
            if self.exit_after is not None and self.upped and self.clock.now() - self.up_time >= self.exit_after:
                state = "exited"
            health = self.health_seq.pop(0) if self.health_seq else self.health
            return 0, "%s|0|%s|%s\n" % (state, health, self.container_image)
        return 0, ""

    def verbs(self):
        out = []
        for c in self.cmds:
            if isinstance(c, str):
                args = self.remote_args(c)
            elif c[1] == "run" and "--entrypoint" in c:
                args = ["stat"]
            elif c[1] == "run":
                args = c[c.index(patchd.CLI_IMAGE) + 2:]
            else:
                args = c[1:]
            if args and args[0] == "compose":
                i = args.index("--project-directory") + 2
                while args[i] == "-f":
                    i += 2
                out.append(args[i])
            elif args:
                out.append(args[0])
        return out


def images_out(node_dir, files, image="eclipse-mosquitto:2", image_id=ID1, repo_digest=True, chash=HASH, service="mq"):
    line = "|".join(["/iot-broker-1", image, image_id, "running", "0", "none", "iot", service, node_dir, files, chash])
    digests = {image_id: ["eclipse-mosquitto@" + D1]} if repo_digest else {image_id: []}
    return "@@BEGIN docker\nyes\n@@BEGIN containers\n%s\n@@BEGIN images\n%s\n@@END\n" % (
        line, "\n".join("%s|%s" % (k, json.dumps(v)) for k, v in digests.items()))


class ImageUpdateTest(Base):
    LOCAL_JOB = {"id": JOB, "action": "image_update", "target": "mgmt", "project": "iot", "service": "mq"}

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(patchd, "LOCAL_HOME", "/srv/x")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.docker = FakeDocker(self.clock)

    def local_env(self, **kw):
        base = dict(local=self.docker, images_runner=lambda n, a: images_out("/srv/x/p", "/srv/x/p/compose.yml"))
        base.update(kw)
        return self.env(**base)

    def run_local(self, job=None, **kw):
        notes = []
        r = patchd.act_image_update(self.local_env(**kw), self.sd, ASSETS, job or self.LOCAL_JOB, notes.append)
        return r, notes

    def test_success(self):
        (status, result), notes = self.run_local()
        self.assertEqual(status, "done")
        self.assertIn("111111111111", result)
        self.assertIn("222222222222", result)
        verbs = self.docker.verbs()
        self.assertEqual(verbs[:6], ["config", "tag", "images", "pull", "image", "up"])
        self.assertEqual(verbs[6:], ["ps", "inspect"] * 10)  # healthcheck가 없으면 45초 동안 5초마다 본다.
        self.assertGreaterEqual(self.clock.t - T0, 45)
        run = next(c for c in self.docker.cmds if c[1] == "run")
        self.assertEqual(run[0], patchd.DOCKER_BIN)
        self.assertIn("HOME=/srv/x", run)
        self.assertIn("/srv/x/p:/srv/x/p:ro", run)
        self.assertIn(patchd.CLI_IMAGE, run)
        self.assertEqual(run[run.index("-w") + 1], "/srv/x/p")
        self.assertEqual(run[run.index("--name") + 1], "secdash-compose-%s-config" % JOB)

    def test_cli_image_setting_overrides_constant(self):
        override = "docker:99.0.0-cli@sha256:" + "d" * 64
        runs = []

        def local(argv, timeout):
            runs.append(argv)
            return 1, ""
        with mock.patch.dict(patchd.SETTINGS, {"cli_image": override}):
            self.run_local(local=local)
        run = next(a for a in runs if a[1] == "run")
        self.assertIn(override, run)
        self.assertNotIn(patchd.CLI_IMAGE, run)

    def test_cli_image_defaults_to_constant_when_null(self):
        runs = []

        def local(argv, timeout):
            runs.append(argv)
            return 1, ""
        self.run_local(local=local)
        self.assertIn(patchd.CLI_IMAGE, next(a for a in runs if a[1] == "run"))

    def test_rollback_tag_created_and_old_pruned(self):
        self.docker.listing = ["secdash-rollback-202611010000", "secdash-rollback-202611020000",
                               "secdash-rollback-202611030000", "latest"]
        self.run_local()
        tag = next(c for c in self.docker.cmds if c[1] == "tag")
        self.assertEqual(tag[2], ID1)
        self.assertRegex(tag[3], r"^eclipse-mosquitto:secdash-rollback-[0-9]{12}$")
        self.assertEqual(self.docker.removed, ["eclipse-mosquitto:secdash-rollback-202611010000"])

    def test_already_latest(self):
        self.docker.pull_gives = ID1
        (status, result), _ = self.run_local()
        self.assertEqual((status, result), ("done", "이미 최신입니다"))
        self.assertNotIn("up", self.docker.verbs())

    def test_config_hash_mismatch_refused(self):
        self.docker.config_hash = "d" * 64
        self.docker.mtime = 1793491300  # 컨테이너를 만든 뒤에 고친 compose 파일
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("compose 파일이 바뀌어", result)
        self.assertEqual(self.docker.verbs(), ["config", "inspect", "stat"])

    def test_hash_differs_only_by_compose_version(self):
        self.docker.config_hash = "d" * 64
        (status, result), notes = self.run_local()
        self.assertEqual(status, "done", result)
        self.assertTrue(any("파일 수정 시각" in n for n in notes), notes)
        self.assertIn("pull", self.docker.verbs())

    def test_hash_differs_and_created_unreadable_refused(self):
        self.docker.config_hash = "d" * 64
        self.docker.created = "garbage"
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertNotIn("pull", self.docker.verbs())

    def test_docker_time_parse(self):
        self.assertEqual(patchd.parse_docker_time("2026-11-01T00:00:00.123456789Z"), 1793491200)
        self.assertEqual(patchd.parse_docker_time("2026-11-01T09:00:00+09:00"), 1793491200)
        self.assertIsNone(patchd.parse_docker_time("2026-11-01"))

    def test_state_failure_rolls_back_with_pull_never(self):
        self.docker.bad_after_up = True
        (status, result), notes = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("롤백함", result)
        self.assertNotIn("롤백도 실패", result)
        up = [c for c in self.docker.cmds if c[1] == "run" and "up" in c]
        self.assertEqual(len(up), 2)
        self.assertNotIn("--pull", up[0])
        for needle in ("--no-deps", "--pull", "never", "--force-recreate"):
            self.assertIn(needle, up[1])
        retag = [c for c in self.docker.cmds if c[1] == "tag" and c[3] == "eclipse-mosquitto:2"]
        self.assertEqual(retag[0][2], ID1)
        self.assertEqual(self.docker.container_image, ID1)

    def test_domain_failure_rolls_back(self):
        env_status = lambda url, timeout=10: 502 if self.docker.upped else 200
        (status, result), _ = self.run_local(http_status=env_status)
        self.assertEqual(status, "failed")
        self.assertIn("롤백함", result)
        self.assertIn("home.example.com", result)
        self.assertEqual(self.docker.container_image, ID1)

    def test_rollback_failure(self):
        self.docker.bad_after_up = True
        self.docker.rollback_works = False
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("롤백도 실패", result)

    def test_domains_already_down_are_ignored(self):
        (status, _), _ = self.run_local(http_status=lambda url, timeout=10: 502)
        self.assertEqual(status, "done")

    def test_refuses_unupdatable_and_unknown(self):
        (status, result), _ = self.run_local(images_runner=lambda n, a: images_out("/srv/x/p", "/srv/x/p/c.yml", repo_digest=False))
        self.assertEqual(status, "failed")
        self.assertIn("local_build", result)
        (status, result), _ = self.run_local(images_runner=lambda n, a: images_out("/data/compose/1", "/data/compose/1/c.yml"))
        self.assertIn("portainer_stack", result)
        (status, result), _ = self.run_local(job=dict(self.LOCAL_JOB, service="other"))
        self.assertIn("찾지 못했습니다", result)
        (status, result), _ = self.run_local(images_runner=lambda n, a: images_out("/srv/x/p", "/srv/x/p/c.yml", image="x@" + D1))
        self.assertEqual(status, "failed")
        self.assertEqual(self.docker.cmds, [])

    def test_hostile_request_values_never_reach_commands(self):
        (status, result), _ = self.run_local(job=dict(self.LOCAL_JOB, project="iot; reboot", service="$(id)"))
        self.assertEqual(status, "failed")
        (status, result), _ = self.run_local(job=dict(self.LOCAL_JOB, target="mgmt; reboot"))
        self.assertEqual(status, "failed")
        self.assertEqual(self.docker.cmds, [])

    def test_local_paths_must_stay_under_home(self):
        (status, result), _ = self.run_local(realpath=lambda p: "/etc/shadow")
        self.assertEqual(status, "failed")
        self.assertIn("허용된 폴더 밖", result)
        self.assertEqual(self.docker.cmds, [])

    def test_remote_node_quotes_values_and_uses_sudo(self):
        job = dict(self.LOCAL_JOB, target="web2")
        env = self.env(ssh=self.docker.remote, active_units=lambda a: [],
                       images_runner=lambda n, a: images_out("/srv/deploy/iot", "/srv/deploy/iot/compose.yml,/srv/deploy/iot/o.yml"))
        status, result = patchd.act_image_update(env, self.sd, ASSETS, job, lambda x: None)
        self.assertEqual(status, "done")
        pull = next(c for c in self.docker.cmds if c.endswith(" pull mq"))
        self.assertEqual(pull, "sudo -n timeout 900 docker compose -p iot --project-directory /srv/deploy/iot "
                               "-f /srv/deploy/iot/compose.yml -f /srv/deploy/iot/o.yml pull mq")
        self.assertTrue(any("'{{.Id}}'" in c for c in self.docker.cmds if isinstance(c, str)))
        self.assertTrue(all(c.startswith(("sudo -n docker ", "sudo -n timeout ")) for c in self.docker.cmds))

    def test_remote_rollback_uses_pull_never(self):
        self.docker.bad_after_up = True
        env = self.env(ssh=self.docker.remote, active_units=lambda a: [],
                       images_runner=lambda n, a: images_out("/srv/deploy/iot", "/srv/deploy/iot/compose.yml"))
        status, result = patchd.act_image_update(env, self.sd, ASSETS, dict(self.LOCAL_JOB, target="web2"), lambda x: None)
        self.assertIn("롤백함", result)
        self.assertTrue(any("--pull never" in c and "--force-recreate" in c for c in self.docker.cmds))

    def test_restart_count_increase_fails(self):
        orig = self.docker.plain

        def plain(a):
            if a[0] == "inspect":
                self.docker.n = getattr(self.docker, "n", 0) + 1
                return 0, "running|%d|none|%s\n" % (0 if self.docker.n == 1 else 3, self.docker.container_image)
            return orig(a)
        self.docker.plain = plain
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("재시작", result)


    def remote_env(self, **kw):
        base = dict(ssh=self.docker.remote, active_units=lambda a: [],
                    images_runner=lambda n, a: images_out("/srv/deploy/iot", "/srv/deploy/iot/compose.yml"))
        base.update(kw)
        return self.env(**base)

    def remote_job(self):
        return dict(self.LOCAL_JOB, target="web2")

    def test_compose_runs_have_unique_names(self):
        self.run_local()
        names = [c[c.index("--name") + 1] for c in self.docker.cmds if c[1] == "run"]
        self.assertEqual(names, ["secdash-compose-%s-%s" % (JOB, s) for s in ("config", "pull", "up")])

    def test_exit_15_seconds_after_up_rolls_back(self):
        self.docker.exit_after = 15
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("롤백함", result)
        self.assertEqual(self.docker.container_image, ID1)

    def test_up_timeout_with_confirmed_cut_rolls_back(self):
        self.docker.timeout_on = "up"
        (status, result), _ = self.run_local()
        self.assertIn("롤백함", result)
        self.assertIn("시간 초과", result)
        self.assertEqual(self.docker.rm_calls, [["rm", "-f", "secdash-compose-%s-up" % JOB]])
        self.assertEqual(self.docker.container_image, ID1)

    def test_up_timeout_without_confirmed_cut_does_not_roll_back(self):
        self.docker.timeout_on = "up"
        self.docker.rm_ok = False
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("롤백하지 않았습니다", result)
        self.assertEqual(len([c for c in self.docker.cmds if c[1] == "run" and "up" in c]), 1)
        self.assertEqual([c for c in self.docker.cmds if c[1] == "tag" and c[3] == "eclipse-mosquitto:2"], [])

    def test_pull_timeout_leaves_container_alone(self):
        self.docker.timeout_on = "pull"
        (status, result), _ = self.run_local()
        self.assertEqual(status, "failed")
        self.assertIn("시간 초과", result)
        self.assertNotIn("up", self.docker.verbs())
        self.assertEqual(self.docker.container_image, ID1)

    def test_remote_hash_mismatch_falls_back_to_file_times(self):
        self.docker.config_hash = "d" * 64
        status, result = patchd.act_image_update(self.remote_env(), self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertEqual(status, "done", result)
        stat = [c for c in self.docker.cmds if isinstance(c, str) and c.startswith("sudo -n stat ")]
        self.assertEqual(len(stat), 1)
        self.docker.cmds.clear()
        self.docker.mtime = 1793491300
        status, result = patchd.act_image_update(self.remote_env(), self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertEqual(status, "failed")
        self.assertIn("compose 파일이 바뀌어", result)

    def test_remote_compose_is_wrapped_in_timeout(self):
        self.docker.timeout_on = "up"
        status, result = patchd.act_image_update(self.remote_env(), self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertIn("롤백함", result)
        up = [c for c in self.docker.cmds if " up -d" in c]
        self.assertTrue(up[0].startswith("sudo -n timeout 300 docker compose "))
        self.assertNotIn("--pull", up[0])
        self.assertIn("--pull never", up[1])

    def test_remote_ssh_timeout_is_unconfirmed(self):
        def ssh(alias, cmd, stdin=None, timeout=60):
            if " up -d --no-deps mq" in cmd and "--pull" not in cmd:
                raise subprocess.TimeoutExpired(cmd, timeout)
            return self.docker.remote(alias, cmd, stdin, timeout)
        status, result = patchd.act_image_update(self.remote_env(ssh=ssh), self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertEqual(status, "failed")
        self.assertIn("롤백하지 않았습니다", result)

    def test_remote_active_patch_unit_rejects(self):
        env = self.remote_env(active_units=lambda a: ["secdash-patch-0123456789ab.service"])
        status, _ = patchd.act_image_update(env, self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertEqual(status, "rejected")
        self.assertEqual(self.docker.cmds, [])

    def test_remote_unit_check_failure_stops(self):
        def broken(alias):
            raise RuntimeError("ssh 종료 코드 255")
        status, _ = patchd.act_image_update(self.remote_env(active_units=broken), self.sd, ASSETS, self.remote_job(), lambda x: None)
        self.assertEqual(status, "failed")
        self.assertEqual(self.docker.cmds, [])


    def test_progress_steps_on_success_skip_rollback(self):
        job = self.queue("image_update", "mgmt", "iot", "mq")
        calls = self.run_progress(job, self.local_env())
        self.assertEqual(self.actives(calls), ["prepare", "backup", "pull", "up", "verify", "rescan"])
        self.assertEqual(self.step_states(), [("prepare", "done"), ("backup", "done"), ("pull", "done"), ("up", "done"),
                                              ("verify", "done"), ("rollback", "skipped"), ("rescan", "done")])
        self.assertEqual(self.jobs()[0]["status"], "done")
        details = [f["step_detail"] for f in calls]
        self.assertIn("상태 확인 15/45초", details)
        self.assertEqual(calls[0]["steps"][0]["state"], "pending")
        self.assertTrue(all(isinstance(f["heartbeat"], int) for f in calls))

    def test_progress_rollback_step_active_then_done(self):
        self.docker.bad_after_up = True
        job = self.queue("image_update", "mgmt", "iot", "mq")
        calls = self.run_progress(job, self.local_env())
        self.assertEqual(self.actives(calls), ["prepare", "backup", "pull", "up", "verify", "rollback", "rescan"])
        self.assertEqual(self.step_states(), [("prepare", "done"), ("backup", "done"), ("pull", "done"), ("up", "done"),
                                              ("verify", "failed"), ("rollback", "done"), ("rescan", "done")])
        self.assertIn("롤백함", self.jobs()[0]["result"])

    def test_progress_rollback_failure_marks_step_failed(self):
        self.docker.bad_after_up = True
        self.docker.rollback_works = False
        job = self.queue("image_update", "mgmt", "iot", "mq")
        self.run_progress(job, self.local_env())
        states = dict(self.step_states())
        self.assertEqual((states["verify"], states["rollback"]), ("failed", "failed"))

    def test_progress_already_latest_skips_up_and_verify(self):
        self.docker.pull_gives = ID1
        job = self.queue("image_update", "mgmt", "iot", "mq")
        self.run_progress(job, self.local_env())
        states = dict(self.step_states())
        self.assertEqual((states["pull"], states["up"], states["verify"], states["rollback"]),
                         ("done", "skipped", "skipped", "skipped"))


class WaitContainerTest(Base):
    def wait(self, **attrs):
        d = FakeDocker(self.clock)
        d.upped, d.up_time = True, self.clock.now()
        for k, v in attrs.items():
            setattr(d, k, v)
        def plain(a, timeout=120):
            rc, out = d.plain(a)
            return rc == 0, out
        result = patchd.wait_container(self.env(), plain, "iot", "mq")
        return result, d

    def test_no_healthcheck_needs_45_seconds_of_running(self):
        (ok, info, image), d = self.wait()
        self.assertTrue(ok)
        self.assertGreaterEqual(self.clock.t - T0, 45)
        self.assertEqual(d.inspects, 10)

    def test_exit_after_15_seconds_fails(self):
        (ok, info, image), d = self.wait(exit_after=15)
        self.assertFalse(ok)
        self.assertIn("exited", info)
        self.assertGreaterEqual(self.clock.t - T0, patchd.HEALTHY_WINDOW)

    def test_healthy_three_times_in_a_row(self):
        (ok, _, _), d = self.wait(health_seq=["starting", "healthy", "healthy", "healthy"])
        self.assertTrue(ok)
        self.assertEqual(d.inspects, 4)

    def test_broken_streak_restarts_the_count(self):
        (ok, _, _), d = self.wait(health_seq=["healthy", "healthy", "unhealthy", "healthy", "healthy", "healthy"])
        self.assertTrue(ok)
        self.assertEqual(d.inspects, 6)

    def test_never_healthy_fails(self):
        (ok, info, _), d = self.wait(health="starting")
        self.assertFalse(ok)
        self.assertIn("starting", info)


    def test_progress_texts_without_healthcheck(self):
        d = FakeDocker(self.clock)
        d.upped, d.up_time = True, self.clock.now()
        seen = []

        def plain(a, timeout=120):
            rc, out = d.plain(a)
            return rc == 0, out
        patchd.wait_container(self.env(), plain, "iot", "mq", lambda text, pct=None: seen.append((text, pct)))
        self.assertIn(("상태 확인 0/45초", 0), seen)
        self.assertIn(("상태 확인 15/45초", 33), seen)

    def test_progress_texts_with_healthcheck(self):
        d = FakeDocker(self.clock)
        d.health_seq = ["starting", "healthy", "healthy", "healthy"]
        seen = []

        def plain(a, timeout=120):
            rc, out = d.plain(a)
            return rc == 0, out
        patchd.wait_container(self.env(), plain, "iot", "mq", lambda text, pct=None: seen.append(text))
        self.assertEqual(seen, ["컨테이너 상태를 확인하는 중", "건강 확인 1/3회", "건강 확인 2/3회"])

    def test_failed_domains_progress_text(self):
        texts = []
        env = self.env(http_status=lambda url, timeout=10: 502)
        patchd.failed_domains(env, {"a.example.com": 200, "b.example.com": 200}, lambda t, p=None: texts.append(t))
        self.assertEqual(texts[:2], ["도메인 확인 2개", "도메인 2개 다시 확인 중(1/4회)"])
        self.assertEqual(len(texts), 5)


class RebootSsh:
    """재부팅 작업 전체를 돌리기 위한 가짜 원격이다. 두 번째 확인까지는 옛 boot_id를 돌려준다."""

    def __init__(self):
        self.i = 0

    def __call__(self, alias, cmd, stdin=None, timeout=60):
        if cmd != "sh -s":
            return ""
        self.i += 1
        boot = "aaa" if self.i <= 2 else "bbb"
        return "boot_id=%s\nfail2ban=active\nnginx=absent\ndocker=3\ngeo=yes\n" % boot


class ProgressTest(Base):
    def test_os_security_steps(self):
        job = self.queue("os_security", "web1")
        calls = self.run_progress(job, self.env(ssh=FakeRemote()))
        self.assertEqual(self.actives(calls), ["prepare", "install", "verify", "rescan"])
        self.assertTrue(all(st == "done" for _, st in self.step_states()))
        self.assertEqual(self.jobs()[0]["status"], "done")
        self.assertEqual(calls[0]["status"], "running")
        self.assertTrue(all(st["state"] == "pending" for st in calls[0]["steps"]))
        self.assertEqual([k for k, _ in self.step_states()], ["prepare", "install", "verify", "rescan"])

    def test_os_all_steps_and_labels(self):
        job = self.queue("os_all", "edge")
        calls = self.run_progress(job, self.env(ssh=FakeRemote()))
        self.assertEqual(self.actives(calls), ["prepare", "install", "verify", "rescan"])
        self.assertEqual([st["label"] for st in self.jobs()[0]["steps"]], ["사전 확인", "패키지 설치", "상태 확인", "다시 조회"])

    def test_reboot_steps(self):
        job = self.queue("reboot", "web1")
        calls = self.run_progress(job, self.env(ssh=RebootSsh()))
        self.assertEqual(self.actives(calls), ["prepare", "reboot", "down", "up", "verify", "rescan"])
        self.assertTrue(all(st == "done" for _, st in self.step_states()))
        self.assertEqual(self.jobs()[0]["status"], "done")
        self.assertIn("다시 접속 시도", " ".join(str(f["step_detail"]) for f in calls))

    def test_act_packages_leaves_a_heartbeat_before_the_pre_scan(self):
        job = self.queue("os_security", "web1")
        calls = self.run_progress(job, self.env(ssh=FakeRemote()))
        details = [str(f["step_detail"]) for f in calls]
        first = next(i for i, d in enumerate(details) if "보류 업데이트를 조회하는 중" in d)
        self.assertLess(first, next(i for i, d in enumerate(details) if "패키지 설치를 시작" in d))

    def test_rescan_steps(self):
        job = self.queue("rescan", "all")
        calls = self.run_progress(job, self.env())
        self.assertEqual(self.actives(calls), ["scan", "images", "packages"])
        self.assertEqual(self.step_states(), [("scan", "done"), ("images", "done"), ("packages", "done")])

    def test_rejected_early_leaves_later_steps_pending(self):
        remote = FakeRemote(units="secdash-patch-aaaaaaaaaaaa.service loaded active running x\n")
        job = self.queue("os_security", "web1")
        self.run_progress(job, self.env(ssh=remote))
        self.assertEqual(self.jobs()[0]["status"], "rejected")
        self.assertEqual(self.step_states()[:3], [("prepare", "failed"), ("install", "pending"), ("verify", "pending")])

    def test_failed_install_marks_active_step_failed(self):
        job = self.queue("os_all", "edge")
        self.run_progress(job, self.env(ssh=FakeRemote(poll="1\n@@UNIT\nActiveState=failed\n")))
        states = dict(self.step_states())
        self.assertEqual((states["install"], states["verify"], states["rescan"]), ("failed", "pending", "done"))

    def test_note_writes_at_most_every_5_seconds(self):
        job = self.queue("rescan", "all")
        note = patchd.Progress(self.env(), self.sd, job)
        calls, patcher = self.capture()
        with patcher:
            note("a")
            note("b")
            self.clock.sleep(4)
            note("c")
            self.assertEqual(len(calls), 1)
            self.clock.sleep(1)
            note("d")
            self.assertEqual(len(calls), 2)
            note.detail("x", 150)
            self.assertEqual((len(calls), note.progress), (2, 100))  # 같은 시각의 detail은 쓰지 않는다.
            note.step("images", "앱 조회")
            self.assertEqual(len(calls), 3)  # 단계 변경은 바로 쓴다.
        self.assertEqual(calls[1]["log"], ["a", "b", "c", "d"])
        self.assertEqual(calls[2]["heartbeat"], T0 + 5)
        self.assertEqual(calls[2]["step_detail"], "앱 조회")
        self.assertIsNone(calls[2]["progress"])

    def test_step_marks_previous_active_done_and_unknown_key_ignored(self):
        note = patchd.Progress(self.env(), self.sd, self.queue("rescan", "all"))
        note.step("scan")
        note.step("images")
        note.step("nope")
        self.assertEqual([st["state"] for st in note.steps], ["done", "active", "pending"])
        note.fail_step()
        self.assertEqual(note.steps[1]["state"], "failed")
        note.skip("scan")  # pending이 아니면 바꾸지 않는다.
        self.assertEqual(note.steps[0]["state"], "done")

    def test_log_keeps_40_lines_with_remote_tail(self):
        note = patchd.Progress(self.env(), self.sd, self.queue("os_all", "edge"))
        for i in range(60):
            note("로그 %d" % i)
        note.tail(["원격 %d" % i for i in range(12)])
        log = note.snapshot()["log"]
        self.assertEqual(len(log), 40)
        self.assertEqual(log[-8:], ["원격 %d" % i for i in range(4, 12)])
        self.assertEqual(log[-9], "로그 59")

    def test_new_jobs_carry_empty_progress_fields(self):
        self.put("aaaaaaaaaaaa")
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["steps"], j["step_detail"], j["progress"], j["heartbeat"]), ([], None, None, None))


class TellTest(Base):
    def test_tell_is_silent_when_telegram_not_configured(self):
        def unconfigured():
            raise patchd.TelegramNotConfigured("없음")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            patchd.tell(self.env(creds_loader=unconfigured), "안녕")
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(self.sent, [])

    def test_tell_reports_other_failures(self):
        def broken():
            raise ValueError("형식")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            patchd.tell(self.env(creds_loader=broken), "안녕")
        self.assertIn("[jobs] 알림 전송 실패 ValueError", err.getvalue())


class ApprovalsLockTest(Base):
    def setUp(self):
        super().setUp()
        self.reqs = {"aaaaaaaaaaaa": {"node": "web1", "status": "pending", "created": 1000}}
        self.write("requests.json", {"requests": self.reqs})
        (self.sd / "approvals").mkdir()
        (self.sd / "approvals" / "aaaaaaaaaaaa.json").write_text(json.dumps({"decision": "approve"}))
        self.rebooted = []

    def run_approvals(self, units):
        with mock.patch.object(patchd, "scan_node", return_value={"scan_ok": True, "reboot_required": True}):
            return patchd.cmd_approvals(
                self.sd, {"ssh_nodes": [{"id": "web1", "ssh": "u@h"}]}, now=lambda: 1100,
                send=lambda text, creds, buttons=None: self.sent.append(text), creds_loader=lambda: ("1:a", "2"),
                alias_of=lambda i, s: i, runner=lambda a: "", reboot=lambda a: (self.rebooted.append(a), (True, "ok"))[1],
                active_units=units)

    def status(self):
        return json.loads((self.sd / "requests.json").read_text())["requests"]["aaaaaaaaaaaa"]["status"]

    def test_defers_while_patch_unit_active_then_runs(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.run_approvals(lambda alias: ["secdash-patch-0123456789ab.service"])
        self.assertEqual((self.status(), self.rebooted), ("pending", []))
        self.run_approvals(lambda alias: [])
        self.assertEqual((self.status(), self.rebooted), ("done", ["web1"]))

    def test_unit_check_failure_defers(self):
        def broken(alias):
            raise RuntimeError("ssh 종료 코드 255")
        with contextlib.redirect_stdout(io.StringIO()):
            self.run_approvals(broken)
        self.assertEqual((self.status(), self.rebooted), ("pending", []))

    def test_uses_shared_actions_lock(self):
        with open(self.sd / ".actions.lock", "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = self.run_approvals(lambda a: [])
        self.assertEqual((rc, self.rebooted, self.status()), (0, [], "pending"))
        self.assertIn("건너뜁니다", out.getvalue())

    def test_new_request_written_during_run_is_kept(self):
        def units(alias):  # 승인 처리 중에 notify가 다른 서버 요청을 추가한 상황이다.
            cur = json.loads((self.sd / "requests.json").read_text())
            cur["requests"]["bbbbbbbbbbbb"] = {"node": "db1", "status": "pending", "created": 1100}
            (self.sd / "requests.json").write_text(json.dumps(cur))
            return []
        self.run_approvals(units)
        reqs = json.loads((self.sd / "requests.json").read_text())["requests"]
        self.assertEqual(sorted(reqs), ["aaaaaaaaaaaa", "bbbbbbbbbbbb"])
        self.assertEqual(reqs["aaaaaaaaaaaa"]["status"], "done")


CVE = "CVE-2024-10441"
KEV_FILE = {"items": [
    {"cve": CVE, "matched": True, "nodes": ["nas", "edge"], "software": ["DSM"], "os_package": False},
    {"cve": "CVE-2025-00001", "matched": True, "nodes": ["web1"], "software": ["OpenSSH"], "os_package": True}]}


class VulnAckTest(Base):
    def setUp(self):
        super().setUp()
        self.write("kev.json", KEV_FILE)

    def ack(self, rid="aaaaaaaaaaaa", **over):
        data = {"action": "vuln_ack", "target": "nas", "cve": CVE}
        data.update(over)
        return self.put(rid, **data)

    def acks(self):
        path = self.sd / "vuln-acks.json"
        return json.loads(path.read_text())["acks"] if path.exists() else None

    def test_ack_is_done_immediately_without_queue(self):
        p = self.ack()
        lines = self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["status"], j["action"], j["target"], j["cve"]), ("done", "vuln_ack", "nas", CVE))
        self.assertEqual(j["result"], "CVE-2024-10441 조치함으로 표시했습니다")
        self.assertEqual((j["steps"], j["started"], j["finished"]), ([], T0, T0))
        self.assertEqual(self.acks(), {"nas|" + CVE: {"at": T0, "email": "user@example.com"}})
        self.assertFalse(p.exists())
        self.assertTrue(any("처리" in l for l in lines))

    def test_unack_removes_only_that_key(self):
        self.write("vuln-acks.json", {"acks": {"nas|" + CVE: {"at": 1, "email": "user@example.com"},
                                               "edge|" + CVE: {"at": 2, "email": "user@example.com"}}})
        self.ack(action="vuln_unack")
        self.ingest()
        (j,) = self.jobs()
        self.assertEqual((j["status"], j["result"]), ("done", "조치함 표시를 취소했습니다"))
        self.assertEqual(list(self.acks()), ["edge|" + CVE])

    def test_unack_of_unknown_key_is_harmless(self):
        self.ack(action="vuln_unack")
        self.ingest()
        self.assertEqual(self.jobs()[0]["status"], "done")
        self.assertEqual(self.acks(), {})

    def test_rejections(self):
        self.ack("aaaaaaaaaaaa", cve="CVE-24-1")
        self.ack("bbbbbbbbbbbb", cve="CVE-2024-10441; reboot")
        self.ack("cccccccccccc", cve=12345)
        self.ack("dddddddddddd", cve="CVE-2030-99999")  # kev.json에 없음
        self.ack("eeeeeeeeeeee", target="web1")  # 그 항목의 nodes에 없음
        self.ack("ffffffffffff", action="vuln_unack", target="router")
        d = self.sd / "web-requests"
        (d / "111111111111.json").write_text(json.dumps({"id": "111111111111", "action": "vuln_ack", "target": "nas", "created": T0}))
        self.ingest()
        by = {j["request_id"]: j for j in self.jobs()}
        self.assertEqual(by["aaaaaaaaaaaa"]["result"], patchd.REASONS["format"])
        self.assertEqual(by["bbbbbbbbbbbb"]["result"], patchd.REASONS["format"])
        self.assertEqual(by["cccccccccccc"]["result"], patchd.REASONS["format"])
        self.assertEqual(by["dddddddddddd"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["eeeeeeeeeeee"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["ffffffffffff"]["result"], patchd.REASONS["target"])
        self.assertEqual(by["111111111111"]["result"], patchd.REASONS["format"])
        self.assertTrue(all(j["status"] == "rejected" and j["cve"] == "" for j in by.values()))
        self.assertIsNone(self.acks())

    def test_common_checks_still_apply(self):
        self.ack("aaaaaaaaaaaa", id="bbbbbbbbbbbb")
        self.ack("cccccccccccc", created="soon")
        self.ingest()
        self.assertEqual({j["result"] for j in self.jobs()}, {patchd.REASONS["name"], patchd.REASONS["format"]})
        self.assertIsNone(self.acks())

    def test_duplicates_in_one_pass_and_by_cve(self):
        self.ack("aaaaaaaaaaaa", mtime=T0 - 20)
        self.ack("bbbbbbbbbbbb", mtime=T0 - 10)
        self.ack("cccccccccccc", target="edge")
        self.write("kev.json", {"items": KEV_FILE["items"] + [{"cve": "CVE-2025-00002", "nodes": ["nas"]}]})
        self.ack("dddddddddddd", cve="CVE-2025-00002")  # cve가 다르면 중복이 아니다.
        lines = self.ingest()
        self.assertEqual(len(self.jobs()), 3)
        self.assertEqual(sorted(self.acks()), ["edge|CVE-2024-10441", "nas|CVE-2024-10441", "nas|CVE-2025-00002"])
        self.assertTrue(any("이미 있어 버렸습니다" in l for l in lines))

    def test_same_request_id_not_processed_twice(self):
        self.ack()
        self.ingest()
        self.ack(action="vuln_unack")  # 같은 request id가 다시 읽힌 경우
        self.ingest()
        self.assertEqual(len(self.jobs()), 1)
        self.assertIn("nas|" + CVE, self.acks())

    def test_cmd_jobs_runs_no_executor_and_sends_no_telegram(self):
        self.ack()
        ex = {k: (lambda *a: self.fail("실행기를 부르면 안 됩니다")) for k in patchd.EXECUTORS}
        with mock.patch.dict(patchd.EXECUTORS, ex), contextlib.redirect_stdout(io.StringIO()) as out:
            patchd.cmd_jobs(self.sd, ASSETS, self.env())
        self.assertEqual(self.sent, [])
        self.assertEqual(self.jobs()[0]["status"], "done")
        self.assertIn("vuln_ack", out.getvalue())

    def test_other_jobs_carry_empty_cve_and_labels_exist(self):
        self.put("aaaaaaaaaaaa")
        self.ingest()
        self.assertEqual(self.jobs()[0]["cve"], "")
        self.assertEqual((patchd.LABELS["vuln_ack"], patchd.LABELS["vuln_unack"]), ("조치함 표시", "조치함 취소"))

    def test_ack_does_not_block_ordinary_request_with_same_target(self):
        self.ack(target="edge")
        self.put("bbbbbbbbbbbb", action="os_all", target="edge")
        self.ingest()
        self.assertEqual(sorted(j["status"] for j in self.jobs()), ["done", "queued"])


class InstallCronTest(unittest.TestCase):
    """install-cron.sh가 patchd.py와 맞물리는 부분(줄, 폴더, 고정 이미지)을 확인한다."""
    TEXT = (Path(__file__).resolve().parent.parent / "patch" / "install-cron.sh").read_text(encoding="utf-8")
    SRC = (Path(__file__).resolve().parent.parent / "patch" / "patchd.py").read_text(encoding="utf-8")

    def test_syntax(self):
        import subprocess
        path = Path(__file__).resolve().parent.parent / "patch" / "install-cron.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(path)]).returncode, 0)

    def test_minutely_jobs_line_and_existing_lines_kept(self):
        self.assertIn('line4="* * * * * cd $RUN && $PYTHON scripts/patch/patchd.py jobs >> state/patchd.log 2>&1 $TAG"', self.TEXT)
        self.assertIn('line2="*/5 * * * * cd $RUN && $PYTHON scripts/patch/patchd.py approvals', self.TEXT)
        self.assertIn('echo "$line4"', self.TEXT)

    def test_web_requests_dir_is_not_world_writable(self):
        self.assertIn('mkdir -p "$RUN/state/web-requests"', self.TEXT)
        self.assertIn('chmod 0755 "$RUN/state/web-requests"', self.TEXT)
        self.assertNotRegex(self.TEXT, r"chmod\s+(-R\s+)?0?777")
        self.assertEqual(patchd.REQ_DIR, "web-requests")

    def test_cli_image_pinned_and_read_from_patchd(self):
        import re
        found = re.findall(r'^CLI_IMAGE = "(.*)"$', self.SRC, re.M)
        self.assertEqual(found, [patchd.CLI_IMAGE])
        self.assertRegex(patchd.CLI_IMAGE, r"^docker:[0-9]+\.[0-9]+\.[0-9]+-cli@sha256:[0-9a-f]{64}$")
        self.assertIn("^CLI_IMAGE = ", self.TEXT)
        self.assertIn('pull "$image"', self.TEXT)


class ApprovalsRebootLimitTest(ApprovalsLockTest):
    """텔레그램 승인과 화면 작업이 같은 reboots.json으로 1시간 제한을 판단한다."""

    def test_limit_keeps_pending_then_runs(self):
        self.write("reboots.json", {"nodes": {"web1": 1100 - 100}})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.run_approvals(lambda a: [])
        self.assertEqual((self.status(), self.rebooted), ("pending", []))
        self.assertIn("1시간 안에 이미 재부팅", out.getvalue())
        self.write("reboots.json", {"nodes": {"web1": 1100 - 4000}})
        self.run_approvals(lambda a: [])
        self.assertEqual((self.status(), self.rebooted), ("done", ["web1"]))
        self.assertEqual(json.loads((self.sd / "reboots.json").read_text())["nodes"]["web1"], 1100)

    def test_job_reboot_blocks_approval(self):
        self.assertTrue(patchd.claim_reboot(self.sd, "web1", 1000))
        with contextlib.redirect_stdout(io.StringIO()):
            self.run_approvals(lambda a: [])
        self.assertEqual((self.status(), self.rebooted), ("pending", []))

    def test_approval_blocks_job_reboot(self):
        self.run_approvals(lambda a: [])
        self.assertEqual(self.rebooted, ["web1"])
        self.assertFalse(patchd.claim_reboot(self.sd, "web1", 1100 + 60))


if __name__ == "__main__":
    unittest.main()
