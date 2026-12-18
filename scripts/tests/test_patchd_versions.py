"""patchd의 장비 버전 읽기와 NVD 수정 버전 판정을 검증한다. 원격 접속과 NVD 요청은 모두 가짜로 바꾼다.

실행: python3 -I scripts/tests/test_patchd_versions.py
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

# 시간대 기본값은 Asia/Seoul로 바꿔 끼운다(실제 설정 파일에는 기대지 않는다).
TEST_SETTINGS = {"local_node": None, "proxy_node": None, "timezone": "Asia/Seoul", "cli_image": None,
                 "caution": {"name_prefixes": [], "image_contains": []}}
_settings_patch = mock.patch.dict(patchd.SETTINGS, TEST_SETTINGS)


def setUpModule():
    _settings_patch.start()


def tearDownModule():
    _settings_patch.stop()


KST_1030 = datetime(2026, 11, 30, 1, 30, tzinfo=timezone.utc).timestamp()  # 한국 시각 10:30
KST_1400 = datetime(2026, 11, 30, 5, 0, tzinfo=timezone.utc).timestamp()
SCHEDULE = {"start": "09:00", "end": "11:00", "timezone": "Asia/Seoul", "grace_minutes": 10}
PROBE = {"ssh": "admin@192.0.2.10", "kind": "synology_dsm"}
NAS = {"id": "nas", "schedule": SCHEDULE, "version_probe": PROBE}
ASSETS = {"ssh_nodes": [], "nodes": [NAS], "software": []}
VERSION_OUT = 'majorversion="7"\nminorversion="2"\nproductversion="7.2.2"\nbuildphase="GM"\nbuildnumber="72806"\nsmallfixnumber="9"\n'
DESC = ("Improper encoding or escaping of output vulnerability in the system plugin daemon in Synology BeeStation OS (BSM) "
        "before 1.1-65374 and Synology DiskStation Manager (DSM) before 7.2-64570-4, 7.2.1-69057-6 and 7.2.2-72806-1 "
        "allows remote attackers to execute arbitrary code via unspecified vectors.")
FIXED = ["7.2-64570-4", "7.2.1-69057-6", "7.2.2-72806-1"]
CVE = "CVE-2024-10441"


def nvd_body(cve=CVE, text=DESC, lang="en"):
    return json.dumps({"vulnerabilities": [{"cve": {"id": cve, "descriptions": [
        {"lang": "es", "value": "descripción"}, {"lang": lang, "value": text}]}}]}).encode()


class Clock:
    def __init__(self, t=KST_1030):
        self.t = t

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


class AssetsProbeTest(unittest.TestCase):
    def parse(self, probe_line):
        text = "nodes:\n  - id: nas\n    schedule: {start: \"09:00\", end: \"11:00\", grace_minutes: 5}\n%s\n" % probe_line
        return patchd.parse_assets(text)["nodes"][0]

    def test_reads_probe_and_schedule(self):
        n = self.parse('    version_probe: {ssh: "admin@192.0.2.10", kind: synology_dsm}')
        self.assertEqual(n["version_probe"], PROBE)
        self.assertEqual(n["schedule"], {"start": "09:00", "end": "11:00", "timezone": "Asia/Seoul", "grace_minutes": 5})

    def test_rejects_bad_ssh_and_kind(self):
        for line in ('    version_probe: {ssh: "root@nas.local", kind: synology_dsm}',
                     '    version_probe: {ssh: "Admin@192.0.2.10", kind: synology_dsm}',
                     '    version_probe: {ssh: "admin@192.0.2.10;reboot", kind: synology_dsm}',
                     '    version_probe: {ssh: "admin@192.0.2.10", kind: other}',
                     '    version_probe: {kind: synology_dsm}',
                     '    version_probe: admin@192.0.2.10'):
            self.assertNotIn("version_probe", self.parse(line), line)

    def test_reads_optional_port(self):
        n = self.parse('    version_probe: {ssh: "admin@192.0.2.10", kind: synology_dsm, port: 2200}')
        self.assertEqual(n["version_probe"], dict(PROBE, port=2200))
        for bad in ("0", "70000", "22a", "-1"):
            n = self.parse('    version_probe: {ssh: "admin@192.0.2.10", kind: synology_dsm, port: %s}' % bad)
            self.assertNotIn("version_probe", n, bad)

    def test_read_version_passes_port_only_when_set(self):
        seen = []
        node = dict(NAS, version_probe=dict(PROBE, port=2200))
        patchd.read_version(node, lambda target, port=None: (seen.append((target, port)), VERSION_OUT)[1])
        patchd.read_version(NAS, lambda target: (seen.append((target, None)), VERSION_OUT)[1])
        self.assertEqual(seen, [(PROBE["ssh"], 2200), (PROBE["ssh"], None)])

    @unittest.skipUnless(patchd.ASSETS.exists(), "운영 환경의 config/assets.yml이 있을 때만 돈다")
    def test_real_assets_probe_is_well_formed(self):
        for n in patchd.load_assets()["nodes"]:
            probe = n.get("version_probe")
            if probe:
                self.assertRegex(probe["ssh"], patchd.PROBE_SSH_RE)
                self.assertIn(probe["kind"], patchd.PROBE_KINDS)


class ScheduleTest(unittest.TestCase):
    def at(self, h, m):
        """한국 시각 h시 m분의 epoch이다(한국은 UTC보다 9시간 빠르다)."""
        return datetime(2026, 11, 30, (h - 9) % 24, m, tzinfo=timezone.utc).timestamp()

    def test_edges_with_grace(self):
        self.assertFalse(patchd.in_schedule(SCHEDULE, self.at(8, 59)))
        self.assertFalse(patchd.in_schedule(SCHEDULE, self.at(9, 9)))
        self.assertTrue(patchd.in_schedule(SCHEDULE, self.at(9, 10)))
        self.assertTrue(patchd.in_schedule(SCHEDULE, self.at(10, 49)))
        self.assertFalse(patchd.in_schedule(SCHEDULE, self.at(10, 50)))
        self.assertFalse(patchd.in_schedule(SCHEDULE, self.at(14, 0)))

    def test_no_schedule_means_always_on_and_bad_means_off(self):
        self.assertTrue(patchd.in_schedule(None, KST_1400))
        self.assertTrue(patchd.in_schedule({}, KST_1400))
        self.assertFalse(patchd.in_schedule(True, KST_1030))
        self.assertFalse(patchd.in_schedule({"start": "10", "end": "11:00"}, KST_1030))
        self.assertFalse(patchd.in_schedule(dict(SCHEDULE, timezone="Nowhere/Land"), KST_1030))

    def test_default_timezone_comes_from_settings(self):
        no_tz = {"start": "09:00", "end": "11:00", "grace_minutes": 10}
        self.assertTrue(patchd.in_schedule(no_tz, KST_1030))  # 기본 Asia/Seoul 10:30
        with mock.patch.dict(patchd.SETTINGS, {"timezone": "UTC"}):
            self.assertFalse(patchd.in_schedule(no_tz, KST_1030))  # UTC 01:30은 창 밖이다.
            utc_1030 = datetime(2026, 11, 30, 10, 30, tzinfo=timezone.utc).timestamp()
            self.assertTrue(patchd.in_schedule(no_tz, utc_1030))
            text = "nodes:\n  - id: nas\n    schedule: {start: \"09:00\", end: \"11:00\"}\n"
            self.assertEqual(patchd.parse_assets(text)["nodes"][0]["schedule"]["timezone"], "UTC")

    def test_window_crossing_midnight(self):
        night = {"start": "22:00", "end": "02:00", "timezone": "Asia/Seoul", "grace_minutes": 10}
        self.assertTrue(patchd.in_schedule(night, self.at(23, 30)))
        self.assertTrue(patchd.in_schedule(night, self.at(1, 0)))
        self.assertFalse(patchd.in_schedule(night, self.at(3, 0)))


class VersionOutputTest(unittest.TestCase):
    def test_builds_version(self):
        self.assertEqual(patchd.parse_version_output(VERSION_OUT), "7.2.2-72806-9")

    def test_smallfix_defaults_to_zero(self):
        self.assertEqual(patchd.parse_version_output('productversion="7.2"\nbuildnumber="64570"\n'), "7.2-64570-0")

    def test_rejects_odd_output(self):
        for text in ("", "garbage", 'productversion="7.2.2"\n', 'buildnumber="72806"\n',
                     'productversion="7.2.2; rm -rf /"\nbuildnumber="72806"\n',
                     'productversion="7"\nbuildnumber="72806"\n',
                     'productversion="7.2.2"\nbuildnumber="abc"\n',
                     'productversion="7.2.2"\nbuildnumber="72806"\nsmallfixnumber="x"\n',
                     "productversion=7.2.2\nbuildnumber=72806\n"):
            with self.assertRaises(ValueError, msg=text):
                patchd.parse_version_output(text)

    def test_first_value_wins_and_extra_lines_ignored(self):
        text = 'foo="1"\nproductversion="7.2.2"\nproductversion="9.9.9"\nbuildnumber="72806"\n  smallfixnumber="1"  \n'
        self.assertEqual(patchd.parse_version_output(text), "7.2.2-72806-1")

    def test_read_version_uses_runner_and_checks_config(self):
        seen = []
        r = patchd.read_version(NAS, lambda target: (seen.append(target), VERSION_OUT)[1])
        self.assertEqual(r, {"kind": "synology_dsm", "product": "Synology DSM", "version": "7.2.2-72806-9"})
        self.assertEqual(seen, ["admin@192.0.2.10"])
        for node in ({"id": "x"}, {"id": "x", "version_probe": {"ssh": "bad", "kind": "synology_dsm"}},
                     {"id": "x", "version_probe": {"ssh": "admin@1.2.3.4", "kind": "other"}}):
            with self.assertRaises(ValueError):
                patchd.read_version(node, lambda t: self.fail("실행하면 안 됩니다"))

    def test_probe_command_has_no_remote_command(self):
        proc = mock.Mock(returncode=0, stdout=VERSION_OUT, stderr="")
        with mock.patch.object(patchd.subprocess, "run", return_value=proc) as run:
            self.assertEqual(patchd.run_version_probe("admin@192.0.2.10"), VERSION_OUT)
        argv = run.call_args[0][0]
        self.assertEqual(argv, ["ssh", "-i", patchd.NAS_KEY, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                                "-o", "ConnectTimeout=10", "admin@192.0.2.10"])
        with mock.patch.object(patchd.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                patchd.run_version_probe("admin@192.0.2.10; reboot")
            run.assert_not_called()

    def test_probe_failure_hides_stderr(self):
        proc = mock.Mock(returncode=255, stdout="", stderr="Permission denied password=hunter2\n")
        buf = io.StringIO()
        with mock.patch.object(patchd.subprocess, "run", return_value=proc), contextlib.redirect_stdout(buf):
            with self.assertRaises(RuntimeError) as cm:
                patchd.run_version_probe("admin@192.0.2.10")
        self.assertNotIn("hunter2", str(cm.exception))
        self.assertIn("hunter2", buf.getvalue())

    def test_key_path_constant_and_env_override(self):
        self.assertTrue(patchd.NAS_KEY.endswith("secdash_nas_version") or "SECDASH_NAS_KEY" in __import__("os").environ)


class ProbeTest(unittest.TestCase):
    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.calls = []

    def tearDown(self):
        self.td.cleanup()

    def runner(self, out=VERSION_OUT):
        def run(target):
            self.calls.append(target)
            if isinstance(out, Exception):
                raise out
            return out
        return run

    def versions(self):
        path = self.sd / "versions.json"
        return json.loads(path.read_text())["nodes"] if path.exists() else None

    def probe(self, t=KST_1030, out=VERSION_OUT, assets=ASSETS, **kw):
        with contextlib.redirect_stdout(io.StringIO()):
            return patchd.probe_versions(self.sd, assets, self.runner(out), lambda: t, **kw)

    def test_reads_inside_schedule_only(self):
        self.assertEqual(self.probe(KST_1400), 0)
        self.assertEqual((self.calls, self.versions()), ([], None))
        self.assertEqual(self.probe(KST_1030), 1)
        self.assertEqual(self.versions()["nas"], {"kind": "synology_dsm", "product": "Synology DSM", "version": "7.2.2-72806-9",
                                                  "read_at": int(KST_1030), "error": "", "tried_at": int(KST_1030)})

    def test_powered_off_and_probeless_nodes_are_skipped(self):
        assets = {"nodes": [dict(NAS, powered=False), {"id": "x"}]}
        self.assertEqual(self.probe(assets=assets), 0)
        self.assertEqual(self.calls, [])

    def test_interval_of_six_hours(self):
        self.probe(KST_1030, respect_interval=True)
        self.probe(KST_1030 + 3600, respect_interval=True)
        self.probe(KST_1030 + 6 * 3600, respect_interval=True)  # 정확히 6시간은 아직 아니다. 밖이라 어차피 읽지 않는다.
        self.assertEqual(len(self.calls), 1)
        always_on = {"nodes": [{"id": "nas", "version_probe": PROBE}]}
        self.probe(KST_1030 + 6 * 3600, assets=always_on, respect_interval=True)
        self.assertEqual(len(self.calls), 1)
        self.probe(KST_1030 + 6 * 3600 + 1, assets=always_on, respect_interval=True)
        self.assertEqual(len(self.calls), 2)

    def test_without_interval_reads_every_time(self):
        self.probe()
        self.probe()
        self.assertEqual(len(self.calls), 2)

    def test_failure_keeps_version_and_updates_error(self):
        self.probe(KST_1030)
        self.probe(KST_1030 + 60, out=RuntimeError("ssh 종료 코드 255"))
        v = self.versions()["nas"]
        self.assertEqual((v["version"], v["read_at"], v["tried_at"]), ("7.2.2-72806-9", int(KST_1030), int(KST_1030 + 60)))
        self.assertEqual(v["error"], "RuntimeError: ssh 종료 코드 255")
        self.probe(KST_1030 + 120)  # 성공하면 error가 지워진다.
        self.assertEqual(self.versions()["nas"]["error"], "")

    def test_first_failure_leaves_empty_version(self):
        self.probe(out=RuntimeError("ssh 종료 코드 255"))
        v = self.versions()["nas"]
        self.assertEqual((v["version"], v["read_at"]), ("", None))

    def test_bad_output_is_an_error_with_fixed_text(self):
        self.probe(out="garbage")
        self.assertEqual(self.versions()["nas"]["error"], "VERSION 출력 형식이 맞지 않습니다")

    def test_retry_waits_ten_minutes_after_failure(self):
        self.probe(KST_1030, out=RuntimeError("ssh 종료 코드 255"), respect_interval=True)
        self.probe(KST_1030 + 300, respect_interval=True)
        self.assertEqual(len(self.calls), 1)
        self.probe(KST_1030 + 600, respect_interval=True)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.versions()["nas"]["version"], "7.2.2-72806-9")

    def test_after_change_only_when_version_changes(self):
        changes = []
        self.probe(after_change=lambda: changes.append(1))
        self.probe(after_change=lambda: changes.append(2))
        self.probe(out=VERSION_OUT.replace('"9"', '"8"'), after_change=lambda: changes.append(3))
        self.assertEqual(changes, [1, 3])

    def test_cmd_scan_probes_at_the_end_and_survives_errors(self):
        runner = lambda alias: "@@BEGIN os\napt\n@@END\n"
        with contextlib.redirect_stdout(io.StringIO()):
            patchd.cmd_scan(self.sd, ASSETS, runner, lambda i, t: t, lambda: KST_1030, self.runner())
        self.assertEqual(self.versions()["nas"]["version"], "7.2.2-72806-9")
        self.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            patchd.cmd_scan(self.sd, ASSETS, runner, lambda i, t: t, lambda: KST_1400, self.runner())
        self.assertEqual(self.calls, [])  # 꺼져 있을 시간에는 읽지 않는다.
        def broken(target):
            raise OSError("boom")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = patchd.cmd_scan(self.sd, dict(ASSETS, ssh_nodes=[{"id": "a", "ssh": "u@h"}]), runner,
                                 lambda i, t: t, lambda: KST_1030, broken)
        self.assertEqual(rc, 0)
        self.assertEqual(self.versions()["nas"]["error"], "OSError")

    def jobs_env(self, t, runner):
        clock = Clock(t)
        return patchd.Env(now=clock.now, sleep=clock.sleep, version_runner=runner, nvd_http=lambda url: (404, b""),
                          send=lambda *a, **k: None, creds_loader=lambda: ("1:a", "2"))

    def test_cmd_jobs_reads_before_queue_and_respects_interval(self):
        env = self.jobs_env(KST_1030, self.runner())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(patchd.cmd_jobs(self.sd, ASSETS, env), 0)
            patchd.cmd_jobs(self.sd, ASSETS, env)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.versions()["nas"]["version"], "7.2.2-72806-9")

    def test_cmd_jobs_continues_when_probe_fails_even_with_action_lock_held(self):
        import fcntl
        (self.sd / "web-requests").mkdir()
        (self.sd / "patch.json").write_text(json.dumps({"nodes": {}}))
        (self.sd / "images.json").write_text(json.dumps({"nodes": {}}))
        (self.sd / "web-requests" / "aaaaaaaaaaaa.json").write_text(json.dumps(
            {"id": "aaaaaaaaaaaa", "action": "rescan", "target": "all", "created": 1}))
        env = self.jobs_env(KST_1030, self.runner(RuntimeError("ssh 종료 코드 255")))
        with open(self.sd / ".actions.lock", "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(patchd.cmd_jobs(self.sd, ASSETS, env), 0)
        self.assertEqual(len(self.calls), 1)  # 실행 잠금과 무관하게 읽는다.
        self.assertEqual(json.loads((self.sd / "jobs.json").read_text())["jobs"][0]["status"], "queued")


class NvdTest(unittest.TestCase):
    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.clock = Clock(1_800_000_000)
        self.urls = []
        self.sleeps = []

    def tearDown(self):
        self.td.cleanup()

    def http(self, status=200, body=None):
        def get(url, timeout=30):
            self.urls.append(url)
            return status, nvd_body() if body is None else body
        return get

    def client(self, http):
        def sleep(s):
            self.sleeps.append(s)
            self.clock.sleep(s)
        return patchd.NvdClient(self.sd, http, self.clock.now, sleep)

    def test_fetch_parses_english_description(self):
        self.assertEqual(patchd.fetch_nvd(CVE, self.http()), DESC)
        self.assertEqual(self.urls, ["https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + CVE])

    def test_fetch_errors(self):
        with self.assertRaises(RuntimeError):
            patchd.fetch_nvd(CVE, self.http(503, b""))
        with self.assertRaises(RuntimeError):
            patchd.fetch_nvd(CVE, self.http(200, nvd_body(lang="fr")))
        with self.assertRaises(RuntimeError):
            patchd.fetch_nvd(CVE, self.http(200, nvd_body(cve="CVE-2000-0001")))
        with self.assertRaises(ValueError):
            patchd.fetch_nvd("CVE-1-2; rm", self.http())
        self.assertEqual(len(self.urls), 3)  # 잘못된 CVE는 요청하지 않는다.

    def test_cache_for_seven_days(self):
        c = self.client(self.http())
        self.assertEqual(c.description(CVE), DESC)
        self.assertEqual(c.description(CVE), DESC)
        self.assertEqual(len(self.urls), 1)
        cache = json.loads((self.sd / "nvd-cache.json").read_text())["cves"][CVE]
        self.assertEqual((cache["fetched_at"], cache["description"]), (1_800_000_000, DESC))
        self.clock.sleep(7 * 24 * 3600 - 10)
        self.client(self.http()).description(CVE)
        self.assertEqual(len(self.urls), 1)
        self.clock.sleep(20)
        self.client(self.http()).description(CVE)
        self.assertEqual(len(self.urls), 2)

    def test_failure_uses_stale_cache_or_none(self):
        self.client(self.http()).description(CVE)
        self.clock.sleep(8 * 24 * 3600)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.client(self.http(500, b"")).description(CVE), DESC)
            self.assertIsNone(self.client(self.http(500, b"")).description("CVE-2025-00001"))
        self.assertNotIn("CVE-2025-00001", json.loads((self.sd / "nvd-cache.json").read_text())["cves"])

    def test_six_second_gap_between_requests(self):
        c = self.client(self.http())
        c.description(CVE)
        self.assertEqual(self.sleeps, [])
        c.description("CVE-2025-00001")  # 같은 시각이면 6초를 기다린다.
        self.assertEqual(self.sleeps, [6])
        self.clock.sleep(10)
        c.description("CVE-2025-00002")  # 이미 10초가 지났으면 기다리지 않는다.
        self.assertEqual(self.sleeps, [6])
        self.assertEqual(len(self.urls), 3)

    def test_rate_limit_is_shared_across_clients(self):
        self.client(self.http()).description(CVE)
        self.assertEqual(self.sleeps, [])
        self.client(self.http()).description("CVE-2025-00001")  # 새 인스턴스도 직전 요청 시각을 안다.
        self.assertEqual(self.sleeps, [6])
        self.clock.sleep(3)
        self.client(self.http()).description("CVE-2025-00002")
        self.assertEqual(self.sleeps, [6, 3])
        patchd.nvd_rate_reset()
        self.client(self.http()).description("CVE-2025-00003")
        self.assertEqual(self.sleeps, [6, 3])  # 초기화하면 기다리지 않는다.

    def test_rate_limit_ignores_a_future_timestamp(self):
        patchd._nvd_last[0] = self.clock.now() + 1_000_000  # 다른 가짜 시계가 남긴 값이다.
        self.client(self.http()).description(CVE)
        self.assertEqual(self.sleeps, [])

    def test_failed_request_also_counts(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.client(self.http(500, b"")).description(CVE)
            self.client(self.http()).description("CVE-2025-00001")
        self.assertEqual(self.sleeps, [6])

    def test_user_agent_is_the_shared_constant(self):
        seen = {}

        class FakeOpener:
            def open(self, req, timeout=0):
                seen["ua"] = req.get_header("User-agent")
                raise patchd.urllib.error.HTTPError(req.full_url, 404, "x", {}, None)
        with mock.patch.object(patchd.urllib.request, "build_opener", return_value=FakeOpener()) as bo:
            self.assertEqual(patchd.nvd_http("https://services.nvd.nist.gov/x"), (404, b""))
        self.assertEqual(seen["ua"], patchd.USER_AGENT)
        self.assertIs(bo.call_args[0][0], patchd._NoRedirect)


class DsmJudgeTest(unittest.TestCase):
    def test_fixed_versions_from_real_description(self):
        self.assertEqual(patchd.dsm_fixed_versions(DESC), FIXED)  # BSM 1.1-65374는 빠진다.

    def test_fixed_versions_edges(self):
        f = patchd.dsm_fixed_versions
        self.assertEqual(f(""), [])
        self.assertEqual(f("A flaw in OpenSSH before 9.8-1 allows attackers"), [])
        self.assertEqual(f("Synology DiskStation Manager (DSM) before 7.2.2-72806-1 allows x"), ["7.2.2-72806-1"])
        self.assertEqual(f("Synology DiskStation Manager (DSM) before 7.2-64570 and Synology Router Manager (SRM) before 1.3-9193-1 x"),
                         ["7.2-64570"])
        self.assertEqual(f("Synology DiskStation Manager (DSM) before 7.2-64570-4, 7.2-64570-4 allows"), ["7.2-64570-4"])

    def test_judgements(self):
        j = lambda v: patchd.judge_dsm(v, FIXED)[0]
        self.assertEqual(j("7.2.2-72806-9"), "patched")
        self.assertEqual(j("7.2.2-72806-1"), "patched")
        self.assertEqual(j("7.2.2-72806-0"), "vulnerable")
        self.assertEqual(j("7.2.2-72805-9"), "vulnerable")
        self.assertEqual(j("7.2.2-72807-0"), "patched")
        self.assertEqual(j("7.2.1-69057-6"), "patched")
        self.assertEqual(j("7.2.1-69057-5"), "vulnerable")
        self.assertEqual(j("7.2-64570-3"), "vulnerable")
        self.assertEqual(j("7.2-64570-4"), "patched")
        self.assertEqual(j("7.2.0-64570-4"), "patched")  # 끝의 0은 같은 갈래로 본다.
        self.assertEqual(j("7.1.1-42962-8"), "vulnerable")  # 모든 갈래보다 낮다.
        self.assertEqual(j("6.2.4-25556-7"), "vulnerable")
        self.assertEqual(j("7.3-80000-1"), "patched")  # 모든 갈래보다 높다.
        self.assertEqual(j("7.2.3-80000-1"), "patched")
        self.assertEqual(j("8.0-1-0"), "patched")

    def test_unknown_cases(self):
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-9", ["7.2.1-69057-6", "7.3-80000-1"])[0], "unknown")  # 갈래 사이
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-9", [])[0], "unknown")
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-9", ["garbage"])[0], "unknown")
        self.assertEqual(patchd.judge_dsm("garbage", FIXED)[0], "unknown")
        self.assertEqual(patchd.judge_dsm("", FIXED)[0], "unknown")

    def test_smallfix_missing_counts_as_zero(self):
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-0", ["7.2.2-72806"])[0], "patched")
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-1", ["7.2.2-72806-2"])[0], "vulnerable")

    def test_reason_is_one_line(self):
        state, reason = patchd.judge_dsm("7.2.2-72806-0", FIXED)
        self.assertEqual((state, reason), ("vulnerable", "수정 버전 7.2.2-72806-1보다 낮음"))
        self.assertEqual(patchd.judge_dsm("7.2.2-72806-9", FIXED)[1], "같은 갈래의 수정 버전 7.2.2-72806-1 이상")


class KevVerdictTest(unittest.TestCase):
    SOFTWARE = [{"name": "Synology DSM", "match": ["synology"], "nodes": ["nas"], "os_package": False},
                {"name": "OpenSSH", "match": ["openssh"], "nodes": ["web1"], "os_package": True}]
    CATALOG = {"catalogVersion": "2026.11.30", "vulnerabilities": [
        {"cveID": CVE, "vendorProject": "Synology", "product": "DiskStation Manager (DSM)", "dateAdded": "2026-11-20",
         "vulnerabilityName": "Synology DSM Flaw"},
        {"cveID": "CVE-2026-0001", "vendorProject": "OpenBSD", "product": "OpenSSH", "dateAdded": "2026-11-21"},
        {"cveID": "CVE-2026-0002", "vendorProject": "Other", "product": "Thing", "dateAdded": "2026-11-22"}]}

    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.urls = []

    def tearDown(self):
        self.td.cleanup()

    def put_versions(self, version="7.2.2-72806-9"):
        (self.sd / "versions.json").write_text(json.dumps({"nodes": {"nas": {
            "kind": "synology_dsm", "product": "Synology DSM", "version": version, "read_at": 1700000000, "error": ""}}}))

    def http(self, status=200, body=None):
        def get(url, timeout=30):
            self.urls.append(url)
            return status, nvd_body() if body is None else body
        return get

    def run_kev(self, http=None):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = patchd.cmd_kev(self.sd, None, {"software": self.SOFTWARE}, fetch=lambda: self.CATALOG,
                                now=lambda: int(KST_1030), nvd=http or self.http(), sleep=lambda s: None)
        self.assertEqual(rc, 0)
        return json.loads((self.sd / "kev.json").read_text())

    def test_patched_verdict_and_format(self):
        self.put_versions()
        data = self.run_kev()
        self.assertEqual(sorted(data), ["catalog_version", "days", "generated_at", "items"])
        self.assertEqual(data["generated_at"], int(KST_1030))
        items = {i["cve"]: i for i in data["items"]}
        self.assertEqual(items[CVE]["verdicts"], {"nas": {
            "state": "patched", "version": "7.2.2-72806-9", "fixed": FIXED, "read_at": 1700000000,
            "reason": "같은 갈래의 수정 버전 7.2.2-72806-1 이상"}})
        for key in ("cve", "vendor", "product", "name", "added", "matched", "nodes", "software", "os_package"):
            self.assertIn(key, items[CVE])
        self.assertEqual(items[CVE]["nodes"], ["nas"])

    def test_vulnerable_and_unknown_verdicts(self):
        self.put_versions("7.2.2-72806-0")
        items = {i["cve"]: i for i in self.run_kev()["items"]}
        self.assertEqual(items[CVE]["verdicts"]["nas"]["state"], "vulnerable")
        self.put_versions("7.2.1-69057-6")
        (self.sd / "nvd-cache.json").unlink()
        items = {i["cve"]: i for i in self.run_kev(self.http(200, nvd_body(text="No version list here.")))["items"]}
        self.assertEqual(items[CVE]["verdicts"]["nas"]["state"], "unknown")
        self.assertEqual(items[CVE]["verdicts"]["nas"]["fixed"], [])

    def test_only_cves_with_a_read_node_ask_nvd(self):
        self.put_versions()
        items = {i["cve"]: i for i in self.run_kev()["items"]}
        self.assertEqual(len(self.urls), 1)
        self.assertTrue(self.urls[0].endswith(CVE))
        self.assertEqual(items["CVE-2026-0001"]["verdicts"], {})  # web1은 버전을 읽지 않았다.
        self.assertEqual(items["CVE-2026-0002"]["verdicts"], {})

    def test_no_versions_means_no_request(self):
        items = self.run_kev()["items"]
        self.assertEqual(self.urls, [])
        self.assertTrue(all(i["verdicts"] == {} for i in items))

    def test_failed_version_read_is_not_a_verdict(self):
        (self.sd / "versions.json").write_text(json.dumps({"nodes": {"nas": {
            "kind": "synology_dsm", "version": "", "read_at": None, "error": "RuntimeError: ssh 종료 코드 255"}}}))
        self.assertTrue(all(i["verdicts"] == {} for i in self.run_kev()["items"]))
        self.assertEqual(self.urls, [])

    def test_nvd_failure_keeps_kev_and_marks_unknown(self):
        self.put_versions()
        items = {i["cve"]: i for i in self.run_kev(self.http(503, b""))["items"]}
        v = items[CVE]["verdicts"]["nas"]
        self.assertEqual((v["state"], v["reason"]), ("unknown", "NVD 설명을 받지 못함"))

    def test_nvd_cache_avoids_second_request(self):
        self.put_versions()
        self.run_kev()
        self.run_kev()
        self.assertEqual(len(self.urls), 1)

    def test_refresh_verdicts_after_version_change(self):
        self.put_versions("7.2.2-72806-0")
        self.run_kev()
        before = json.loads((self.sd / "kev.json").read_text())
        self.assertEqual(next(i for i in before["items"] if i["cve"] == CVE)["verdicts"]["nas"]["state"], "vulnerable")
        assets = {"nodes": [dict(NAS, schedule=None)]}
        clock = Clock(KST_1030)
        with contextlib.redirect_stdout(io.StringIO()):
            patchd.probe_versions(self.sd, assets, lambda t: VERSION_OUT, clock.now,
                                  after_change=lambda: patchd.refresh_verdicts(self.sd, [], self.http(), clock.now, clock.sleep))
        after = json.loads((self.sd / "kev.json").read_text())
        item = next(i for i in after["items"] if i["cve"] == CVE)
        self.assertEqual(item["verdicts"]["nas"]["state"], "patched")
        self.assertEqual({k: after[k] for k in ("generated_at", "catalog_version", "days")},
                         {k: before[k] for k in ("generated_at", "catalog_version", "days")})


class VerdictAlertTest(unittest.TestCase):
    def kev(self, verdicts, nodes=("nas",)):
        return {"items": [{"cve": CVE, "matched": True, "vendor": "Synology", "product": "DSM",
                           "nodes": list(nodes), "verdicts": verdicts}]}

    def keys(self, kev, acks=None):
        return [a[0] for a in patchd.build_alerts({"generated_at": 100, "nodes": {}}, kev, 100, acks=acks)]

    def test_patched_nodes_are_not_alerted(self):
        self.assertEqual(self.keys(self.kev({"nas": {"state": "patched"}})), [])

    def test_other_states_keep_the_alert(self):
        for state in ("vulnerable", "unknown"):
            self.assertEqual(self.keys(self.kev({"nas": {"state": state}})), ["kev:" + CVE])
        self.assertEqual(self.keys(self.kev({})), ["kev:" + CVE])

    def test_every_node_needs_ack_or_patched(self):
        kev = self.kev({"nas": {"state": "patched"}}, nodes=("nas", "edge"))
        self.assertEqual(self.keys(kev), ["kev:" + CVE])
        self.assertEqual(self.keys(kev, {"edge|" + CVE: {"at": 1}}), [])
        self.assertEqual(self.keys(kev, {"nas|" + CVE: {"at": 1}}), ["kev:" + CVE])

    def test_old_kev_without_verdicts_still_works(self):
        kev = self.kev(None)
        del kev["items"][0]["verdicts"]
        self.assertEqual(self.keys(kev), ["kev:" + CVE])


# ---------------------------------------------------------------- 컨테이너 버전 판정

GCVE = "CVE-2025-4123"
GDESC = "A cross-site scripting vulnerability in Grafana allows redirects."
GRANGES = [{"versionEndExcluding": "10.4.18"},
           {"versionStartIncluding": "11.2.0", "versionEndExcluding": "11.2.9"},
           {"versionStartIncluding": "11.3.0", "versionEndExcluding": "11.3.6"},
           {"versionStartIncluding": "11.4.0", "versionEndExcluding": "11.4.4"},
           {"versionStartIncluding": "11.5.0", "versionEndExcluding": "11.5.4"},
           {"versionStartIncluding": "11.6.0", "versionEndExcluding": "11.6.1"}]
GINDIVIDUAL = ["10.4.18", "11.2.9", "11.3.6", "11.4.4", "11.5.4", "11.6.1", "12.0.0"]


def cpe_range(extra, product="grafana:grafana"):
    return dict({"vulnerable": True, "criteria": "cpe:2.3:a:%s:*:*:*:*:*:*:*:*" % product}, **extra)


def cpe_single(version, product="grafana:grafana", update="-"):
    return {"vulnerable": True, "criteria": "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*" % (product, version, update)}


def grafana_matches():
    return [cpe_range(r) for r in GRANGES] + [cpe_single(v) for v in GINDIVIDUAL]


def grafana_body(matches=None, cve=GCVE, configurations=True):
    matches = grafana_matches() if matches is None else matches
    cve_obj = {"id": cve, "descriptions": [{"lang": "en", "value": GDESC}]}
    if configurations:
        cve_obj["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
    return json.dumps({"vulnerabilities": [{"cve": cve_obj}]}).encode()


class ParseSoftwareImagesTest(unittest.TestCase):
    def parse(self, line):
        return patchd.parse_assets("software:\n  - %s\n" % line)["software"][0]

    def test_reads_images_and_cpe(self):
        sw = self.parse('{name: "Grafana", match: ["grafana"], nodes: [hub1], images: ["grafana/grafana", '
                        '"Grafana/grafana-oss", "ghcr.io/x/y"], cpe: "Grafana:grafana"}')
        self.assertEqual(sw["images"], ["grafana/grafana", "grafana/grafana-oss", "ghcr.io/x/y"])
        self.assertEqual(sw["cpe"], "grafana:grafana")
        self.assertEqual(sw["nodes"], ["hub1"])

    def test_missing_keys_default_to_empty(self):
        sw = self.parse('{name: "nginx", match: ["nginx"], nodes: [edge]}')
        self.assertEqual((sw["images"], sw["cpe"]), ([], ""))

    def test_bad_values_are_dropped(self):
        sw = self.parse('{name: "X", match: ["x"], images: ["ok/name", "-bad", "has space", "a:tag", "x;rm", ""], cpe: "nocolon"}')
        self.assertEqual(sw["images"], ["ok/name"])
        self.assertEqual(sw["cpe"], "")
        self.assertEqual(self.parse('{name: "X", match: ["x"], cpe: "a:b:c"}')["cpe"], "")
        self.assertEqual(self.parse('{name: "X", match: ["x"], images: ["%s"]}' % ("a" * 201))["images"], [])
        self.assertEqual(self.parse('{name: "X", match: ["x"], images: ["%s"]}' % ("a" * 200))["images"], ["a" * 200])

    def test_example_file_has_grafana(self):
        path = Path(__file__).resolve().parent.parent.parent / "docs" / "공개저장소" / "public" / "config" / "assets.example.yml"
        if not path.exists():
            self.skipTest("공개 예시 파일이 없습니다")
        sw = {s["name"]: s for s in patchd.parse_assets(path.read_text(encoding="utf-8"))["software"]}
        self.assertEqual(sw["Grafana"]["cpe"], "grafana:grafana")
        self.assertEqual(len(sw["Grafana"]["images"]), 3)

    def test_build_kev_keeps_probes(self):
        software = [dict(name="Grafana", match=["grafana"], nodes=["hub1"], images=["grafana/grafana-oss"], cpe="grafana:grafana"),
                    dict(name="Other", match=["grafana"], nodes=["x"], images=[], cpe="")]
        catalog = {"vulnerabilities": [{"cveID": GCVE, "vendorProject": "Grafana Labs", "product": "Grafana", "dateAdded": "2026-12-01"}]}
        item = patchd.build_kev(catalog, software, datetime(2026, 12, 10, tzinfo=timezone.utc))[0]
        self.assertEqual(item["probes"], [{"software": "Grafana", "images": ["grafana/grafana-oss"], "cpe": "grafana:grafana",
                                           "nodes": ["hub1"]}])


class FetchNvdRecordTest(unittest.TestCase):
    def fetch(self, body):
        return patchd.fetch_nvd_record(GCVE, lambda url, timeout=30: (200, body))

    def test_description_and_ranges(self):
        rec = self.fetch(grafana_body())
        self.assertEqual(rec["description"], GDESC)
        self.assertEqual(len(rec["cpe"]), 13)
        self.assertEqual(rec["cpe"][1], {"criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*",
                                         "versionStartIncluding": "11.2.0", "versionEndExcluding": "11.2.9"})
        self.assertEqual(rec["cpe"][-1], {"criteria": "cpe:2.3:a:grafana:grafana:12.0.0:-:*:*:*:*:*:*"})
        self.assertNotIn("truncated", rec)
        self.assertEqual(patchd.fetch_nvd(GCVE, lambda url, timeout=30: (200, grafana_body())), GDESC)

    def test_keeps_only_vulnerable_matches(self):
        m = [cpe_single("1.0.0"), dict(cpe_single("2.0.0"), vulnerable=False), {"criteria": "x", "vulnerable": "true"}, "junk"]
        self.assertEqual([e["criteria"] for e in self.fetch(grafana_body(m))["cpe"]], [m[0]["criteria"]])

    def test_no_configurations_gives_empty_list(self):
        self.assertEqual(self.fetch(grafana_body(configurations=False))["cpe"], [])

    def test_long_strings_are_marked_bad(self):
        rec = self.fetch(grafana_body([cpe_range({"versionEndExcluding": "1." + "9" * 300}), cpe_single("1.0.0")]))
        self.assertTrue(rec["cpe"][0]["bad"])
        self.assertNotIn("versionEndExcluding", rec["cpe"][0])
        self.assertNotIn("bad", rec["cpe"][1])
        self.assertTrue(self.fetch(grafana_body([{"vulnerable": True, "criteria": "cpe:2.3:a:" + "g" * 300}]))["cpe"][0]["bad"])

    def test_truncates_at_1000(self):
        rec = self.fetch(grafana_body([cpe_single("1.%d.0" % i) for i in range(1001)]))
        self.assertEqual(len(rec["cpe"]), 1000)
        self.assertTrue(rec["truncated"])
        self.assertNotIn("truncated", self.fetch(grafana_body([cpe_single("1.%d.0" % i) for i in range(1000)])))


class NvdRecordCacheTest(unittest.TestCase):
    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.clock = Clock(1_800_000_000)
        self.urls = []

    def tearDown(self):
        self.td.cleanup()

    def client(self, status=200, body=None):
        def http(url, timeout=30):
            self.urls.append(url)
            return status, grafana_body() if body is None else body
        return patchd.NvdClient(self.sd, http, self.clock.now, self.clock.sleep)

    def cache(self):
        return json.loads((self.sd / "nvd-cache.json").read_text())["cves"]

    def test_record_caches_ranges(self):
        c = self.client()
        desc, cpe = c.record(GCVE)
        self.assertEqual((desc, len(cpe)), (GDESC, 13))
        self.assertEqual(c.description(GCVE), GDESC)
        c.record(GCVE)
        self.assertEqual(len(self.urls), 1)
        self.assertEqual(len(self.cache()[GCVE]["cpe"]), 13)

    def test_old_entry_without_cpe_is_refetched_once_for_record_only(self):
        (self.sd / "nvd-cache.json").write_text(json.dumps({"cves": {GCVE: {"fetched_at": 1_800_000_000, "description": "old"}}}))
        self.assertEqual(self.client().description(GCVE), "old")  # 설명만 필요하면 다시 받지 않는다.
        self.assertEqual(self.urls, [])
        desc, cpe = self.client().record(GCVE)  # TTL 안이어도 범위가 필요하면 한 번 받는다.
        self.assertEqual((desc, len(cpe), len(self.urls)), (GDESC, 13, 1))
        self.client().record(GCVE)
        self.assertEqual(len(self.urls), 1)

    def test_old_entry_refetch_failure_gives_none_cpe(self):
        (self.sd / "nvd-cache.json").write_text(json.dumps({"cves": {GCVE: {"fetched_at": 1_800_000_000, "description": "old"}}}))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.client(503, b"").record(GCVE), ("old", None))
            self.assertEqual(self.client(503, b"").record("CVE-2025-00001"), (None, None))

    def test_truncated_flag_is_cached(self):
        c = self.client(body=grafana_body([cpe_single("1.%d.0" % i) for i in range(1001)]))
        self.assertTrue(c.entry(GCVE)["truncated"])
        self.assertTrue(self.cache()[GCVE]["truncated"])


class TagVersionTest(unittest.TestCase):
    def test_tag_version(self):
        tv = patchd.tag_version
        self.assertEqual(tv("13.0.2"), ((13, 0, 2), ""))
        self.assertEqual(tv("v1.2.3"), ((1, 2, 3), ""))
        self.assertEqual(tv("11.6.1-security-01"), ((11, 6, 1), "-security-01"))
        self.assertEqual(tv("11.6"), ((11, 6), ""))
        self.assertEqual(tv("1.2.3.4"), ((1, 2, 3, 4), ""))
        for bad in ("latest", "main", "", "20240101", "13", ".1.2", "1.2.3.4.5x"[:0], None):
            self.assertIsNone(tv(bad), bad)

    def test_suffix_kind(self):
        k = patchd.suffix_kind
        for s in ("", "-ubuntu", "-alpine", "-debian", "-slim"):
            self.assertEqual(k(s), "plain", s)
        for s in ("-security-01", "-security-12", "-security-01-ubuntu"):
            self.assertEqual(k(s), "security", s)
        for s in ("-beta", "-beta1", "-rc1", "-pre", "-dev", "-nightly", "-preview", ".1", "-security-01-beta", "-security-", "-Ubuntu"):
            self.assertEqual(k(s), "uncertain", s)

    def test_cpe_version(self):
        self.assertEqual(patchd.cpe_version("10.4.18"), (10, 4, 18))
        self.assertEqual(patchd.cpe_version("7"), (7,))
        for bad in ("11.6.1-beta", "x", "", None, "1.2.3.4.5", "1..2"):
            self.assertIsNone(patchd.cpe_version(bad), bad)


class JudgeCpeTest(unittest.TestCase):
    CPE = "grafana:grafana"

    def judge(self, tag, matches=None, **kw):
        return patchd.judge_cpe(tag, grafana_matches() if matches is None else matches, self.CPE, **kw)

    def test_expected_table_for_cve_2025_4123(self):
        expected = {"13.0.2": "patched", "11.6.0": "vulnerable", "11.6.1": "vulnerable", "11.6.1-security-01": "patched",
                    "12.0.0": "vulnerable", "12.0.0-security-01": "patched", "10.4.18": "vulnerable", "10.4.19": "patched",
                    "11.1.5": "unknown", "11.6.1-beta1": "unknown", "latest": "unknown", "20240101": "unknown",
                    "11.5.4-beta": "unknown", "11.6": "unknown", "13.0.2-ubuntu": "patched", "13.0.2-alpine": "patched",
                    "11.5.3": "vulnerable", "11.5.4": "vulnerable", "11.2.9": "vulnerable", "11.2.10": "patched",
                    "13.0.2-security-01": "patched", "13.0.2-beta": "unknown", "10.5.0": "unknown", "9.5.0": "vulnerable", "": "unknown"}
        for tag, state in expected.items():
            self.assertEqual(self.judge(tag)[0], state, "%s: %s" % (tag, self.judge(tag)))

    def test_patched_by_and_affected_max(self):
        state, reason, amax, info = self.judge("13.0.2")
        self.assertEqual((state, amax, info["patched_by"], info["security_tag"]), ("patched", "12.0.0", "above_max", False))
        self.assertIn("12.0.0", reason)
        self.assertEqual(self.judge("11.6.1-security-01")[3], {"patched_by": "branch_fix", "security_tag": True, "fix_base": "11.6.1"})
        self.assertEqual(self.judge("10.4.19")[3], {"patched_by": "branch_fix", "security_tag": False, "fix_base": "10.4.18"})
        info = self.judge("12.0.0-security-01")[3]
        self.assertEqual((info["patched_by"], info["security_tag"], info["fix_base"]), ("above_max", True, ""))
        self.assertEqual(self.judge("11.6.0")[2], "12.0.0")  # 취약해도 상한은 남는다.
        self.assertEqual(self.judge("11.6.0")[3]["patched_by"], None)

    def test_reasons_for_unknown(self):
        self.assertEqual(self.judge("latest")[1], "태그가 버전이 아님")
        self.assertEqual(self.judge("11.6")[1], "움직이는 태그라 실제 버전을 알 수 없음")
        self.assertEqual(self.judge("13.0.2", [])[1], "NVD가 아직 영향 버전을 정하지 않음")
        self.assertEqual(self.judge("13.0.2", [cpe_single("1.0.0", "other:thing")])[1], "NVD 범위에 이 제품이 없음")

    def test_other_product_only_is_unknown(self):
        m = [cpe_range({"versionEndExcluding": "5.0.0"}, "grafana:image_renderer"), cpe_single("1.0.0", "grafana:grafana_plugin")]
        self.assertEqual(self.judge("13.0.2", m)[0], "unknown")
        # 다른 제품 항목은 이 제품의 범위에 끼지 않는다.
        mixed = grafana_matches() + m
        self.assertEqual(self.judge("13.0.2", mixed)[0], "patched")
        self.assertEqual(self.judge("4.0.0", mixed)[0], "vulnerable")

    def test_truncated_is_unknown(self):
        self.assertEqual(self.judge("13.0.2", truncated=True)[0], "unknown")
        self.assertEqual(self.judge("1.0.0", truncated=True)[0], "unknown")

    def test_non_vulnerable_items_are_ignored(self):
        m = [dict(cpe_range({"versionEndExcluding": "20.0.0"}), vulnerable=False)] + grafana_matches()
        self.assertEqual(self.judge("13.0.2", m)[0], "patched")

    def test_end_including_only(self):
        m = [cpe_range({"versionEndIncluding": "5.0.0"})]
        self.assertEqual(self.judge("5.0.0", m)[0], "vulnerable")
        self.assertEqual(self.judge("4.9.9", m)[0], "vulnerable")
        self.assertEqual(self.judge("5.0.1", m)[0], "unknown")  # 수정판이 있다는 근거가 없다.
        self.assertEqual(self.judge("9.0.0", m)[0], "unknown")
        self.assertEqual(self.judge("5.0.0-security-01", m)[0], "unknown")
        mixed = m + [cpe_range({"versionEndExcluding": "3.0.0"})]
        self.assertEqual(self.judge("5.0.1", mixed)[0], "unknown")  # 상한이 EndIncluding에서 왔다.

    def test_individual_versions_only(self):
        m = [cpe_single("5.0.0"), cpe_single("5.1.0")]
        self.assertEqual(self.judge("5.1.0", m)[0], "vulnerable")
        self.assertEqual(self.judge("5.2.0", m)[0], "unknown")
        self.assertEqual(self.judge("5.0.1", m)[0], "unknown")

    def test_open_ended_range(self):
        m = [cpe_range({"versionStartIncluding": "7.0.0"}), cpe_range({"versionEndExcluding": "5.0.0"})]
        self.assertEqual(self.judge("8.0.0", m)[0], "vulnerable")
        self.assertEqual(self.judge("6.0.0", m)[0], "unknown")  # 위쪽이 열린 범위가 있으면 above_max를 쓰지 않는다.
        self.assertEqual(self.judge("5.0.0", [cpe_range({})])[0], "vulnerable")  # 경계가 없으면 모든 버전이다.

    def test_start_excluding_and_security_tag_edges(self):
        m = [cpe_range({"versionStartExcluding": "2.0.0", "versionEndExcluding": "3.0.0"})]
        self.assertEqual(self.judge("2.0.0", m)[0], "unknown")  # 범위 밖이지만 수정 근거가 없다.
        self.assertEqual(self.judge("2.0.0-security-01", m)[0], "unknown")  # StartExcluding과 같은 보안판은 비교 불가다.
        self.assertEqual(self.judge("2.0.1", m)[0], "vulnerable")
        starts = [cpe_range({"versionStartIncluding": "2.0.0", "versionEndExcluding": "3.0.0"})]
        self.assertEqual(self.judge("2.0.0-security-01", starts)[0], "vulnerable")  # StartIncluding과 같으면 범위 안이다.
        self.assertEqual(self.judge("3.0.0-security-01", starts)[0], "patched")  # EndExcluding과 같으면 범위 밖이다.

    def test_security_tag_does_not_match_individual_version(self):
        m = [cpe_range({"versionEndExcluding": "3.0.0"}), cpe_single("3.0.0")]
        self.assertEqual(self.judge("3.0.0", m)[0], "vulnerable")
        self.assertEqual(self.judge("3.0.0-security-01", m)[0], "patched")

    def test_uncomparable_items_block_patched(self):
        for extra in ({"criteria": "cpe:2.3:a:grafana:grafana:11.0.0:beta1:*:*:*:*:*:*"},  # update 칸이 -나 *가 아니다.
                      {"criteria": "cpe:2.3:a:grafana:grafana:11.0.0-rc1:-:*:*:*:*:*:*"},  # 숫자가 아닌 버전이다.
                      {"versionEndExcluding": "9.x"},
                      {"bad": True}):
            m = grafana_matches() + [dict(cpe_range({}), **extra)]
            if "criteria" not in extra:
                m[-1].pop("versionEndExcluding", None)
                m[-1].update(extra)
            self.assertEqual(self.judge("13.0.2", m)[0], "unknown", extra)
            self.assertEqual(self.judge("11.6.0", m)[0], "vulnerable", extra)  # 취약한 항목이 있으면 그대로 취약이다.

    def test_pre_release_between_bounds_still_compares(self):
        self.assertEqual(self.judge("11.5.2-beta")[0], "vulnerable")
        for tag in ("13.1.0-rc1", "13.0.2-beta", "10.4.19-pre", "11.7.0-nightly"):  # 사전 배포판은 수정됐다고 말하지 않는다.
            state, reason, _, info = self.judge(tag)
            self.assertEqual((state, reason, info["patched_by"]), ("unknown", "사전 배포판 태그라 판단할 수 없음", None), tag)
        self.assertEqual(self.judge("13.0.2")[3]["patched_by"], "above_max")  # 정식 태그는 그대로 patched다.

    def test_branch_fix_needs_a_closed_branch(self):
        ranges = [cpe_range({"versionStartIncluding": "5.0.0", "versionEndExcluding": "5.0.3"}),
                  cpe_range({"versionStartIncluding": "5.0.5", "versionEndIncluding": "5.0.7"})]
        self.assertEqual(self.judge("5.0.6", ranges)[0], "vulnerable")
        state, reason, _, info = self.judge("5.0.8", ranges)
        self.assertEqual((state, reason, info["patched_by"]), ("unknown", "같은 갈래에 수정 여부가 정해지지 않은 범위가 있음", None))
        self.assertEqual(self.judge("5.0.4", ranges)[0], "unknown")
        overlap = [cpe_range({"versionStartIncluding": "3.0.0", "versionEndExcluding": "5.0.0"}),
                   cpe_range({"versionStartIncluding": "4.0.0", "versionEndIncluding": "5.0.0"})]
        self.assertEqual(self.judge("5.0.1", overlap)[0], "unknown")
        self.assertEqual(self.judge("4.5.0", overlap)[0], "vulnerable")
        # 같은 갈래에 EndIncluding이 e보다 낮으면 막지 않는다.
        low = [cpe_range({"versionEndExcluding": "5.0.3"}), cpe_range({"versionEndIncluding": "5.0.1", "versionStartIncluding": "5.0.0"})]
        self.assertEqual(self.judge("5.0.3", low)[3]["patched_by"], "branch_fix")

    def test_branch_fix_blocked_by_larger_individual_or_open_range(self):
        indiv = [cpe_range({"versionEndExcluding": "5.0.3"}), cpe_single("5.0.9")]
        self.assertEqual(self.judge("5.0.4", indiv)[0], "unknown")
        self.assertEqual(self.judge("5.0.9", indiv)[0], "vulnerable")
        self.assertEqual(self.judge("5.0.10", indiv)[3]["patched_by"], "above_max")  # 개별 버전 5.0.9가 상한이다.
        self.assertEqual(self.judge("5.0.4", [cpe_range({"versionEndExcluding": "5.0.3"}), cpe_single("5.1.0")])[3]["patched_by"], "branch_fix")
        open_end = [cpe_range({"versionEndExcluding": "5.0.3"}), cpe_range({"versionStartIncluding": "9.0.0"})]
        self.assertEqual(self.judge("5.0.4", open_end)[0], "unknown")
        self.assertEqual(self.judge("9.1.0", open_end)[0], "vulnerable")

    def test_security_tag_with_individual_version_update_star_is_unknown(self):
        m = [cpe_range({"versionEndExcluding": "3.0.0"}), cpe_single("3.0.0", update="*")]
        self.assertEqual(self.judge("3.0.0-security-01", m)[0], "unknown")
        self.assertEqual(self.judge("3.0.0", m)[0], "vulnerable")
        m = [cpe_range({"versionEndExcluding": "3.0.0"}), cpe_single("3.0.0", update="-")]
        self.assertEqual(self.judge("3.0.0-security-01", m)[0], "patched")

    def test_pre_release_at_a_bound_is_unknown(self):
        m = [cpe_range({"versionStartIncluding": "2.0.0", "versionEndExcluding": "3.0.0"})]
        self.assertEqual(self.judge("3.0.0-beta1", m)[0], "unknown")
        self.assertEqual(self.judge("2.0.0-beta1", m)[0], "unknown")
        self.assertEqual(self.judge("3.0.0", m)[0], "patched")

    def test_same_upper_bound_from_exclusive_and_inclusive_blocks_above_max(self):
        m = [cpe_range({"versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0"}),
             cpe_range({"versionStartIncluding": "1.5.0", "versionEndIncluding": "2.0.0"})]
        self.assertEqual(self.judge("2.1.0", m)[0], "unknown")
        self.assertEqual(self.judge("2.0.0", m)[0], "vulnerable")
        self.assertEqual(self.judge("2.0.0-security-01", m)[0], "unknown")

    def test_four_number_version(self):
        v = lambda last: "1.2.3." + last  # 네 자리 버전이다. 비밀 검사가 IP 주소로 읽지 않게 이어 붙인다.
        m = [cpe_range({"versionEndExcluding": v("4")})]
        self.assertEqual(self.judge(v("3"), m)[0], "vulnerable")
        self.assertEqual(self.judge(v("4"), m)[0], "patched")


class ContainerVerdictTest(unittest.TestCase):
    SOFTWARE = [{"name": "Grafana", "match": ["grafana"], "nodes": ["hub1"], "os_package": False,
                 "images": ["grafana/grafana", "grafana/grafana-oss", "grafana/grafana-enterprise"], "cpe": "grafana:grafana"},
                {"name": "Synology DSM", "match": ["synology"], "nodes": ["nas"], "os_package": False, "images": [], "cpe": ""}]

    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.clock = Clock(1_800_000_000)
        self.urls = []

    def tearDown(self):
        self.td.cleanup()

    def http(self, status=200, body=None):
        def get(url, timeout=30):
            self.urls.append(url)
            return status, grafana_body() if body is None else body
        return get

    def client(self, **kw):
        return patchd.NvdClient(self.sd, self.http(**kw), self.clock.now, self.clock.sleep)

    @staticmethod
    def container(image, name="secdash-grafana-1", service="grafana", project="secdash"):
        return {"name": name, "image": image, "image_id": "sha256:aa", "project": project, "service": service,
                "status": "up_to_date", "caution": False, "note": ""}

    def images(self, *containers, scan_ok=True, node="hub1"):
        return {node: {"scan_ok": scan_ok, "error": "", "scanned_at": 1700000100, "containers": list(containers)}}

    def item(self, nodes=("hub1",), cve=GCVE, matched=True, vendor="Grafana Labs", product="Grafana"):
        return {"cve": cve, "vendor": vendor, "product": product, "name": "x", "added": "2026-12-01", "matched": matched,
                "nodes": list(nodes), "software": ["Grafana"]}

    def apply(self, images, item=None, versions=None, client=None, software=None):
        items = [item or self.item()]
        patchd.apply_verdicts(items, versions or {}, client or self.client(), images, self.SOFTWARE if software is None else software)
        return items[0]["verdicts"]

    def test_patched_container_verdict_shape(self):
        v = self.apply(self.images(self.container("grafana/grafana-oss:13.0.2")))
        self.assertEqual(v["hub1"], {
            "state": "patched", "source": "container", "product": "Grafana", "version": "13.0.2", "fixed": [],
            "read_at": 1700000100, "reason": "NVD 영향 최대 버전 12.0.0보다 높음 (컨테이너 기준)", "affected_max": "12.0.0",
            "patched_by": "above_max", "security_tag": False,
            "containers": [{"name": "secdash-grafana-1", "project": "secdash", "service": "grafana",
                            "image": "grafana/grafana-oss:13.0.2", "version": "13.0.2", "state": "patched", "pinned": True,
                            "fix": None, "retag": False, "reason": "NVD 영향 최대 버전 12.0.0보다 높음 (컨테이너 기준)", "affected_max": "12.0.0",
                            "patched_by": "above_max", "security_tag": False}]})
        self.assertEqual(len(self.urls), 1)

    def test_fix_base_tag_for_cve_2025_4123(self):
        """수정 기준 태그: 범위의 versionEndExcluding(e)과 e-security-01, 개별 버전의 v-security-01을 오름차순으로 다시 판정한다."""
        cases = {"11.6.0": "11.6.1-security-01", "11.6.0-ubuntu": "11.6.1-security-01-ubuntu", "v11.6.0": "v11.6.1-security-01",
                 "11.6.1": "11.6.1-security-01", "12.0.0": "12.0.0-security-01", "11.6.0-alpine": "11.6.1-security-01-alpine",
                 "10.4.17": "10.4.18-security-01", "11.5.3": "11.5.4-security-01", "11.2.8": "11.2.9-security-01",
                 "11.1.5": None, "13.0.2": None, "11.6.1-security-01": None, "latest": None, "11.6": None, "11.6.0-beta": None}
        for tag, want in cases.items():
            self.assertEqual(patchd.fix_base_tag(tag, grafana_matches(), "grafana:grafana"), want, tag)

    def test_fix_base_tag_other_branch_only_is_none(self):
        wide = [cpe_range({"versionStartIncluding": "11.0.0", "versionEndExcluding": "12.1.0"})]
        self.assertEqual(patchd.judge_cpe("11.6.0", wide, "grafana:grafana")[0], "vulnerable")
        self.assertIsNone(patchd.fix_base_tag("11.6.0", wide, "grafana:grafana"))

    def test_fix_base_tag_plain_fix_when_range_end_is_patched(self):
        matches = [cpe_range({"versionEndExcluding": "5.2.1"}, "x:y")]
        self.assertEqual(patchd.fix_base_tag("5.2.0", matches, "x:y"), "5.2.1")

    def test_fix_and_retag_in_container_rows(self):
        node = "hub1"
        with mock.patch.dict(patchd.SETTINGS, {"local_node": node}):
            row = self.apply(self.images(self.container("grafana/grafana-oss:11.6.0")))[node]["containers"][0]
            self.assertEqual((row["state"], row["pinned"], row["fix"], row["retag"]), ("vulnerable", True, "11.6.1-security-01", True))
            ubuntu = self.apply(self.images(self.container("grafana/grafana:11.6.0-ubuntu")))[node]["containers"][0]
            self.assertEqual((ubuntu["fix"], ubuntu["retag"]), ("11.6.1-security-01-ubuntu", True))
            patched = self.apply(self.images(self.container("grafana/grafana-oss:13.0.2")))[node]["containers"][0]
            self.assertEqual((patched["fix"], patched["retag"]), (None, False))
            unknown = self.apply(self.images(self.container("grafana/grafana-oss:11.1.5")))[node]["containers"][0]
            self.assertEqual((unknown["fix"], unknown["retag"]), (None, False))
            moving = self.apply(self.images(self.container("grafana/grafana-oss:latest")))[node]["containers"][0]
            self.assertEqual((moving["fix"], moving["retag"]), (None, False))
            digest = self.apply(self.images(self.container("grafana/grafana-oss:11.6.0@sha256:" + "a" * 64)))[node]["containers"][0]
            self.assertEqual((digest["fix"], digest["retag"]), (None, False))

    def test_retag_needs_local_node_status_and_names(self):
        def row(local, **over):
            c = self.container("grafana/grafana-oss:11.6.0")
            c.update(over)
            with mock.patch.dict(patchd.SETTINGS, {"local_node": local}):
                return self.apply(self.images(c))["hub1"]["containers"][0]
        self.assertTrue(row("hub1")["retag"])
        for local in (None, "other"):
            r = row(local)
            self.assertEqual((r["fix"], r["retag"]), ("11.6.1-security-01", False))  # 다른 장비는 안내만 한다.
        for ok in patchd.IMAGE_OK:
            self.assertTrue(row("hub1", status=ok)["retag"], ok)
        for bad in ("local_build", "no_compose", "portainer_stack", "pinned"):
            self.assertFalse(row("hub1", status=bad)["retag"], bad)
        self.assertFalse(row("hub1", project="")["retag"])
        self.assertFalse(row("hub1", service="")["retag"])

    def test_branch_fix_puts_basis_in_node_fixed(self):
        v = self.apply(self.images(self.container("grafana/grafana-oss:11.6.1-security-01")))["hub1"]
        self.assertEqual((v["state"], v["patched_by"], v["security_tag"], v["fixed"]), ("patched", "branch_fix", True, ["11.6.1"]))
        self.assertIsNone(v["containers"][0]["fix"])
        for tag in ("13.0.2", "11.6.0", "11.1.5", "latest"):
            self.assertEqual(self.apply(self.images(self.container("grafana/grafana-oss:" + tag)))["hub1"]["fixed"], [], tag)

    def test_vulnerable_unknown_and_pinned(self):
        v = self.apply(self.images(self.container("grafana/grafana:11.6.0")))["hub1"]
        self.assertEqual((v["state"], v["version"], v["affected_max"], v["containers"][0]["pinned"]), ("vulnerable", "11.6.0", "12.0.0", True))
        self.assertTrue(v["reason"].endswith("(컨테이너 기준)"))
        for image, pinned, reason in (("grafana/grafana:latest", False, "태그가 버전이 아님"),
                                      ("grafana/grafana", False, "태그가 버전이 아님"),
                                      ("grafana/grafana:11.6", False, "움직이는 태그라 실제 버전을 알 수 없음"),
                                      ("grafana/grafana:11.6.1-beta1", True, None),
                                      ("grafana/grafana:13.0.2@sha256:" + "a" * 64, False, "태그가 버전이 아님")):
            c = self.apply(self.images(self.container(image)))["hub1"]["containers"][0]
            self.assertEqual((c["state"], c["pinned"]), ("unknown", pinned), image)
            if reason:
                self.assertEqual(c["reason"], reason, image)

    def test_image_name_normalization(self):
        self.assertEqual(patchd.split_image("Docker.io/Library/Nginx:1.2.3"), ("nginx", "1.2.3", False))
        self.assertEqual(patchd.split_image("docker.io/grafana/grafana-oss:13.0.2@sha256:ab"), ("grafana/grafana-oss", "13.0.2", True))
        self.assertEqual(patchd.split_image("host:5000/x/y"), ("host:5000/x/y", "", False))
        self.assertEqual(patchd.split_image("host:5000/x/y:1.0.0"), ("host:5000/x/y", "1.0.0", False))
        self.assertEqual(patchd.split_image("library/grafana"), ("grafana", "", False))
        for image in ("docker.io/grafana/grafana-oss:13.0.2", "docker.io/Grafana/Grafana:13.0.2"):
            self.assertEqual(self.apply(self.images(self.container(image)))["hub1"]["state"], "patched", image)

    def test_other_images_and_nodes_are_ignored(self):
        self.assertEqual(self.apply(self.images(self.container("grafana/loki:3.0.0"), self.container("nginx:1.2.3", name="n"))), {})
        self.assertEqual(self.urls, [])  # 맞는 컨테이너가 없으면 NVD에 묻지 않는다.
        self.assertEqual(self.apply(self.images(self.container("grafana/grafana:13.0.2"), node="other")), {})
        self.assertEqual(self.apply(self.images(self.container("grafana/grafana:13.0.2"), scan_ok=False)), {})
        self.assertEqual(self.apply(self.images(self.container("grafana/grafana:13.0.2")), item=self.item(matched=False)), {})
        self.assertEqual(self.apply(self.images(self.container("grafana/grafana:13.0.2")), software=[]), {})
        self.assertEqual(self.apply(None), {})
        self.assertEqual(self.urls, [])

    def test_node_state_aggregation(self):
        a, b = self.container("grafana/grafana:13.0.2", name="a"), self.container("grafana/grafana:11.6.0", name="b", service="g2")
        u = self.container("grafana/grafana:latest", name="u", service="g3")
        v = self.apply(self.images(a, b, u))["hub1"]
        self.assertEqual((v["state"], v["version"], [c["state"] for c in v["containers"]]), ("vulnerable", "11.6.0", ["patched", "vulnerable", "unknown"]))
        v = self.apply(self.images(a, u))["hub1"]
        self.assertEqual((v["state"], v["version"], v["reason"]), ("unknown", "latest", "태그가 버전이 아님"))
        v = self.apply(self.images(a, self.container("grafana/grafana:13.0.1", name="c", service="g4")))["hub1"]
        self.assertEqual((v["state"], v["version"]), ("patched", "13.0.2"))
        self.assertEqual(len(self.urls), 1)  # 범위는 캐시에서 읽는다.

    def test_nvd_failure_is_unknown(self):
        with contextlib.redirect_stdout(io.StringIO()):
            v = self.apply(self.images(self.container("grafana/grafana:13.0.2")), client=self.client(status=503, body=b""))
        self.assertEqual((v["hub1"]["state"], v["hub1"]["reason"]), ("unknown", "NVD 범위를 받지 못함"))

    def test_pending_nvd_analysis_is_unknown(self):
        v = self.apply(self.images(self.container("grafana/grafana:13.0.2")), client=self.client(body=grafana_body(configurations=False)))
        self.assertEqual((v["hub1"]["state"], v["hub1"]["reason"]), ("unknown", "NVD가 아직 영향 버전을 정하지 않음"))

    def test_truncated_cache_is_unknown(self):
        v = self.apply(self.images(self.container("grafana/grafana:13.0.2")),
                       client=self.client(body=grafana_body([cpe_single("1.%d.0" % i) for i in range(1001)])))
        self.assertEqual(v["hub1"]["state"], "unknown")

    def test_dsm_verdict_runs_first_and_is_not_overwritten(self):
        software = self.SOFTWARE + [{"name": "Both", "match": ["synology"], "nodes": ["nas"], "images": ["synology/x"], "cpe": "synology:x"}]
        item = self.item(nodes=("nas", "hub1"), cve=CVE, vendor="Synology", product="DiskStation Manager (DSM)")
        item["software"] = ["Both"]
        versions = {"nas": {"kind": "synology_dsm", "version": "7.2.2-72806-9", "read_at": 5}}
        images = dict(self.images(self.container("synology/x:1.0.0"), node="nas"))
        client = patchd.NvdClient(self.sd, lambda url, timeout=30: (200, nvd_body()), self.clock.now, self.clock.sleep)
        items = [item]
        patchd.apply_verdicts(items, versions, client, images, software)
        v = items[0]["verdicts"]
        self.assertEqual(v["nas"], {"state": "patched", "version": "7.2.2-72806-9", "fixed": FIXED, "read_at": 5,
                                    "reason": "같은 갈래의 수정 버전 7.2.2-72806-1 이상"})
        self.assertNotIn("hub1", v)  # 그 노드에 컨테이너가 없다.

    def test_container_exception_does_not_remove_dsm_verdict(self):
        item = self.item(nodes=("nas", "hub1"), cve=CVE, vendor="Synology", product="Grafana")
        versions = {"nas": {"kind": "synology_dsm", "version": "7.2.2-72806-9", "read_at": 5}}
        client = patchd.NvdClient(self.sd, lambda url, timeout=30: (200, nvd_body()), self.clock.now, self.clock.sleep)
        boom = mock.patch.object(patchd, "container_node_verdicts", side_effect=RuntimeError("boom"))
        items = [item, self.item()]
        with boom, contextlib.redirect_stderr(io.StringIO()) as err:
            patchd.apply_verdicts(items, versions, client, self.images(self.container("grafana/grafana:13.0.2")), self.SOFTWARE)
        self.assertEqual(items[0]["verdicts"]["nas"]["state"], "patched")
        self.assertEqual(items[1]["verdicts"], {})  # 다음 항목도 계속 처리한다.
        self.assertIn("컨테이너 판정을 붙이지 못했습니다", err.getvalue())

    def test_other_item_survives_when_one_container_item_fails(self):
        real = patchd.container_node_verdicts
        calls = []

        def flaky(it, *a, **k):
            calls.append(it["cve"])
            if it["cve"] == "CVE-2025-0001":
                raise ValueError("bad")
            return real(it, *a, **k)
        items = [self.item(cve="CVE-2025-0001"), self.item()]
        with mock.patch.object(patchd, "container_node_verdicts", flaky), contextlib.redirect_stderr(io.StringIO()):
            patchd.apply_verdicts(items, {}, self.client(), self.images(self.container("grafana/grafana:13.0.2")), self.SOFTWARE)
        self.assertEqual(calls, ["CVE-2025-0001", GCVE])
        self.assertEqual((items[0]["verdicts"], items[1]["verdicts"]["hub1"]["state"]), ({}, "patched"))


class RefreshContainerVerdictTest(unittest.TestCase):
    SOFTWARE = ContainerVerdictTest.SOFTWARE

    def setUp(self):
        patchd.nvd_rate_reset()
        self.addCleanup(patchd.nvd_rate_reset)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.clock = Clock(1_800_000_000)
        self.urls = []
        self.write_kev([{"cve": GCVE, "vendor": "Grafana Labs", "product": "Grafana", "name": "x", "added": "2026-12-01",
                         "matched": True, "nodes": ["hub1"], "software": ["Grafana"], "verdicts": {}}])
        self.write_images("grafana/grafana-oss:13.0.2")

    def tearDown(self):
        self.td.cleanup()

    def write_kev(self, items, **extra):
        (self.sd / "kev.json").write_text(json.dumps(dict({"generated_at": 7, "catalog_version": "v", "days": 30, "items": items}, **extra)))

    def write_images(self, image):
        (self.sd / "images.json").write_text(json.dumps({"generated_at": 1, "nodes": {"hub1": {
            "scan_ok": True, "error": "", "scanned_at": 1700000100,
            "containers": [ContainerVerdictTest.container(image)]}}}))

    def http(self, hook=None):
        def get(url, timeout=30):
            self.urls.append(url)
            if hook:
                hook()
            return 200, grafana_body()
        return get

    def kev(self):
        return json.loads((self.sd / "kev.json").read_text())

    def refresh(self, hook=None):
        patchd.refresh_verdicts(self.sd, self.SOFTWARE, self.http(hook), self.clock.now, self.clock.sleep)

    def test_refresh_reads_images_json(self):
        self.refresh()
        v = self.kev()["items"][0]["verdicts"]["hub1"]
        self.assertEqual((v["state"], v["patched_by"], v["source"]), ("patched", "above_max", "container"))
        self.assertEqual(self.kev()["generated_at"], 7)
        self.write_images("grafana/grafana-oss:11.6.0")
        self.refresh()
        self.assertEqual(self.kev()["items"][0]["verdicts"]["hub1"]["state"], "vulnerable")
        self.assertEqual(len(self.urls), 1)  # 범위는 캐시를 쓴다.

    def test_refresh_without_software_adds_no_container_verdict(self):
        patchd.refresh_verdicts(self.sd, [], self.http(), self.clock.now, self.clock.sleep)
        self.assertEqual(self.kev()["items"][0]["verdicts"], {})
        self.assertEqual(self.urls, [])

    def test_refresh_rereads_kev_before_writing(self):
        def hook():  # NVD를 기다리는 동안 다른 쪽이 kev.json을 새로 썼다.
            self.write_kev([
                {"cve": "CVE-2026-0009", "vendor": "N", "product": "N", "matched": False, "nodes": [], "verdicts": {}},
                {"cve": GCVE, "vendor": "Grafana Labs", "product": "Grafana", "name": "changed", "matched": True,
                 "nodes": ["hub1"], "verdicts": {"old": {"state": "x"}}}], generated_at=99)
        self.refresh(hook)
        data = self.kev()
        self.assertEqual(data["generated_at"], 99)
        items = {i["cve"]: i for i in data["items"]}
        self.assertEqual(items[GCVE]["name"], "changed")
        self.assertEqual(list(items[GCVE]["verdicts"]), ["hub1"])  # verdicts만 바뀐다.
        self.assertEqual(items["CVE-2026-0009"]["verdicts"], {})

    def test_refresh_drops_cve_missing_after_reread(self):
        def hook():
            self.write_kev([{"cve": "CVE-2026-0009", "matched": False, "nodes": [], "verdicts": {}}])
        self.refresh(hook)
        self.assertEqual([i["cve"] for i in self.kev()["items"]], ["CVE-2026-0009"])

    def test_no_kev_file_is_a_noop(self):
        (self.sd / "kev.json").unlink()
        self.refresh()
        self.assertFalse((self.sd / "kev.json").exists())

    def test_cmd_kev_attaches_container_verdict(self):
        catalog = {"catalogVersion": "c", "vulnerabilities": [
            {"cveID": GCVE, "vendorProject": "Grafana Labs", "product": "Grafana", "dateAdded": "2027-01-10"}]}
        with contextlib.redirect_stdout(io.StringIO()):
            rc = patchd.cmd_kev(self.sd, None, {"software": self.SOFTWARE}, fetch=lambda: catalog,
                                now=lambda: self.clock.now(), nvd=self.http(), sleep=lambda s: None)
        self.assertEqual(rc, 0)
        item = self.kev()["items"][0]
        self.assertEqual(item["verdicts"]["hub1"]["state"], "patched")
        self.assertEqual(item["probes"][0]["cpe"], "grafana:grafana")

    def test_cmd_images_refreshes_verdicts_after_merge(self):
        pub = {"scan_ok": True, "error": "", "containers": [
            {k: ContainerVerdictTest.container("grafana/grafana-oss:11.6.0")[k] for k in
             ("name", "image", "image_id", "project", "service", "status", "caution", "note")}]}
        assets = {"ssh_nodes": [{"id": "hub1", "ssh": "u@h"}], "software": self.SOFTWARE}
        with mock.patch.object(patchd, "scan_images_node", return_value=(dict(pub), [])), contextlib.redirect_stdout(io.StringIO()):
            rc = patchd.cmd_images(self.sd, assets, None, lambda i, t: t, None, now=self.clock.now,
                                   nvd=self.http(), sleep=self.clock.sleep)
        self.assertEqual(rc, 0)
        self.assertEqual(self.kev()["items"][0]["verdicts"]["hub1"]["state"], "vulnerable")

    def test_cmd_images_survives_refresh_failure(self):
        pub = {"scan_ok": True, "error": "", "containers": []}
        assets = {"ssh_nodes": [{"id": "hub1", "ssh": "u@h"}], "software": self.SOFTWARE}
        with mock.patch.object(patchd, "scan_images_node", return_value=(pub, [])), \
                mock.patch.object(patchd, "refresh_verdicts", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            rc = patchd.cmd_images(self.sd, assets, None, lambda i, t: t, None, now=self.clock.now)
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads((self.sd / "images.json").read_text())["nodes"]), 1)
        self.assertIn("[verdict]", err.getvalue())

    def test_refresh_after_image_update_recalculates(self):
        self.write_images("grafana/grafana-oss:11.6.0")  # 갱신 뒤 조회 결과가 이미 파일에 있다.
        env = patchd.Env(nvd_http=self.http(), now=self.clock.now, sleep=self.clock.sleep)
        job = {"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"}
        with mock.patch.object(patchd, "rescan_images_node", return_value=None):
            patchd.refresh_after(env, self.sd, {"software": self.SOFTWARE, "ssh_nodes": []}, job, lambda s: None)
        self.assertEqual(self.kev()["items"][0]["verdicts"]["hub1"]["state"], "vulnerable")

    def test_refresh_after_survives_refresh_failure(self):
        env = patchd.Env(nvd_http=self.http(), now=self.clock.now, sleep=self.clock.sleep)
        job = {"action": "image_update", "target": "hub1", "project": "secdash", "service": "grafana"}
        with mock.patch.object(patchd, "rescan_images_node", return_value=None), \
                mock.patch.object(patchd, "refresh_verdicts", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            patchd.refresh_after(env, self.sd, {"software": self.SOFTWARE, "ssh_nodes": []}, job, lambda s: None)
        self.assertIn("[verdict]", err.getvalue())


if __name__ == "__main__":
    unittest.main()
