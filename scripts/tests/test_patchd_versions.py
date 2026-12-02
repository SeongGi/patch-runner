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
                                  after_change=lambda: patchd.refresh_verdicts(self.sd, self.http(), clock.now, clock.sleep))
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


if __name__ == "__main__":
    unittest.main()
