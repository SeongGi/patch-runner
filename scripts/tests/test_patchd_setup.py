"""patchd의 서버 연동 점검(setup)을 검증한다. ssh와 ssh-keygen은 모두 가짜 runner로 바꾸고 네트워크를 쓰지 않는다.

실행: python3 -I scripts/tests/test_patchd_setup.py
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

SSH = "deploy@203.0.113.10"
PUB = "ssh-ed25519 FAKEKEYFORTESTSabcdef0123 secdash-web1"
NOT_FOUND = lambda node_id, target: target  # noqa: E731  ~/.ssh/config에 별칭이 없다.
FOUND = lambda node_id, target: node_id  # noqa: E731  ~/.ssh/config에 별칭이 있다.
VERSION_OUT = 'majorversion="7"\nproductversion="7.2.2"\nbuildnumber="72806"\nsmallfixnumber="9"\n'
PERM_DENIED = "deploy@203.0.113.10: Permission denied (publickey).\n"

SETUP_DEFAULT = {
    "osrel": 'ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.5 LTS"', "arch": "x86_64", "user": "deploy",
    "sudo": "ok", "systemd_run": "yes", "pkg": "apt", "docker": "absent",
}


def setup_out(**over):
    sections = dict(SETUP_DEFAULT, **over)
    return "@@SETUP\n" + "".join("@@BEGIN %s\n%s\n" % (k, v) for k, v in sections.items()) + "@@END\n"


APT_SCAN = ("@@BEGIN kernel\n5.15.0-1\n@@BEGIN uptime\n2026-11-01 10:00:00\n@@BEGIN tz\n+0900\n@@BEGIN os\napt\n"
            "@@BEGIN upgradable\nListing...\n"
            + "".join("pkg%d/jammy-updates 1.0 amd64 [upgradable from: 0.9]\n" % i for i in range(12))
            + '@@BEGIN reboot\nno\n@@BEGIN auto_conf\nAPT::Periodic::Unattended-Upgrade "1";\n'
            "@@BEGIN uu_installed\ninstall ok installed\n@@END\n")
DNF_SCAN = ("@@BEGIN kernel\n5.15.0\n@@BEGIN uptime\n2026-11-01 10:00:00\n@@BEGIN tz\n+0000\n@@BEGIN os\ndnf\n"
            "@@BEGIN auto_timers\ndnf-automatic-install.timer enabled\n@@BEGIN needs_restarting\nrc=0\n"
            "@@BEGIN uptrack_uname\n@@MISSING\n@@BEGIN dnf_meta\nnow 1700000000\nrepo 1699990000 baseos\n"
            "@@BEGIN dnf_security\nopenssl.x86_64 3.0.7-1.el9 baseos\nglibc.x86_64 2.34-1.el9 baseos\n@@RC 100\n"
            "@@BEGIN dnf_all\nopenssl.x86_64 3.0.7-1.el9 baseos\nglibc.x86_64 2.34-1.el9 baseos\n"
            "vim.x86_64 9.0-1.el9 appstream\n@@RC 100\n@@END\n")
DNF_SCAN_NO_SEC = DNF_SCAN.split("@@BEGIN dnf_meta")[0] + "@@END\n"


class FakeRunner:
    """호출을 기록하고 점검 종류별로 정해 둔 결과를 돌려준다."""

    def __init__(self, setup=(0, setup_out(), ""), scan=(0, APT_SCAN, ""), keygen=(0, "", ""), probe=(0, VERSION_OUT, "")):
        self.setup, self.scan, self.keygen, self.probe = setup, scan, keygen, probe
        self.calls = []

    def __call__(self, argv, stdin, timeout, env):
        self.calls.append({"argv": argv, "stdin": stdin, "timeout": timeout, "env": env})
        if argv[0] == "ssh-keygen":
            return self.keygen
        if stdin == patchd.SETUP_SCRIPT:
            return self.setup(argv) if callable(self.setup) else self.setup
        if stdin == patchd.REMOTE_SCRIPT:
            return self.scan
        if stdin is None:
            return self.probe
        raise AssertionError("알 수 없는 호출")

    def ssh_calls(self):
        return [c for c in self.calls if c["argv"][0] == "ssh"]


def opts(**kw):
    base = {"id_": "web1", "ssh": SSH}
    base.update(kw)
    return patchd.validate_setup_input(**base)


def statuses(result):
    return {c["key"]: c["status"] for c in result["checks"]}


def args(**kw):
    base = dict(id="web1", ssh=SSH, key=None, port=None, title=None, kind="server", version_probe=None, json=False)
    base.update(kw)
    return Namespace(**base)


def run_cmd(namespace, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = patchd.cmd_setup(namespace, **kw)
    return rc, out.getvalue(), err.getvalue()


class TmpTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        self.home = os.path.join(self.root, "home")
        self.dir = os.path.join(self.home, ".ssh")  # --key는 ~/.ssh 안에 있어야 하므로 가짜 홈을 쓴다.
        os.makedirs(self.dir)
        patcher = mock.patch.object(patchd.Path, "home", return_value=Path(self.home))
        patcher.start()
        self.addCleanup(patcher.stop)
        # key_advice는 os.path.expanduser로 ~를 풀므로 환경 변수 HOME도 가짜 홈으로 바꾼다.
        env_patcher = mock.patch.dict(os.environ, {"HOME": self.home})
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        quiet = contextlib.redirect_stderr(io.StringIO())  # 알 수 없는 실패의 로그 줄이 테스트 출력을 채우지 않게 한다.
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.key = os.path.join(self.dir, "id_web1")
        Path(self.key).write_text("PRIVATE\n")

    def write_pub(self, line=PUB + "\n", key=None):
        Path((key or self.key) + ".pub").write_text(line)


class InputValidationTest(TmpTest):
    def bad(self, **kw):
        with self.assertRaises(patchd.SetupInputError):
            opts(**kw)

    def test_accepts_valid_input(self):
        o = opts(title="웹 서버", kind="cloud", port="2222", key=self.key)
        self.assertEqual((o["user"], o["host"], o["port"], o["kind"], o["title"]), ("deploy", "203.0.113.10", 2222, "cloud", "웹 서버"))
        self.assertEqual(o["key"], self.key)
        self.assertEqual(opts(ssh="ops@web-1.example.com")["host"], "web-1.example.com")
        self.assertEqual(opts()["title"], "web1")

    def test_rejects_option_like_and_shell_text_in_ssh(self):
        for ssh in ("-oProxyCommand=x@h", "-oProxyCommand=touch@h", "deploy@-h", "deploy@host name", "de ploy@h", "deploy@h;rm",
                    "deploy@$(id)", "deploy@h`id`", "deploy@h|x", "Deploy@h", "@h", "deploy@", "deploy", "deploy@h\n",
                    "deploy@a@b", "deploy@h:22", "deploy@[::1]",
                    # 첫 글자 규칙만 걸리는 입력이다. 나머지 글자는 모두 허용 범위라 첫 글자 검사가 빠지면 통과해 버린다.
                    "-oproxy@h", "-x@203.0.113.10", ".deploy@h", "1deploy@h"):
            with self.subTest(ssh=ssh):
                self.bad(ssh=ssh)

    def test_rejects_bad_ipv4_and_numeric_names(self):
        for host in ("999.1.1.1", "256.0.0.1", "127.1", "1.2.3", "1.2.3.4.5", "010.1.1.1", "example.123", "123"):
            with self.subTest(host=host):
                self.bad(ssh="deploy@" + host)
        self.assertEqual(opts(ssh="deploy@a.b.c")["host"], "a.b.c")

    def test_rejects_long_host(self):
        self.bad(ssh="deploy@" + ".".join(["a" * 60] * 5))
        self.bad(ssh="deploy@" + "a" * 64)

    def test_rejects_bad_id(self):
        for value in ("a" * 33, "-x", "X", "a b", "a;b", "a_b", "", "a\n"):
            with self.subTest(id=value):
                self.bad(id_=value)
        self.assertEqual(opts(id_="a" * 32)["id"], "a" * 32)

    def test_key_must_be_safe_existing_file(self):
        bad_path = os.path.join(self.dir, "key\nname")
        Path(bad_path).write_text("x")
        for value in (bad_path, os.path.join(self.dir, "no key"), os.path.join(self.dir, "missing"), self.dir, "", "$HOME/k",
                      os.path.join(self.dir, "k;x")):
            with self.subTest(key=value):
                self.bad(key=value)

    def test_key_becomes_absolute(self):
        rel = os.path.relpath(self.key)
        self.assertEqual(opts(key=rel)["key"], self.key)

    def test_key_must_live_under_ssh_dir(self):
        outside = os.path.join(self.root, "outside_key")
        Path(outside).write_text("x")
        self.bad(key=outside)
        link = os.path.join(self.dir, "linked")
        os.symlink(outside, link)
        self.bad(key=link)  # 링크를 따라간 실제 경로가 ~/.ssh 밖이다.
        self.bad(key=os.path.join(self.dir, "..", "outside_key"))
        inside_link = os.path.join(self.root, "dirlink")
        os.symlink(self.dir, inside_link)
        self.assertEqual(opts(key=os.path.join(inside_link, "id_web1"))["key"], os.path.join(inside_link, "id_web1"))

    def test_port_range(self):
        for value in ("0", "65536", "abc", "22;", "-1", "", "2 2", "999999"):
            with self.subTest(port=value):
                self.bad(port=value)
        self.assertEqual(opts(port="65535")["port"], 65535)
        self.assertEqual(opts(port=1)["port"], 1)

    def test_title_rules(self):
        for value in ('a"b', "a#b", "a\u2028b", "a\\b", "a\nb", "a\x1bb", "a\u202eb", "x" * 41,
                      "a<b", "a>b", "a'b", "a`b", "a$b", "$(id)"):
            with self.subTest(title=value):
                self.bad(title=value)
        self.assertEqual(opts(title="x" * 40)["title"], "x" * 40)

    def test_version_probe_rules(self):
        ok = opts(ssh="admin@198.51.100.10", version_probe="synology_dsm")
        self.assertEqual(ok["probe"], "synology_dsm")
        self.bad(ssh="admin@nas.local", version_probe="synology_dsm")
        self.bad(ssh="admin@198.51.100.10", version_probe="synology_dsm", key=self.key)
        self.assertEqual(opts(ssh="admin@198.51.100.10", version_probe="synology_dsm", port="2200")["port"], 2200)
        self.bad(ssh="admin@198.51.100.10", version_probe="synology_dsm", port="0")
        self.bad(ssh="admin@198.51.100.10", version_probe="other")
        self.bad(ssh="admin@999.51.100.10", version_probe="synology_dsm")

    def test_error_message_does_not_echo_input(self):
        try:
            opts(ssh="-oProxyCommand=touch@evil\x1b[31m")
        except patchd.SetupInputError as exc:
            self.assertNotIn("evil", str(exc))
            self.assertNotIn("\x1b", str(exc))

    def test_invalid_input_never_calls_runner_and_exits_2(self):
        def boom(*a):
            raise AssertionError("runner를 부르면 안 된다")
        for kw in ({"ssh": "-oProxyCommand=x@h"}, {"id": "A"}, {"port": "0"}, {"title": 'a"b'}, {"key": "/no/such/key"}):
            with self.subTest(kw=kw):
                rc, out, err = run_cmd(args(**kw), runner=boom, alias_of=boom, assets_loader=boom)
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertEqual(len(err.strip().splitlines()), 1)


class ClassifyTest(unittest.TestCase):
    def code(self, rc, err):
        return patchd.classify_ssh_error(rc, err)[0]

    def test_codes(self):
        cases = [
            (255, "Host key verification failed.\n", "hostkey"),
            (255, "@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n", "hostkey"),
            (255, "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.\n", "hostkey"),
            (255, PERM_DENIED, "key"),
            (255, "Received disconnect from 1.2.3.4 port 22:2: Too many authentication failures\n", "key"),
            (255, "ssh: Could not resolve hostname nope: nodename nor servname provided\n", "dns"),
            (255, "ssh: connect to host 1.2.3.4 port 22: Connection refused\n", "refused"),
            (255, "ssh: connect to host 1.2.3.4 port 22: Connection timed out\n", "timeout"),
            (255, "ssh: connect to host 1.2.3.4 port 22: Operation timed out\n", "timeout"),
            (255, "ssh: connect to host 1.2.3.4 port 22: No route to host\n", "timeout"),
            (255, "ssh: connect to host 1.2.3.4 port 22: Network is unreachable\n", "timeout"),
            (255, "ssh: something new\n", "unknown"),
            (255, "", "unknown"),
        ]
        for rc, err, code in cases:
            with self.subTest(err=err):
                self.assertEqual(self.code(rc, err), code)

    def test_timeout_from_runner(self):
        self.assertEqual(patchd.classify_ssh_error(None, "timeout")[0], "timeout")
        self.assertEqual(patchd.classify_ssh_error(None, "spawn")[0], "unknown")

    def test_only_exit_255_is_classified(self):
        for rc in (1, 2, 127, 0):
            self.assertEqual(self.code(rc, PERM_DENIED), "unknown")
            self.assertEqual(self.code(rc, "ssh: Could not resolve hostname x\n"), "unknown")

    def test_banner_and_remote_stderr_are_ignored(self):
        banner = "Welcome. A line such as Host key verification failed in a banner means nothing.\nssh: Could not resolve hostname x\n"
        self.assertEqual(self.code(255, banner), "dns")
        mixed = "Authorized users only. Host key verification failed is shown to test you.\n" + PERM_DENIED
        self.assertEqual(self.code(255, mixed), "key")
        self.assertEqual(self.code(255, "bash: Connection refused by banner\n"), "unknown")

    def test_unknown_message_is_fixed_text_without_remote_stderr(self):
        err = "first\n" + "SECRET\x1b[31m\u202e" + "y" * 400 + "\n"
        for rc in (1, 255):
            msg = patchd.classify_ssh_error(rc, err)[1]
            self.assertEqual(msg, "알 수 없는 SSH 오류입니다(종료 코드 %d). ssh -v로 직접 접속해 원인을 확인하세요." % rc)
            self.assertNotIn("SECRET", msg)

    def test_marker_in_stdout_means_remote_failure_not_ssh_failure(self):
        for rc in (1, 255):
            for err in (PERM_DENIED, "Host key verification failed.\n", "ssh: Could not resolve hostname x\n"):
                with self.subTest(rc=rc, err=err):
                    code, msg = patchd.classify_setup_failure(rc, "@@SETUP\npartial\n", err)
                    self.assertEqual(code, "remote")
                    self.assertNotIn("Permission", msg)
        self.assertEqual(patchd.classify_setup_failure(255, "partial\n", PERM_DENIED)[0], "key")
        self.assertEqual(patchd.classify_setup_failure(255, "", PERM_DENIED)[0], "key")
        self.assertEqual(patchd.classify_setup_failure(None, "@@SETUP\n", "timeout")[0], "timeout")


class ParseSetupOutputTest(unittest.TestCase):
    def test_parses_normal_output(self):
        p = patchd.parse_setup_output(setup_out(docker="ok 3"))
        self.assertEqual((p["os_id"], p["os_version"], p["pretty"], p["arch"], p["user"]),
                         ("ubuntu", "22.04", "Ubuntu 22.04.5 LTS", "x86_64", "deploy"))
        self.assertEqual((p["sudo"], p["systemd_run"], p["pkg"], p["docker"], p["containers"]), ("ok", "yes", "apt", "ok", 3))

    def test_osrelease_values_are_sanitized(self):
        osrel = 'ID="ub\x1b[31muntu"\nVERSION_ID=\'22.04\u202e\'\nPRETTY_NAME="%s"' % ("A" * 100)
        p = patchd.parse_setup_output(setup_out(osrel=osrel))
        self.assertEqual(p["os_id"], "ub31muntu")
        self.assertEqual(p["os_version"], "22.04")
        self.assertEqual(p["pretty"], "A" * 40)
        for v in (p["os_id"], p["os_version"], p["pretty"]):
            self.assertTrue(all(ch.isprintable() for ch in v))
        q = patchd.parse_setup_output(setup_out(osrel='PRETTY_NAME="a\u202eb\nc"d#e$(x)"'))
        self.assertNotIn("\u202e", q["pretty"])
        self.assertNotIn("$", q["pretty"])
        self.assertNotIn("#", q["pretty"])

    def test_unexpected_values_become_unknown(self):
        p = patchd.parse_setup_output(setup_out(sudo="rm -rf /", systemd_run="maybe", pkg="zypper", docker="ok x", user="bad user!"))
        self.assertEqual((p["sudo"], p["systemd_run"], p["pkg"], p["docker"], p["user"]), ("unknown", "unknown", "unknown", "unknown", ""))

    def test_missing_user_section_is_not_present(self):
        self.assertFalse(patchd.parse_setup_output("hello\n")["present"])


class ServerRunTest(TmpTest):
    def run_setup(self, runner=None, alias_of=NOT_FOUND, assets=None, environ=None, **kw):
        runner = runner or FakeRunner()
        o = opts(**kw)
        r = patchd.run_setup(o, runner, alias_of, (lambda: assets if assets is not None else {"nodes": []}),
                             environ if environ is not None else {"PATH": "/usr/bin"})
        return r, runner

    def test_all_pass_ubuntu(self):
        r, runner = self.run_setup()
        self.assertTrue(r["ok"])
        self.assertEqual([c["key"] for c in r["checks"]],
                         ["connect", "user", "key_passphrase", "sudo", "systemd_run", "pkg", "docker", "scan", "alias"])
        self.assertEqual(statuses(r), {"connect": "pass", "user": "pass", "key_passphrase": "na", "sudo": "pass",
                                       "systemd_run": "pass", "pkg": "pass", "docker": "na", "scan": "pass", "alias": "pass"})
        detail = {c["key"]: c["detail"] for c in r["checks"]}
        self.assertEqual(detail["pkg"], "apt (Ubuntu 22.04.5 LTS, x86_64)")
        self.assertEqual(detail["scan"], "보안 0, 일반 12, 자동 업데이트 켜짐, 재부팅 필요 없음")
        self.assertEqual(r["facts"]["pending_other"], 12)
        self.assertEqual(r["facts"]["pretty"], "Ubuntu 22.04.5 LTS")
        self.assertIsNone(r["error"])
        self.assertEqual(r["snippets"]["assets"], "\n".join([
            "  - id: web1", '    title: "web1"', '    subtitle: "Ubuntu 22.04.5 LTS"', "    kind: server",
            "    address: 203.0.113.10", "    ssh: deploy@203.0.113.10"]))
        self.assertIsNone(r["snippets"]["ssh_config"])
        self.assertEqual([c["argv"][0] for c in runner.calls], ["ssh", "ssh"])

    def test_all_pass_oracle_dnf(self):
        osrel = 'ID="ol"\nVERSION_ID="9.4"\nPRETTY_NAME="Oracle Linux Server 9.4"'
        runner = FakeRunner(setup=(0, setup_out(osrel=osrel, arch="aarch64", pkg="dnf", docker="ok 2"), ""), scan=(0, DNF_SCAN, ""))
        r, _ = self.run_setup(runner, title="ARM 서버", kind="cloud")
        self.assertTrue(r["ok"])
        detail = {c["key"]: c["detail"] for c in r["checks"]}
        self.assertEqual(detail["pkg"], "dnf (Oracle Linux Server 9.4, aarch64)")
        self.assertEqual(detail["docker"], "컨테이너 2개")
        self.assertEqual(detail["scan"], "보안 2, 일반 1, 자동 업데이트 켜짐, 재부팅 필요 없음")
        self.assertIn('    title: "ARM 서버"', r["snippets"]["assets"])
        self.assertIn("    kind: cloud", r["snippets"]["assets"])

    def test_unknown_security_count_shows_unknown_text(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(pkg="dnf"), ""), scan=(0, DNF_SCAN_NO_SEC, "")))
        scan = [c for c in r["checks"] if c["key"] == "scan"][0]
        self.assertEqual(scan["status"], "pass")
        self.assertTrue(scan["detail"].startswith("보안 알 수 없음, 일반 알 수 없음"))
        self.assertIsNone(r["facts"]["pending_security"])

    def test_timeouts_match_patchd(self):
        _, runner = self.run_setup()
        by_stdin = {c["stdin"]: c["timeout"] for c in runner.ssh_calls()}
        self.assertEqual(by_stdin[patchd.SETUP_SCRIPT], 60)
        self.assertEqual(by_stdin[patchd.REMOTE_SCRIPT], patchd.SCAN_TIMEOUT)

    def test_scan_uses_remote_script_unchanged_with_same_argv(self):
        _, runner = self.run_setup()
        first, second = runner.ssh_calls()
        self.assertEqual(first["argv"], second["argv"])
        self.assertEqual(second["stdin"], patchd.REMOTE_SCRIPT)

    def test_environment_has_no_agent_variables(self):
        environ = {"PATH": "/usr/bin", "SSH_AUTH_SOCK": "/tmp/agent", "SSH_AGENT_PID": "42", "HOME": "/h"}
        runner = FakeRunner()
        self.run_setup(runner, environ=environ, key=self.key)
        self.assertGreaterEqual(len(runner.calls), 3)
        for c in runner.calls:
            self.assertNotIn("SSH_AUTH_SOCK", c["env"])
            self.assertNotIn("SSH_AGENT_PID", c["env"])
            self.assertEqual(c["env"]["PATH"], "/usr/bin")
        self.assertIn("SSH_AUTH_SOCK", environ)  # 호출자의 환경은 그대로다.

    def test_environment_default_comes_from_os_environ(self):
        runner = FakeRunner()
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/agent"}):
            patchd.run_setup(opts(), runner, NOT_FOUND, lambda: {"nodes": []})
        self.assertTrue(runner.calls)
        for c in runner.calls:
            self.assertNotIn("SSH_AUTH_SOCK", c["env"])

    def test_remote_commands_are_fixed_and_user_input_only_in_allowed_slots(self):
        fixed = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]
        r, runner = self.run_setup()
        for c in runner.ssh_calls():
            self.assertEqual(c["argv"], fixed + [SSH, "sh -s"])
            self.assertIn(c["stdin"], (patchd.SETUP_SCRIPT, patchd.REMOTE_SCRIPT))
        r, runner = self.run_setup(FakeRunner(), alias_of=FOUND)
        for c in runner.ssh_calls():
            self.assertEqual(c["argv"], fixed + ["web1", "sh -s"])
        # 직접 붙는 호출은 키와 포트를 쓰고 별칭 점검 호출만 별칭으로 붙는다.
        r, runner = self.run_setup(FakeRunner(), alias_of=FOUND, key=self.key, port="2222")
        direct = fixed + ["-o", "IdentitiesOnly=yes", "-i", self.key, "-p", "2222", SSH, "sh -s"]
        self.assertEqual([c["argv"] for c in runner.ssh_calls()], [direct, direct, fixed + ["web1", "sh -s"]])
        r, runner = self.run_setup(FakeRunner(), key=self.key, port="2222")
        for c in runner.ssh_calls():
            self.assertEqual(c["argv"], direct)
            self.assertEqual(c["argv"][-1], "sh -s")
        r, runner = self.run_setup(FakeRunner(), port="2222")
        for c in runner.ssh_calls():
            self.assertNotIn("-i", c["argv"])
            self.assertEqual(c["argv"][-3:], ["2222", SSH, "sh -s"])

    def test_title_and_other_input_never_reach_remote(self):
        _, runner = self.run_setup(title="내 서버", id_="web9")
        for c in runner.calls:
            joined = " ".join(c["argv"]) + (c["stdin"] or "")
            self.assertNotIn("내 서버", joined)
            self.assertNotIn("web9", joined)

    def test_setup_script_is_valid_shell_and_read_only(self):
        proc = subprocess.run(["/bin/sh", "-n"], input=patchd.SETUP_SCRIPT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for word in ("/tmp", "rm ", "tee ", "install ", "apt-get update", "> /"):
            self.assertNotIn(word, patchd.SETUP_SCRIPT)
        self.assertTrue(patchd.SETUP_SCRIPT.rstrip().endswith('echo "@@END"'))

    def test_remote_script_is_untouched_by_setup(self):
        self.assertIn('echo "@@BEGIN uu_log"', patchd.REMOTE_SCRIPT)
        self.assertNotIn("docker", patchd.REMOTE_SCRIPT)
        self.assertNotIn("osrel", patchd.REMOTE_SCRIPT)

    # ---- 접속 실패

    def fail_connect(self, rc, err, **kw):
        runner = FakeRunner(setup=(rc, "", err))
        r, runner = self.run_setup(runner, **kw)
        self.assertFalse(r["ok"])
        self.assertEqual(r["checks"][0]["status"], "fail")
        for c in r["checks"][1:]:
            if c["key"] != "key_passphrase":
                self.assertEqual(c["status"], "skip", c["key"])
        self.assertEqual(len(runner.ssh_calls()), 1)
        return r

    def advice_text(self, r):
        return "\n".join(l for a in r["advice"] for l in a["lines"])

    def test_key_failure_with_key_and_pub(self):
        self.write_pub()
        r = self.fail_connect(255, PERM_DENIED, key=self.key)
        self.assertEqual(r["error"]["code"], "key")
        self.assertEqual(r["snippets"]["ssh_copy_id"], "ssh-copy-id -i %s.pub %s" % (self.key, SSH))
        self.assertEqual(r["snippets"]["authorized_key"], PUB)
        self.assertIsNone(r["snippets"]["keygen"])
        self.assertIn("Host web1", r["snippets"]["ssh_config"])

    def test_key_failure_with_port_puts_port_in_ssh_copy_id(self):
        self.write_pub()
        r = self.fail_connect(255, PERM_DENIED, key=self.key, port="2222")
        self.assertEqual(r["snippets"]["ssh_copy_id"], "ssh-copy-id -i %s.pub -p 2222 %s" % (self.key, SSH))

    def test_key_failure_with_odd_pub_file(self):
        self.write_pub("ssh-ed25519 FAKE\u202e\x1bBBB secdash\u202e-x\n")
        r = self.fail_connect(255, PERM_DENIED, key=self.key)
        self.assertEqual(r["snippets"]["authorized_key"], "ssh-ed25519 FAKEBBB secdash-x")
        self.write_pub("not a public key\n")
        r = self.fail_connect(255, PERM_DENIED, key=self.key)
        self.assertIsNone(r["snippets"]["authorized_key"])
        self.assertIn(".pub", self.advice_text(r))

    def test_key_failure_with_key_but_no_pub_file(self):
        r = self.fail_connect(255, PERM_DENIED, key=self.key)
        self.assertIsNone(r["snippets"]["ssh_copy_id"])
        self.assertIsNone(r["snippets"]["authorized_key"])
        self.assertIn("ssh-keygen -y -f", self.advice_text(r))

    def test_key_failure_without_key_explains_keygen(self):
        r = self.fail_connect(255, PERM_DENIED)
        self.assertEqual(r["snippets"]["keygen"], 'ssh-keygen -t ed25519 -f ~/.ssh/patchd_web1 -N "" -C patchd-web1')
        self.assertIsNone(r["snippets"]["ssh_copy_id"])
        self.assertIsNone(r["snippets"]["authorized_key"])
        self.assertIn("--key ~/.ssh/patchd_web1", self.advice_text(r))

    def test_key_failure_without_key_when_default_key_exists(self):
        Path(self.dir, "patchd_web1").write_text("PRIVATE\n")
        r = self.fail_connect(255, PERM_DENIED)
        self.assertIsNone(r["snippets"]["keygen"])
        text = self.advice_text(r)
        self.assertIn("~/.ssh/patchd_web1 키가 이미 있습니다. --key ~/.ssh/patchd_web1 옵션을 붙여 같은 명령을 다시 실행하세요.", text)
        self.assertNotIn("ssh-keygen", text)

    def test_hostkey_advice_default_port(self):
        r = self.fail_connect(255, "Host key verification failed.\n")
        text = self.advice_text(r)
        self.assertEqual(r["error"]["code"], "hostkey")
        self.assertIn("ssh-keyscan -t ed25519 203.0.113.10 | ssh-keygen -lf -", text)
        self.assertIn("  ssh deploy@203.0.113.10", text)
        self.assertIn("ssh-keygen -R 203.0.113.10", text)
        self.assertIn("  ssh-keyscan -t ed25519 203.0.113.10 >> ~/.ssh/known_hosts", text)
        self.assertNotIn("-p ", text)

    def test_hostkey_advice_custom_port_and_key(self):
        r = self.fail_connect(255, "Host key verification failed.\n", port="2222", key=self.key)
        text = self.advice_text(r)
        self.assertIn("ssh-keyscan -p 2222 -t ed25519 203.0.113.10", text)
        self.assertIn("  ssh-keyscan -p 2222 -t ed25519 203.0.113.10 >> ~/.ssh/known_hosts", text)
        self.assertIn("ssh -p 2222 -i %s deploy@203.0.113.10" % self.key, text)
        self.assertIn("ssh-keygen -R '[203.0.113.10]:2222'", text)

    def test_dns_refused_timeout_unknown(self):
        cases = [(255, "ssh: Could not resolve hostname nope.example\n", "dns", "주소"),
                 (255, "ssh: connect to host 203.0.113.10 port 22: Connection refused\n", "refused", "SSH 서비스"),
                 (None, "timeout", "timeout", "방화벽"),
                 (255, "ssh: connect to host 203.0.113.10 port 22: Connection timed out\n", "timeout", "방화벽"),
                 (1, "bash: boom\n", "unknown", "직접 실행")]
        for rc, err, code, word in cases:
            with self.subTest(code=code, rc=rc):
                r = self.fail_connect(rc, err)
                self.assertEqual(r["error"]["code"], code)
                self.assertIn(word, self.advice_text(r))
                self.assertIsNone(r["snippets"]["assets"])

    def test_unknown_when_exit_code_is_not_255(self):
        r = self.fail_connect(1, PERM_DENIED)
        self.assertEqual(r["error"]["code"], "unknown")

    def test_banner_with_host_key_text_still_classified_key(self):
        err = "Notice: Host key verification failed happens when a key changes.\n" + PERM_DENIED
        r = self.fail_connect(255, err)
        self.assertEqual(r["error"]["code"], "key")

    def test_garbage_output_is_connect_failure(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, "welcome\n", "")))
        self.assertEqual(statuses(r)["connect"], "fail")
        self.assertEqual(r["error"]["code"], "unknown")
        self.assertEqual(statuses(r)["scan"], "skip")

    def test_passphrase_key_fails_without_connecting(self):
        runner = FakeRunner(keygen=(1, "", "incorrect passphrase supplied"))
        r, runner = self.run_setup(runner, key=self.key)
        self.assertEqual(statuses(r)["key_passphrase"], "fail")
        self.assertEqual(statuses(r)["connect"], "skip")
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"]["code"], "key_passphrase")
        self.assertIn("cron", r["error"]["message"])
        self.assertEqual([c["argv"][0] for c in runner.calls], ["ssh-keygen"])
        self.assertEqual(runner.calls[0]["argv"], ["ssh-keygen", "-y", "-P", "", "-f", self.key])
        self.assertIn("cron", self.advice_text(r))

    def test_passing_key_checks_passphrase_first(self):
        r, runner = self.run_setup(FakeRunner(), key=self.key)
        self.assertEqual(runner.calls[0]["argv"][0], "ssh-keygen")
        self.assertEqual(statuses(r)["key_passphrase"], "pass")
        self.assertIn("Host web1", r["snippets"]["ssh_config"])
        self.assertIn("  IdentityFile %s" % self.key, r["snippets"]["ssh_config"])
        self.assertNotIn("Port", r["snippets"]["ssh_config"])

    # ---- 점검 항목

    def test_user_mismatch_fails(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(user="ubuntu"), "")))
        self.assertEqual(statuses(r)["user"], "fail")
        detail = [c for c in r["checks"] if c["key"] == "user"][0]["detail"]
        self.assertIn("ubuntu", detail)
        self.assertIn("deploy", detail)
        self.assertFalse(r["ok"])

    def test_sudo_modes(self):
        user_line = "deploy ALL=(root) NOPASSWD: ALL"
        install = ("""t=$(mktemp) && echo '%s' > "$t" && sudo visudo -cf "$t" && sudo install -m 440 -o root -g root "$t" """
                   """/etc/sudoers.d/secdash-patch; rm -f "$t\"""" % user_line)
        for mode in ("password", "notsudoer", "other"):
            with self.subTest(mode=mode):
                r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(sudo=mode), "")))
                self.assertEqual(statuses(r)["sudo"], "fail")
                self.assertEqual(r["snippets"]["sudoers"], user_line)
                self.assertEqual(r["snippets"]["sudoers_install"], install)
                self.assertIn("root", self.advice_text(r))
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(sudo="tty"), "")))
        self.assertEqual(r["snippets"]["sudoers"], user_line + "\nDefaults:deploy !requiretty")
        self.assertIn("""printf '%s\\n' 'deploy ALL=(root) NOPASSWD: ALL' 'Defaults:deploy !requiretty' > "$t" && sudo visudo -cf "$t" """
                      "&& sudo install -m 440", r["snippets"]["sudoers_install"])
        self.assertIn("requiretty", self.advice_text(r))
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(sudo="missing"), "")))
        cmd = r["snippets"]["sudoers_install"]
        self.assertTrue(cmd.startswith("su -c 'apt-get install -y sudo && t=$(mktemp) && "))
        self.assertIn("""> "$t" && visudo -cf "$t" && install -m 440 -o root -g root "$t" /etc/sudoers.d/secdash-patch; rm -f "$t"'""", cmd)
        self.assertIn("su", self.advice_text(r))
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(sudo="missing", pkg="dnf"), "")))
        self.assertIn("dnf install -y sudo", r["snippets"]["sudoers_install"])

    def test_sudo_modes_give_distinct_details(self):
        details = set()
        for mode in ("missing", "password", "tty", "notsudoer", "other"):
            r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(sudo=mode), "")))
            details.add([c for c in r["checks"] if c["key"] == "sudo"][0]["detail"])
        self.assertEqual(len(details), 5)

    def test_sudo_failure_marks_docker_and_scan_failures(self):
        runner = FakeRunner(setup=(0, setup_out(sudo="password", docker="denied"), ""), scan=(255, "", "ssh: x\n"))
        r, _ = self.run_setup(runner)
        detail = {c["key"]: c["detail"] for c in r["checks"]}
        self.assertIn("sudo부터 고쳐야 합니다", detail["docker"])
        self.assertIn("sudo부터 고쳐야 합니다", detail["scan"])
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(docker="denied"), "")))
        self.assertNotIn("sudo부터", [c for c in r["checks"] if c["key"] == "docker"][0]["detail"])

    def test_systemd_run_and_pkg_failures(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(systemd_run="no", pkg="none"), "")))
        self.assertEqual(statuses(r)["systemd_run"], "fail")
        self.assertEqual(statuses(r)["pkg"], "fail")

    def test_systemd_run_failure_has_advice(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(systemd_run="no"), "")))
        adv = {a["check"]: a["lines"] for a in r["advice"]}
        self.assertIn("systemd_run", adv)
        self.assertIn("systemd가 도는 리눅스 서버가 필요합니다", adv["systemd_run"][0])
        self.assertIn("systemctl --version", adv["systemd_run"][1])
        self.assertNotIn("pkg", adv)

    def test_pkg_none_has_advice(self):
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(pkg="none"), "")))
        adv = {a["check"]: a["lines"] for a in r["advice"]}
        self.assertEqual(adv["pkg"], ["patchd는 apt(Debian, Ubuntu)와 dnf(RHEL, Oracle Linux 계열) 서버만 지원합니다."])
        self.assertNotIn("systemd_run", adv)

    def test_passing_checks_have_no_systemd_or_pkg_advice(self):
        r, _ = self.run_setup()
        self.assertEqual([a["check"] for a in r["advice"]], [])

    def test_docker_states(self):
        cases = {"absent": ("na", "없음"), "ok 0": ("pass", "컨테이너 0개"), "ok 7": ("pass", "컨테이너 7개"),
                 "denied": ("fail", "sudo -n docker"), "down": ("fail", "데몬")}
        for value, (status, word) in cases.items():
            with self.subTest(docker=value):
                r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(docker=value), "")))
                check = [c for c in r["checks"] if c["key"] == "docker"][0]
                self.assertEqual(check["status"], status)
                self.assertIn(word, check["detail"])
                self.assertEqual(r["ok"], status != "fail")
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(docker="down"), "")))
        self.assertEqual(r["facts"]["docker"], "down")
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(docker="ok 7"), "")))
        self.assertEqual((r["facts"]["docker"], r["facts"]["containers"]), ("ok", 7))

    def test_scan_failures(self):
        for scan in ((255, "", "ssh: connect to host x port 22: Connection timed out\n"), (None, "", "timeout"),
                     (0, "@@BEGIN os\nunknown\n@@END\n", ""), (0, "garbage", "")):
            with self.subTest(scan=scan):
                r, _ = self.run_setup(FakeRunner(scan=scan))
                self.assertEqual(statuses(r)["scan"], "fail")
                self.assertFalse(r["ok"])
                self.assertEqual(statuses(r)["alias"], "pass")

    def test_sanitized_remote_text_never_reaches_output(self):
        osrel = 'PRETTY_NAME="Evil\x1b[2J\u202eOS %s"\nID=x\nVERSION_ID=1' % ("Z" * 100)
        r, _ = self.run_setup(FakeRunner(setup=(0, setup_out(osrel=osrel, arch="x86\x1b_64\u202e"), "")))
        text = patchd.render_setup(r) + json.dumps(r, ensure_ascii=False)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)
        self.assertLessEqual(len(r["facts"]["pretty"]), 40)

    # ---- 별칭과 기존 노드

    def test_alias_required_when_key_or_port_given(self):
        for kw in ({"key": self.key}, {"port": "2222"}):
            with self.subTest(kw=kw):
                r, _ = self.run_setup(FakeRunner(), alias_of=NOT_FOUND, **kw)
                self.assertEqual(statuses(r)["alias"], "fail")
                self.assertFalse(r["ok"])
                self.assertIn("--key와 --port 없이", self.advice_text(r))
                self.assertIn("Host web1", r["snippets"]["ssh_config"])

    def test_alias_found_passes_and_is_recorded(self):
        r, runner = self.run_setup(FakeRunner(), alias_of=FOUND, key=self.key)
        self.assertEqual(statuses(r)["alias"], "pass")
        self.assertEqual(r["facts"]["alias"], "web1")
        self.assertTrue(r["ok"])
        # 직접 접속(점검과 조회)에 더해 별칭으로도 SETUP_SCRIPT를 한 번 더 보낸다.
        calls = runner.ssh_calls()
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[-1]["stdin"], patchd.SETUP_SCRIPT)
        self.assertEqual(calls[-1]["argv"][-2:], ["web1", "sh -s"])
        self.assertNotIn("-i", calls[-1]["argv"])
        self.assertNotIn("-p", calls[-1]["argv"])
        self.assertEqual(calls[0]["argv"][-2:], [SSH, "sh -s"])

    def test_alias_without_key_or_port_makes_no_extra_call(self):
        r, runner = self.run_setup(FakeRunner(), alias_of=FOUND)
        self.assertEqual(len(runner.ssh_calls()), 2)
        self.assertEqual(statuses(r)["alias"], "pass")

    def test_alias_that_connects_as_other_user_fails(self):
        def setup(argv):
            return (0, setup_out(user="ubuntu" if argv[-2] == "web1" else "deploy"), "")
        r, _ = self.run_setup(FakeRunner(setup=setup), alias_of=FOUND, key=self.key)
        self.assertEqual(statuses(r)["alias"], "fail")
        detail = [c for c in r["checks"] if c["key"] == "alias"][0]["detail"]
        self.assertIn("ubuntu", detail)
        self.assertIn("deploy", detail)
        self.assertFalse(r["ok"])
        self.assertIn("IdentityFile과 Port와 User", self.advice_text(r))

    def test_alias_that_cannot_connect_fails(self):
        def setup(argv):
            if argv[-2] == "web1":
                return (255, "", PERM_DENIED)
            return (0, setup_out(), "")
        r, _ = self.run_setup(FakeRunner(setup=setup), alias_of=FOUND, key=self.key)
        self.assertEqual(statuses(r)["alias"], "fail")
        self.assertEqual(statuses(r)["connect"], "pass")
        self.assertIn("공개 키 인증이 거절됐습니다", [c for c in r["checks"] if c["key"] == "alias"][0]["detail"])
        self.assertFalse(r["ok"])

    def test_alias_garbage_output_fails(self):
        r, _ = self.run_setup(FakeRunner(setup=lambda argv: (0, "hi\n", "") if argv[-2] == "web1" else (0, setup_out(), "")),
                              alias_of=FOUND, port="2222")
        self.assertEqual(statuses(r)["alias"], "fail")

    def test_setup_argv_blocks_banner_with_log_level(self):
        _, runner = self.run_setup(key=self.key)
        for c in runner.ssh_calls():
            self.assertIn("LogLevel=ERROR", c["argv"])
            self.assertEqual(c["argv"][c["argv"].index("LogLevel=ERROR") - 1], "-o")

    def test_script_failure_after_marker_is_remote_not_key(self):
        r = self.fail_connect(255, PERM_DENIED)
        self.assertEqual(r["error"]["code"], "key")
        runner = FakeRunner(setup=(255, "@@SETUP\n", PERM_DENIED))
        r, _ = self.run_setup(runner)
        self.assertEqual(r["error"]["code"], "remote")
        self.assertEqual(statuses(r)["connect"], "fail")
        self.assertIsNone(r["snippets"]["keygen"])
        self.assertIsNone(r["snippets"]["ssh_copy_id"])

    def test_missing_marker_in_success_output_is_not_accepted(self):
        out = setup_out().replace("@@SETUP\n", "")
        r, _ = self.run_setup(FakeRunner(setup=(0, out, "")))
        self.assertEqual(statuses(r)["connect"], "fail")

    def test_unknown_failure_logs_stderr_tail_to_stderr_only(self):
        err_text = "line1\nSECRET\x1b[31m tail\n"
        runner = FakeRunner(setup=(1, "", err_text))
        rc, out, err = run_cmd(args(json=True), runner=runner, alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []}, environ={})
        self.assertEqual(rc, 1)
        data = json.loads(out)  # stdout은 JSON만 있다.
        self.assertNotIn("SECRET", out)
        self.assertEqual(data["error"]["code"], "unknown")
        self.assertIn("ssh -v로 직접 접속해 원인을 확인하세요", data["error"]["message"])
        self.assertIn("SECRET[31m tail", err)  # 제어 문자는 지우고 로그에만 남는다.
        self.assertNotIn("\x1b", err)
        rc, out, err = run_cmd(args(), runner=runner, alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []}, environ={})
        self.assertNotIn("SECRET", out)

    def test_missing_alias_without_key_passes(self):
        r, _ = self.run_setup(FakeRunner(), alias_of=NOT_FOUND)
        self.assertEqual(statuses(r)["alias"], "pass")
        self.assertIsNone(r["facts"]["alias"])
        self.assertTrue(r["ok"])

    def test_alias_is_skipped_when_connect_fails(self):
        r = self.fail_connect(255, PERM_DENIED, key=self.key)
        self.assertEqual(statuses(r)["alias"], "skip")

    def test_existing_node_comparison(self):
        same = {"nodes": [{"id": "web1", "ssh": SSH}]}
        diff = {"nodes": [{"id": "web1", "ssh": "deploy@203.0.113.11"}]}
        other = {"nodes": [{"id": "web2", "ssh": SSH}]}
        bare = {"nodes": [{"id": "web1"}]}
        self.assertEqual(self.run_setup(assets=same)[0]["existing"], "이미 있음(같음)")
        self.assertEqual(self.run_setup(assets=diff)[0]["existing"], "이미 있음(ssh 값이 다름: deploy@203.0.113.11)")
        self.assertIsNone(self.run_setup(assets=other)[0]["existing"])
        self.assertIn("ssh 줄이 없음", self.run_setup(assets=bare)[0]["existing"])
        text = patchd.render_setup(self.run_setup(assets=diff)[0])
        self.assertIn("이미 있음(ssh 값이 다름: deploy@203.0.113.11)", text)

    def test_unreadable_assets_do_not_stop_the_check(self):
        def broken():
            raise OSError("no file")
        r = patchd.run_setup(opts(), FakeRunner(), NOT_FOUND, broken, {})
        self.assertTrue(r["ok"])
        self.assertIsNone(r["existing"])

    def test_setup_does_not_write_files(self):
        before = sorted(os.listdir(self.dir))
        self.run_setup(FakeRunner(), key=self.key)
        self.assertEqual(sorted(os.listdir(self.dir)), before)


class VersionProbeTest(TmpTest):
    def setUp(self):
        super().setUp()
        self.nas = os.path.join(self.dir, "secdash_nas_version")
        Path(self.nas).write_text("PRIVATE\n")
        self.ssh = "admin@198.51.100.10"

    def run_probe(self, runner=None, environ=None, nas=None, assets=None):
        o = opts(id_="nas", ssh=self.ssh, version_probe="synology_dsm")
        runner = runner or FakeRunner()
        r = patchd.run_setup(o, runner, NOT_FOUND, lambda: assets or {"nodes": []}, environ if environ is not None else {},
                             nas or self.nas)
        return r, runner

    def test_success(self):
        r, runner = self.run_probe()
        self.assertEqual(r["mode"], "version_probe")
        self.assertEqual([c["key"] for c in r["checks"]], ["key_file", "connect", "version"])
        self.assertEqual(statuses(r), {"key_file": "pass", "connect": "pass", "version": "pass"})
        self.assertTrue(r["ok"])
        self.assertEqual(r["facts"]["version"], "7.2.2-72806-9")
        self.assertEqual(r["facts"]["nas_key"], self.nas)
        expected = patchd.version_probe_argv(self.ssh, self.nas)
        expected[1:1] = ["-o", "LogLevel=ERROR"]
        self.assertEqual([c["argv"] for c in runner.ssh_calls()], [expected])
        self.assertIsNone(runner.ssh_calls()[0]["stdin"])
        self.assertNotIn("sh -s", runner.ssh_calls()[0]["argv"])
        self.assertEqual(r["snippets"]["assets"], "\n".join([
            "  - id: nas", '    title: "nas"', "    kind: server", "    address: 198.51.100.10",
            '    version_probe: {ssh: "admin@198.51.100.10", kind: synology_dsm}']))
        self.assertEqual([c for c in r["checks"] if c["key"] == "version"][0]["detail"], "Synology DSM 7.2.2-72806-9")

    def test_format_errors(self):
        for out in ("hello\n", 'productversion="7x"\nbuildnumber="1"\n', 'productversion="7.2.2"\n', ""):
            with self.subTest(out=out):
                r, _ = self.run_probe(FakeRunner(probe=(0, out, "")))
                self.assertEqual(statuses(r)["connect"], "pass")
                self.assertEqual(statuses(r)["version"], "fail")
                self.assertFalse(r["ok"])
                self.assertIsNone(r["facts"]["version"])

    def test_env_var_warning(self):
        r, _ = self.run_probe(environ={"SECDASH_NAS_KEY": self.nas})
        self.assertEqual(len(r["warnings"]), 1)
        self.assertIn("SECDASH_NAS_KEY", r["warnings"][0])
        self.assertIn("cron", r["warnings"][0])
        self.assertIn("주의", patchd.render_setup(r))
        r, _ = self.run_probe(environ={})
        self.assertEqual(r["warnings"], [])

    def test_runner_env_has_no_agent_variables(self):
        r, runner = self.run_probe(environ={"SSH_AUTH_SOCK": "/x", "SSH_AGENT_PID": "1", "PATH": "/bin"})
        for c in runner.calls:
            self.assertNotIn("SSH_AUTH_SOCK", c["env"])
            self.assertNotIn("SSH_AGENT_PID", c["env"])

    def test_key_failure_prints_forced_command_line(self):
        self.write_pub("ssh-ed25519 FAKEKEYFORTESTSxyz secdash-nas-version\n", key=self.nas)
        r, _ = self.run_probe(FakeRunner(probe=(255, "", "admin@198.51.100.10: Permission denied (publickey).\n")))
        self.assertEqual(r["error"]["code"], "key")
        self.assertEqual(r["snippets"]["authorized_key"],
                         'command="cat /etc.defaults/VERSION",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty '
                         "ssh-ed25519 FAKEKEYFORTESTSxyz secdash-nas-version")
        self.assertIsNone(r["snippets"]["ssh_copy_id"])
        self.assertEqual(statuses(r)["version"], "skip")

    def test_version_mode_blocks_banner_with_log_level(self):
        _, runner = self.run_probe()
        self.assertEqual(runner.ssh_calls()[0]["argv"][:3], ["ssh", "-o", "LogLevel=ERROR"])

    def test_missing_key_file_explains_keygen_and_does_not_connect(self):
        r, runner = self.run_probe(nas=os.path.join(self.dir, "absent_key"))
        self.assertEqual(statuses(r), {"key_file": "fail", "connect": "skip", "version": "skip"})
        self.assertIn('ssh-keygen -t ed25519 -f %s -N "" -C secdash-nas-version' % os.path.join(self.dir, "absent_key"),
                      r["snippets"]["keygen"])
        self.assertEqual(runner.calls, [])

    def test_passphrase_nas_key_fails(self):
        r, runner = self.run_probe(FakeRunner(keygen=(1, "", "")))
        self.assertEqual(statuses(r)["key_file"], "fail")
        self.assertEqual(statuses(r)["connect"], "skip")
        self.assertEqual([c["argv"][0] for c in runner.calls], ["ssh-keygen"])
        self.assertEqual(runner.calls[0]["argv"], ["ssh-keygen", "-y", "-P", "", "-f", self.nas])

    def test_default_key_path_ignores_env_var(self):
        default = os.path.join(self.dir, "secdash_nas_version")  # 가짜 홈의 ~/.ssh/secdash_nas_version이다.
        other = os.path.join(self.dir, "elsewhere")
        Path(other).write_text("x")
        o = opts(id_="nas", ssh=self.ssh, version_probe="synology_dsm")
        runner = FakeRunner()
        r = patchd.run_setup(o, runner, NOT_FOUND, lambda: {"nodes": []}, {"SECDASH_NAS_KEY": other})
        self.assertEqual(r["facts"]["nas_key"], default)
        self.assertEqual(runner.calls[0]["argv"], ["ssh-keygen", "-y", "-P", "", "-f", default])
        probe_argv = runner.ssh_calls()[0]["argv"]
        self.assertEqual(probe_argv[probe_argv.index("-i") + 1], default)
        self.assertNotIn(other, probe_argv)
        self.assertEqual(len(r["warnings"]), 1)
        self.assertIn(default, r["warnings"][0])
        self.assertIn("무시", r["warnings"][0])

    def test_missing_pub_for_key_failure_gives_keygen(self):
        r, _ = self.run_probe(FakeRunner(probe=(255, "", PERM_DENIED)))
        self.assertIsNone(r["snippets"]["authorized_key"])
        self.assertIn("ssh-keygen -t ed25519", r["snippets"]["keygen"])

    def test_hostkey_advice_uses_nas_key(self):
        r, _ = self.run_probe(FakeRunner(probe=(255, "", "Host key verification failed.\n")))
        text = "\n".join(l for a in r["advice"] for l in a["lines"])
        self.assertIn("ssh -i %s admin@198.51.100.10" % self.nas, text)

    def test_existing_node_compares_version_probe_ssh(self):
        same = {"nodes": [{"id": "nas", "version_probe": {"ssh": self.ssh, "kind": "synology_dsm"}}]}
        diff = {"nodes": [{"id": "nas", "version_probe": {"ssh": "admin@198.51.100.11", "kind": "synology_dsm"}}]}
        self.assertEqual(self.run_probe(assets=same)[0]["existing"], "이미 있음(같음)")
        self.assertIn("다름: admin@198.51.100.11", self.run_probe(assets=diff)[0]["existing"])
        self.assertIn("version_probe 줄이 없음", self.run_probe(assets={"nodes": [{"id": "nas"}]})[0]["existing"])

    def test_probe_with_port_uses_it_in_argv_and_snippet(self):
        o = opts(id_="nas", ssh=self.ssh, version_probe="synology_dsm", port="2200")
        runner = FakeRunner()
        r = patchd.run_setup(o, runner, NOT_FOUND, lambda: {"nodes": []}, {}, self.nas)
        self.assertTrue(r["ok"])
        self.assertIn(["-p", "2200"], [c["argv"][i:i + 2] for c in runner.ssh_calls() for i in range(len(c["argv"]))])
        self.assertTrue(r["snippets"]["assets"].endswith(
            '    version_probe: {ssh: "admin@198.51.100.10", kind: synology_dsm, port: 2200}'))

    def test_version_probe_argv_port(self):
        self.assertEqual(patchd.version_probe_argv(self.ssh, "k", 2200)[-3:], ["-p", "2200", self.ssh])

    def test_run_version_probe_rejects_bad_port(self):
        for bad in (0, 70000, True, "22"):
            with self.assertRaises(ValueError):
                patchd.run_version_probe(self.ssh, port=bad)

    def test_version_probe_argv_default_key(self):
        self.assertEqual(patchd.version_probe_argv(self.ssh), ["ssh", "-i", patchd.NAS_KEY, "-o", "BatchMode=yes", "-o",
                                                               "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", self.ssh])

    def test_run_version_probe_uses_the_shared_argv(self):
        seen = {}

        def fake_run(argv, **kw):
            seen["argv"] = argv
            return subprocess.CompletedProcess(argv, 0, VERSION_OUT, "")
        with mock.patch.object(patchd.subprocess, "run", fake_run):
            self.assertEqual(patchd.run_version_probe(self.ssh), VERSION_OUT)
        self.assertEqual(seen["argv"], patchd.version_probe_argv(self.ssh))


class SetupScriptLocalTest(unittest.TestCase):
    """SETUP_SCRIPT를 이 호스트의 /bin/sh로 실제 실행한다. PATH에는 가짜 도구 폴더만 두므로 진짜 sudo와 docker는 불리지 않는다."""

    SUDO = {
        "ok": '#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n',
        "password": '#!/bin/sh\necho "sudo: a password is required" >&2\nexit 1\n',
        "tty": '#!/bin/sh\necho "sudo: sorry, you must have a tty to run sudo" >&2\nexit 1\n',
        "notsudoer": '#!/bin/sh\necho "deploy is not in the sudoers file.  This incident will be reported." >&2\nexit 1\n',
        "other": '#!/bin/sh\necho "something odd" >&2\nexit 1\n',
    }
    DOCKER = {
        "ok": "#!/bin/sh\nprintf 'c1\\nc2\\n'\n",
        "denied": "#!/bin/sh\necho 'permission denied while trying to connect to the Docker daemon socket' >&2\nexit 1\n",
        "down": "#!/bin/sh\necho 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?' >&2\nexit 1\n",
    }

    def run_script(self, sudo=None, docker=None, pkg=None, systemd_run=False):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            def tool(name, body):
                path = os.path.join(d, name)
                Path(path).write_text(body)
                os.chmod(path, 0o755)
            for name in ("grep", "uname", "true"):
                os.symlink(shutil.which(name), os.path.join(d, name))
            tool("id", "#!/bin/sh\necho deploy\n")
            if sudo:
                tool("sudo", self.SUDO[sudo])
            if docker:
                tool("docker", self.DOCKER[docker])
            if pkg:
                tool(pkg, "#!/bin/sh\nexit 0\n")
            if systemd_run:
                tool("systemd-run", "#!/bin/sh\nexit 0\n")
            proc = subprocess.run(["/bin/sh", "-s"], input=patchd.SETUP_SCRIPT, env={"PATH": d}, capture_output=True,
                                  text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout, patchd.parse_setup_output(proc.stdout)

    def test_marker_comes_first(self):
        out, parsed = self.run_script(sudo="ok")
        self.assertEqual(out.splitlines()[0], "@@SETUP")
        self.assertTrue(parsed["present"])
        self.assertEqual(parsed["user"], "deploy")
        self.assertTrue(out.rstrip().endswith("@@END"))

    def test_sudo_modes(self):
        for mode in ("ok", "password", "tty", "notsudoer", "other"):
            with self.subTest(sudo=mode):
                self.assertEqual(self.run_script(sudo=mode)[1]["sudo"], mode)
        self.assertEqual(self.run_script(sudo=None)[1]["sudo"], "missing")

    def test_docker_modes(self):
        self.assertEqual(self.run_script(sudo="ok")[1]["docker"], "absent")
        parsed = self.run_script(sudo="ok", docker="ok")[1]
        self.assertEqual((parsed["docker"], parsed["containers"]), ("ok", 2))
        self.assertEqual(self.run_script(sudo="ok", docker="denied")[1]["docker"], "denied")
        self.assertEqual(self.run_script(sudo="ok", docker="down")[1]["docker"], "down")
        # sudo가 안 되면 docker도 쓸 수 없는 것으로 본다.
        self.assertEqual(self.run_script(sudo="password", docker="ok")[1]["docker"], "denied")
        self.assertEqual(self.run_script(sudo=None, docker="ok")[1]["docker"], "denied")

    def test_pkg_and_systemd_run(self):
        parsed = self.run_script(sudo="ok", pkg="apt-get", systemd_run=True)[1]
        self.assertEqual((parsed["pkg"], parsed["systemd_run"]), ("apt", "yes"))
        parsed = self.run_script(sudo="ok", pkg="dnf")[1]
        self.assertEqual((parsed["pkg"], parsed["systemd_run"]), ("dnf", "no"))
        self.assertEqual(self.run_script(sudo="ok")[1]["pkg"], "none")

    def test_script_prints_only_fixed_words_for_remote_command_results(self):
        out, parsed = self.run_script(sudo="other", docker="down")
        self.assertNotIn("something odd", out)
        self.assertNotIn("Cannot connect", out)
        self.assertNotIn("password is required", out)


class OutputTest(TmpTest):
    def test_human_output_for_all_pass(self):
        rc, out, err = run_cmd(args(title="웹 1"), runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []},
                               environ={})
        self.assertEqual((rc, err), (0, ""))
        lines = out.splitlines()
        self.assertEqual(lines[0], "서버 연동 점검: web1 (deploy@203.0.113.10)")
        self.assertRegex(lines[1], r"^  ✓ SSH 접속\s+deploy@203\.0\.113\.10$")
        self.assertTrue(any(l.startswith("  ✓ 암호 없는 sudo") for l in lines))
        self.assertTrue(any(l.startswith("  ✓ 패키지 관리자") and l.endswith("apt (Ubuntu 22.04.5 LTS, x86_64)") for l in lines))
        self.assertTrue(any(l.startswith("  - Docker") and l.endswith("없음(해당 없음)") for l in lines))
        self.assertTrue(any(l.startswith("  ✓ patchd 조회") and l.endswith("보안 0, 일반 12, 자동 업데이트 켜짐, 재부팅 필요 없음")
                            for l in lines))
        self.assertIn("assets.yml에 넣을 노드:", lines)
        self.assertIn('    title: "웹 1"', out)
        self.assertEqual(lines[-1], "결과: 모두 통과. 위 노드를 config/assets.yml의 nodes에 넣고 install-cron.sh --sync를 실행하세요.")

    def test_human_output_for_failure_lists_fixes_and_snippets(self):
        runner = FakeRunner(setup=(0, setup_out(sudo="password"), ""))
        rc, out, _ = run_cmd(args(), runner=runner, alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []}, environ={})
        self.assertEqual(rc, 1)
        self.assertIn("  ✗ 암호 없는 sudo", out)
        self.assertIn("고칠 것:", out)
        self.assertIn("서버의 sudoers에 넣을 줄:", out)
        self.assertIn("\n  deploy ALL=(root) NOPASSWD: ALL\n", out)
        self.assertIn("결과: 고칠 것이 있습니다.", out.splitlines()[-1])

    def test_skipped_checks_are_shown(self):
        rc, out, _ = run_cmd(args(), runner=FakeRunner(setup=(255, "", PERM_DENIED)), alias_of=NOT_FOUND,
                             assets_loader=lambda: {"nodes": []}, environ={})
        self.assertEqual(rc, 1)
        self.assertRegex(out, r"  - 접속 계정\s+건너뜀")
        self.assertIn("  ✗ SSH 접속", out)
        self.assertIn("ssh-keygen -t ed25519 -f ~/.ssh/patchd_web1", out)

    def test_json_output_has_design_keys(self):
        rc, out, _ = run_cmd(args(json=True, key=self.key, port="2222"), runner=FakeRunner(), alias_of=FOUND,
                             assets_loader=lambda: {"nodes": []}, environ={})
        self.assertEqual(rc, 0)
        data = json.loads(out)
        for key in ("id", "ssh", "mode", "ok", "checks", "facts", "error", "snippets"):
            self.assertIn(key, data)
        self.assertEqual((data["id"], data["ssh"], data["mode"], data["ok"], data["error"]), ("web1", SSH, "server", True, None))
        for c in data["checks"]:
            self.assertEqual(set(c), {"key", "status", "detail"})
            self.assertIn(c["status"], ("pass", "fail", "skip", "na"))
        for key in ("os_id", "os_version", "pretty", "arch", "pkg", "auto_engine", "docker", "containers", "pending_security",
                    "pending_other", "reboot_required", "version"):
            self.assertIn(key, data["facts"])
        for key in ("assets", "authorized_key", "ssh_copy_id", "keygen", "sudoers", "sudoers_install", "ssh_config"):
            self.assertIn(key, data["snippets"])
        self.assertEqual(data["facts"]["pkg"], "apt")
        self.assertEqual(data["facts"]["auto_engine"], True)
        self.assertEqual(data["facts"]["reboot_required"], False)

    def test_json_output_for_error_and_probe(self):
        rc, out, _ = run_cmd(args(json=True), runner=FakeRunner(setup=(255, "", PERM_DENIED)), alias_of=NOT_FOUND,
                             assets_loader=lambda: {"nodes": []}, environ={})
        data = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"]["code"], "key")
        self.assertIn("message", data["error"])
        nas = Path(self.dir) / "nasKey"
        nas.write_text("x")
        rc, out, _ = run_cmd(args(id="nas", ssh="admin@198.51.100.10", version_probe="synology_dsm", json=True),
                             runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []}, environ={},
                             nas_key=str(nas))
        data = json.loads(out)
        self.assertEqual((rc, data["mode"], data["facts"]["version"]), (0, "version_probe", "7.2.2-72806-9"))
        self.assertEqual([c["key"] for c in data["checks"]], ["key_file", "connect", "version"])

    def test_exit_codes(self):
        loader = lambda: {"nodes": []}  # noqa: E731
        self.assertEqual(run_cmd(args(), runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=loader, environ={})[0], 0)
        self.assertEqual(run_cmd(args(), runner=FakeRunner(setup=(0, setup_out(docker="denied"), "")), alias_of=NOT_FOUND,
                                 assets_loader=loader, environ={})[0], 1)
        self.assertEqual(run_cmd(args(ssh="x"), runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=loader)[0], 2)


class MainTest(unittest.TestCase):
    def setUp(self):
        # main은 설정 파일을 읽어 SETTINGS를 바꾸므로 파일 위치와 SETTINGS를 시험마다 되돌린다.
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.settings_path = Path(self._tmp.name) / "patchd.json"
        for p in (mock.patch.object(patchd, "SETTINGS_PATH", self.settings_path), mock.patch.dict(patchd.SETTINGS)):
            p.start()
            self.addCleanup(p.stop)

    def test_main_setup_warns_but_continues_when_settings_are_broken(self):
        self.settings_path.write_text("{broken")
        with mock.patch.object(patchd, "cmd_setup", return_value=0) as m, contextlib.redirect_stdout(io.StringIO()):
            rc = patchd.main(["setup", "--id", "web1", "--ssh", SSH])
        self.assertEqual(rc, 0)
        warnings = m.call_args[1]["extra_warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("patchd.json", warnings[0])

    def test_main_setup_has_no_warning_with_valid_settings(self):
        self.settings_path.write_text('{"local_node": "mgmt"}')
        with mock.patch.object(patchd, "cmd_setup", return_value=0) as m, contextlib.redirect_stdout(io.StringIO()):
            patchd.main(["setup", "--id", "web1", "--ssh", SSH])
        self.assertEqual(m.call_args[1]["extra_warnings"], [])
        self.assertEqual(patchd.SETTINGS["local_node"], "mgmt")

    def test_main_other_commands_stop_with_2_when_settings_are_broken(self):
        self.settings_path.write_text('{"local_node": "Bad Id"}')
        err = io.StringIO()
        with mock.patch.object(patchd, "cmd_kev", side_effect=AssertionError("실행하면 안 된다")), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = patchd.main(["kev"])
        self.assertEqual(rc, 2)
        self.assertIn("설정 오류", err.getvalue())

    def test_main_setup_prints_no_start_line_and_leaves_state_dir_alone(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state"
            out = io.StringIO()
            with mock.patch.object(patchd, "cmd_setup", return_value=0) as m, contextlib.redirect_stdout(out):
                rc = patchd.main(["--state-dir", str(state), "setup", "--id", "web1", "--ssh", SSH, "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "")
            self.assertFalse(state.exists())
            ns = m.call_args[0][0]
            self.assertEqual((ns.id, ns.ssh, ns.key, ns.port, ns.title, ns.kind, ns.version_probe, ns.json),
                             ("web1", SSH, None, None, None, "server", None, True))

    def test_other_commands_still_print_start_line(self):
        out = io.StringIO()
        with mock.patch.object(patchd, "cmd_kev", return_value=0), contextlib.redirect_stdout(out):
            patchd.main(["kev"])
        self.assertIn("kev 시작", out.getvalue())

    def test_main_rejects_option_like_ssh_before_any_call(self):
        def boom(*a, **k):
            raise AssertionError("ssh를 부르면 안 된다")
        err = io.StringIO()
        with mock.patch.object(patchd, "setup_runner", boom), mock.patch.object(patchd.subprocess, "run", boom), \
                contextlib.redirect_stderr(err):
            rc = patchd.main(["setup", "--id", "x", "--ssh=-oProxyCommand=touch@h"])
            self.assertEqual(rc, 2)
            with self.assertRaises(SystemExit) as cm:
                patchd.main(["setup", "--id", "x", "--ssh", "-oProxyCommand=touch@h"])
            self.assertEqual(cm.exception.code, 2)

    def test_main_requires_id_and_ssh_and_valid_choices(self):
        for argv in (["setup", "--ssh", SSH], ["setup", "--id", "x"], ["setup", "--id", "x", "--ssh", SSH, "--kind", "vm"],
                     ["setup", "--id", "x", "--ssh", SSH, "--version-probe", "other"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    patchd.main(argv)
                self.assertEqual(cm.exception.code, 2)


class ExtraWarningsTest(unittest.TestCase):
    """깨진 설정 파일 안내가 두 점검 방식의 결과에 모두 붙는다."""

    def test_server_mode_shows_extra_warning(self):
        rc, out, _ = run_cmd(args(), runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []},
                             environ={}, extra_warnings=["설정 문구"])
        self.assertEqual(rc, 0)
        self.assertIn("  주의: 설정 문구", out)

    def test_probe_mode_shows_extra_warning_first(self):
        with tempfile.TemporaryDirectory() as d:
            nas = Path(d) / "key"
            nas.write_text("x")
            rc, out, _ = run_cmd(args(id="nas", ssh="admin@198.51.100.10", version_probe="synology_dsm", json=True),
                                 runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []},
                                 environ={"SECDASH_NAS_KEY": "/x"}, nas_key=str(nas), extra_warnings=["설정 문구"])
        warnings = json.loads(out)["warnings"]
        self.assertEqual(warnings[0], "설정 문구")
        self.assertEqual(len(warnings), 2)

    def test_no_extra_warning_by_default(self):
        rc, out, _ = run_cmd(args(), runner=FakeRunner(), alias_of=NOT_FOUND, assets_loader=lambda: {"nodes": []}, environ={})
        self.assertNotIn("주의:", out)


class RunnerTest(unittest.TestCase):
    def test_default_runner_maps_timeout_and_spawn_errors(self):
        def timeout(*a, **k):
            raise subprocess.TimeoutExpired("ssh", 1)

        def missing(*a, **k):
            raise FileNotFoundError("ssh")
        with mock.patch.object(patchd.subprocess, "run", timeout):
            self.assertEqual(patchd.setup_runner(["ssh"], None, 1, {}), (None, "", "timeout"))
        with mock.patch.object(patchd.subprocess, "run", missing):
            self.assertEqual(patchd.setup_runner(["ssh"], None, 1, {}), (None, "", "spawn"))

    def test_default_runner_passes_stdin_env_and_timeout(self):
        seen = {}

        def fake_run(argv, **kw):
            seen.update(kw)
            return subprocess.CompletedProcess(argv, 3, "o", "e")
        with mock.patch.object(patchd.subprocess, "run", fake_run):
            self.assertEqual(patchd.setup_runner(["ssh"], "body", 9, {"A": "1"}), (3, "o", "e"))
            self.assertEqual((seen["input"], seen["env"], seen["timeout"]), ("body", {"A": "1"}, 9))
            seen.clear()
            patchd.setup_runner(["ssh"], None, 9, {})
            self.assertEqual(seen["stdin"], subprocess.DEVNULL)
            self.assertNotIn("input", seen)


if __name__ == "__main__":
    unittest.main()
