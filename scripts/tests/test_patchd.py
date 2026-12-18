"""scripts/patch/patchd.py의 해석 함수와 파일 쓰기를 검증한다. 네트워크와 ssh를 쓰지 않는다.

실행: python3 -I scripts/tests/test_patchd.py
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

UTC = timezone.utc

APT_LIST = """\
Listing...
openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 arm64 [upgradable from: 3.0.2-0ubuntu1.17]
nginx/any-version 2.11.9 amd64 [upgradable from: 2.11.7]
libc6/noble-updates 2.39-0ubuntu8.5 arm64 [upgradable from: 2.39-0ubuntu8.4]
bad$(reboot)/jammy-security 1.0 amd64 [upgradable from: 0.9]
evil/jammy-updates 1.0;rm amd64 [upgradable from: 0.9]
WARNING: apt does not have a stable CLI interface.
"""

UU_OK = """\
2024-01-01 00:00:00,000 INFO Starting unattended upgrades script
2024-01-01 00:00:00,000 INFO Packages that will be upgraded: libc6
2024-01-01 00:00:00,000 INFO All upgrades installed
"""
UU_NONE = """\
2024-01-02 00:00:00,000 INFO Starting unattended upgrades script
2024-01-02 00:00:00,000 INFO No packages found that can be upgraded unattended and no pending auto-removals
"""
UU_ERROR = """\
2024-01-02 00:00:00,000 INFO Starting unattended upgrades script
2024-01-02 00:00:00,000 ERROR Installing the upgrades failed!
"""
UU_TRAILING = UU_OK + """\
2024-01-02 00:00:00,000 INFO Starting unattended upgrades script
2024-01-02 00:00:00,000 INFO Initial blacklist:
"""

SOFTWARE = [
    {"name": "OpenSSH", "match": ["openssh"], "nodes": ["web1"]},
    {"name": "Home Assistant", "match": ["home assistant", "home-assistant"], "nodes": ["ha"]},
]


def kev_item(cve, vendor, product, added, name="Some Vulnerability"):
    return {"cveID": cve, "vendorProject": vendor, "product": product,
            "vulnerabilityName": name, "dateAdded": added}


class AptTest(unittest.TestCase):
    def test_parse_and_classify(self):
        r = patchd.parse_apt_upgradable(APT_LIST.splitlines())
        # 구조가 맞는 줄은 모두 센다. 이상한 이름이나 버전은 목록에서 버리고 수를 센다.
        self.assertEqual(r["pending"], {"security": 2, "other": 3})
        self.assertEqual(r["dropped"], 2)
        names = [p["name"] for p in r["packages"]]
        self.assertEqual(names, ["openssl", "libc6", "nginx"])
        ssl = r["packages"][0]
        self.assertEqual(ssl, {"name": "openssl", "class": "security",
                               "from": "3.0.2-0ubuntu1.17", "to": "3.0.2-0ubuntu1.18"})
        self.assertEqual(r["packages"][1]["class"], "other")

    def test_package_cap(self):
        lines = ["p%03d/jammy-updates 1.0 amd64 [upgradable from: 0.9]" % i for i in range(250)]
        r = patchd.parse_apt_upgradable(lines)
        self.assertEqual(r["pending"]["other"], 250)
        self.assertEqual(len(r["packages"]), patchd.MAX_PACKAGES)

    def test_token_lines_drop_bad(self):
        kept, dropped = patchd.parse_token_lines(["libc6", "linux-base", "a b", "$(id)", "libc6", ""])
        self.assertEqual(kept, ["libc6", "linux-base"])
        self.assertEqual(dropped, 2)

    def test_auto_upgrades(self):
        on = ['APT::Periodic::Update-Package-Lists "1";', 'APT::Periodic::Unattended-Upgrade "1";']
        off = ['APT::Periodic::Unattended-Upgrade "0";', '// APT::Periodic::Unattended-Upgrade "1";']
        self.assertTrue(patchd.parse_auto_upgrades(on))
        self.assertFalse(patchd.parse_auto_upgrades(off))
        self.assertFalse(patchd.parse_auto_upgrades([]))


class UnattendedLogTest(unittest.TestCase):
    def test_three_results(self):
        when, res = patchd.parse_uu_log(UU_OK.splitlines(), UTC)
        self.assertEqual(res, "ok")
        self.assertEqual(when, int(datetime(2024, 1, 1, 0, 0, 0, tzinfo=UTC).timestamp()))
        self.assertEqual(patchd.parse_uu_log(UU_NONE.splitlines(), UTC)[1], "none")
        self.assertEqual(patchd.parse_uu_log(UU_ERROR.splitlines(), UTC)[1], "error")

    def test_trailing_run_without_result_is_skipped(self):
        when, res = patchd.parse_uu_log(UU_TRAILING.splitlines(), UTC)
        self.assertEqual(res, "ok")
        self.assertEqual(when, int(datetime(2024, 1, 1, 0, 0, 0, tzinfo=UTC).timestamp()))

    def test_empty_log(self):
        self.assertEqual(patchd.parse_uu_log([], UTC), (None, "unknown"))

    def test_timezone_offset(self):
        kst = patchd.tz_offset("+0900")
        when, _ = patchd.parse_uu_log(UU_NONE.splitlines(), kst)
        self.assertEqual(when, int(datetime(2024, 1, 1, 15, 0, 0, tzinfo=UTC).timestamp()))


class RemoteParseTest(unittest.TestCase):
    def test_apt_node(self):
        text = "\n".join([
            "@@BEGIN kernel", "6.8.0-1-generic", "@@BEGIN uptime", "2024-01-01 00:00:00",
            "@@BEGIN tz", "+0000", "@@BEGIN os", "apt", "@@BEGIN upgradable", APT_LIST,
            "@@BEGIN reboot", "yes", "@@BEGIN reboot_pkgs", "libc6",
            "@@BEGIN auto_conf", 'APT::Periodic::Unattended-Upgrade "1";',
            "@@BEGIN uu_log", UU_NONE, "@@END",
        ])
        n = patchd.parse_remote(text)
        self.assertTrue(n["scan_ok"])
        self.assertEqual(n["pending"], {"security": 2, "other": 3})
        self.assertTrue(n["reboot_required"])
        self.assertTrue(n["auto_engine"])
        self.assertEqual(n["reboot_pkgs"], ["libc6"])
        self.assertEqual(n["last_auto_result"], "none")
        self.assertEqual(n["dropped"], 2)
        self.assertIsNone(n["ksplice"])

    def test_dnf_node(self):
        text = "\n".join([
            "@@BEGIN kernel", "5.15.0-1.el9uek.x86_64", "@@BEGIN uptime", "2024-01-01 00:00:00",
            "@@BEGIN tz", "+0000", "@@BEGIN os", "dnf",
            "@@BEGIN auto_timers", "dnf-automatic-install.timer ", "dnf-automatic.timer ",
            "@@BEGIN needs_restarting", "rc=1",
            "@@BEGIN rpm_log", "2024-01-01T00:00:00+0000 SUBDEBUG Upgrade: openssl-3.0.7",
            "@@BEGIN uptrack_unit", "enabled", "@@BEGIN uptrack_uname", "5.15.0-2.el9uek.x86_64",
            "@@END",
        ])
        n = patchd.parse_remote(text)
        self.assertTrue(n["scan_ok"])
        self.assertFalse(n["auto_engine"])
        self.assertTrue(n["reboot_required"])
        self.assertTrue(n["ksplice"])
        # 구역이 없으면 건수를 모른다. 0건으로 보이면 안 된다.
        self.assertEqual(n["pending"], {"security": None, "other": None})
        self.assertIsNone(n["metadata_at"])
        self.assertEqual(n["last_auto_run"], int(datetime(2024, 1, 1, 0, 0, 0, tzinfo=UTC).timestamp()))

    def test_missing_os(self):
        n = patchd.parse_remote("garbage")
        self.assertFalse(n["scan_ok"])
        self.assertTrue(n["error"])


NOW = 1_800_000_000
HOUR = 3600
DNF_HEAD = "\n".join(["@@BEGIN kernel", "5.15.0", "@@BEGIN uptime", "2024-01-01 00:00:00", "@@BEGIN tz", "+0000",
                      "@@BEGIN os", "dnf", "@@BEGIN needs_restarting", "rc=0"]) + "\n"
SEC_LIST = "openssl.x86_64   3.0.7-27.el9   ol9_baseos_latest\nglibc.x86_64      2.34-100.el9   ol9_baseos_latest\n"
ALL_LIST = SEC_LIST + "vim-minimal.x86_64   2:8.2.2637-21.el9   ol9_baseos_latest\n" \
    "python3-libs.noarch   3.9.18-3.el9   ol9_appstream\n" \
    "kernel-uek-core.x86_64\n    5.15.0-209.161.7.2.el9uek   ol9_UEKR7\n"


def meta(*ages, now=NOW):
    """저장소별 캐시 나이(시간)로 dnf_meta 구역을 만든다. None은 캐시가 없는 저장소다."""
    lines = ["now %d" % now]
    for i, age in enumerate(ages):
        lines.append("repo %s repo%d" % ("missing" if age is None else now - int(age * HOUR), i))
    return "\n".join(lines) + "\n"


def dnf_text(sec=SEC_LIST + "@@RC 100\n", everything=ALL_LIST + "@@RC 100\n", meta_text=None):
    meta_text = meta(1, 20) if meta_text is None else meta_text
    out = DNF_HEAD + "@@BEGIN dnf_meta\n" + meta_text
    if sec is not None:
        out += "@@BEGIN dnf_security\n" + sec
    if everything is not None:
        out += "@@BEGIN dnf_all\n" + everything
    return out + "@@END\n"


class DnfCheckTest(unittest.TestCase):
    def parse(self, text):
        return patchd.parse_dnf_check(text.splitlines())

    def test_rc_zero_is_empty_list(self):
        self.assertEqual(self.parse("@@RC 0"), [])

    def test_rc_100_lists_packages(self):
        got = self.parse(SEC_LIST + "@@RC 100")
        self.assertEqual(got, [("openssl.x86_64", "3.0.7-27.el9", "ol9_baseos_latest"),
                               ("glibc.x86_64", "2.34-100.el9", "ol9_baseos_latest")])

    def test_other_exit_codes_and_missing_marker_are_unknown(self):
        for rc in (1, 2, 124, 125, 126, 127, 255):
            with self.subTest(rc=rc):
                self.assertIsNone(self.parse(SEC_LIST + "@@RC %d" % rc))
        self.assertIsNone(self.parse(SEC_LIST))
        self.assertIsNone(self.parse(""))
        self.assertIsNone(self.parse("@@RC"))
        self.assertIsNone(self.parse("@@RC abc"))

    def test_rc_100_without_any_package_is_unknown(self):
        self.assertIsNone(self.parse("@@RC 100"))
        self.assertIsNone(self.parse("\n\n@@RC 100"))

    def test_long_name_wraps_to_next_line(self):
        got = self.parse(ALL_LIST + "@@RC 100")
        self.assertEqual(len(got), 5)
        self.assertEqual(got[-1], ("kernel-uek-core.x86_64", "5.15.0-209.161.7.2.el9uek", "ol9_UEKR7"))

    def test_security_lines_are_ignored(self):
        text = ("Security: kernel-core-5.14.0-1.el9.x86_64 is an installed security update\n"
                "Security: kernel-core-5.14.0-2.el9.x86_64 is the currently running version\n" + SEC_LIST + "@@RC 100")
        self.assertEqual(len(self.parse(text)), 2)

    def test_obsoleting_packages_are_not_counted(self):
        text = SEC_LIST + "\nObsoleting Packages\nnewpkg.x86_64  2.0-1.el9  ol9_baseos_latest\n    oldpkg.x86_64  1.0-1.el9  @ol9\n@@RC 100"
        self.assertEqual(len(self.parse(text)), 2)

    def test_leftover_tokens_are_unknown(self):
        self.assertIsNone(self.parse(SEC_LIST + "extra\n@@RC 100"))
        self.assertIsNone(self.parse(SEC_LIST + "extra token\n@@RC 100"))

    def test_first_token_must_look_like_name_dot_arch(self):
        self.assertIsNone(self.parse("openssl 3.0.7-27.el9 ol9_baseos_latest\n@@RC 100"))
        self.assertIsNone(self.parse("3.0.7-27.el9 ol9_baseos_latest openssl.x86_64\n@@RC 100"))
        self.assertIsNone(self.parse("Last metadata expiration check: 0:00:01 ago\n@@RC 100"))

    def test_last_marker_wins(self):
        self.assertEqual(self.parse("@@RC 1\n@@RC 0"), [])


class DnfMetaTest(unittest.TestCase):
    def parse(self, text):
        return patchd.parse_dnf_meta(text.splitlines())

    def test_oldest_repo_time_is_used(self):
        self.assertEqual(self.parse(meta(1, 30, 5)), (NOW - 30 * HOUR, NOW))

    def test_missing_repo_makes_everything_unknown(self):
        self.assertEqual(self.parse(meta(1, None)), (None, None))

    def test_no_repo_no_now_or_odd_line_is_unknown(self):
        self.assertEqual(self.parse("now %d\n" % NOW), (None, None))
        self.assertEqual(self.parse("repo 100 a\n"), (None, None))
        self.assertEqual(self.parse(""), (None, None))
        self.assertEqual(self.parse(meta(1) + "repo x b\n"), (None, None))
        self.assertEqual(self.parse(meta(1) + "repo 100\n"), (None, None))
        self.assertEqual(self.parse(meta(1) + "garbage\n"), (None, None))
        self.assertEqual(self.parse(meta(1) + "now %d\n" % NOW), (None, None))


class DnfNodeTest(unittest.TestCase):
    def node(self, **kw):
        return patchd.parse_remote(dnf_text(**kw))

    def test_counts_and_packages(self):
        n = self.node()
        self.assertTrue(n["scan_ok"])
        self.assertEqual(n["pending"], {"security": 2, "other": 3})
        self.assertEqual(n["metadata_at"], NOW - 20 * HOUR)
        self.assertEqual([(p["name"], p["class"]) for p in n["packages"]], [
            ("glibc.x86_64", "security"), ("openssl.x86_64", "security"), ("kernel-uek-core.x86_64", "other"),
            ("python3-libs.noarch", "other"), ("vim-minimal.x86_64", "other")])
        self.assertEqual(n["packages"][0], {"name": "glibc.x86_64", "class": "security", "from": "", "to": "2.34-100.el9"})
        self.assertEqual(n["dropped"], 0)

    def test_zero_counts_when_dnf_says_nothing_to_do(self):
        n = self.node(sec="@@RC 0\n", everything="@@RC 0\n")
        self.assertEqual(n["pending"], {"security": 0, "other": 0})
        self.assertEqual(n["packages"], [])

    def test_security_only_failure_makes_both_unknown(self):
        n = self.node(sec="@@RC 1\n")
        self.assertEqual(n["pending"], {"security": None, "other": None})
        self.assertEqual(n["packages"], [])

    def test_all_only_failure_makes_only_other_unknown(self):
        n = self.node(everything="@@RC 124\n")
        self.assertEqual(n["pending"], {"security": 2, "other": None})
        self.assertEqual([p["class"] for p in n["packages"]], ["security", "security"])

    def test_timeout_and_missing_sections(self):
        n = self.node(sec="@@RC 124\n", everything="@@RC 124\n")
        self.assertEqual(n["pending"], {"security": None, "other": None})
        n = self.node(sec=None, everything=None)
        self.assertEqual(n["pending"], {"security": None, "other": None})
        self.assertTrue(n["scan_ok"])

    def test_one_repo_over_96_hours_makes_counts_unknown(self):
        n = self.node(meta_text=meta(1, 97, 2))
        self.assertEqual(n["pending"], {"security": None, "other": None})
        self.assertEqual(n["packages"], [])
        self.assertEqual(n["metadata_at"], NOW - 97 * HOUR)  # 화면이 기준 시각을 보여 줄 수 있게 남긴다.

    def test_exactly_96_hours_is_still_fresh(self):
        n = self.node(meta_text=meta(96))
        self.assertEqual(n["pending"], {"security": 2, "other": 3})
        self.assertEqual(self.node(meta_text=meta(96.01))["pending"], {"security": None, "other": None})

    def test_missing_repo_cache_makes_counts_unknown(self):
        n = self.node(meta_text=meta(1, None))
        self.assertEqual(n["pending"], {"security": None, "other": None})
        self.assertIsNone(n["metadata_at"])

    def test_no_meta_section_makes_counts_unknown(self):
        n = patchd.parse_remote(DNF_HEAD + "@@BEGIN dnf_security\n@@RC 0\n@@BEGIN dnf_all\n@@RC 0\n@@END\n")
        self.assertEqual(n["pending"], {"security": None, "other": None})

    def test_unsafe_names_are_counted_but_not_listed(self):
        sec = "bad$(id).x86_64 1.0 repo\nopenssl.x86_64 3.0.7;rm repo\nglibc.x86_64 2.34 repo\n@@RC 100\n"
        n = self.node(sec=sec, everything=sec)
        self.assertEqual(n["pending"], {"security": 3, "other": 0})
        self.assertEqual([p["name"] for p in n["packages"]], ["glibc.x86_64"])
        self.assertEqual(n["dropped"], 2)

    def test_package_cap(self):
        many = "".join("p%03d.noarch 1.0 repo\n" % i for i in range(250)) + "@@RC 100\n"
        n = self.node(sec="@@RC 0\n", everything=many)
        self.assertEqual(n["pending"], {"security": 0, "other": 250})
        self.assertEqual(len(n["packages"]), patchd.MAX_PACKAGES)

    def test_other_excludes_security_names_by_name_and_arch(self):
        sec = "openssl.x86_64 3.0.7 repo\n@@RC 100\n"
        everything = "openssl.x86_64 3.0.7 repo\nopenssl.i686 3.0.7 repo\n@@RC 100\n"
        n = self.node(sec=sec, everything=everything)
        self.assertEqual(n["pending"], {"security": 1, "other": 1})

    def test_duplicate_name_arch_is_counted_once(self):
        sec = "openssl.x86_64 3.0.7 repo\nopenssl.x86_64 3.0.8 repo2\nglibc.x86_64 2.34 repo\n@@RC 100\n"
        everything = ("openssl.x86_64 3.0.7 repo\nvim.x86_64 9.0 repo\nvim.x86_64 9.1 repo2\nvim.x86_64 9.1 repo3\n"
                      "bash.x86_64 5.1 repo\n@@RC 100\n")
        n = self.node(sec=sec, everything=everything)
        self.assertEqual(n["pending"], {"security": 2, "other": 2})
        self.assertEqual([(p["name"], p["class"]) for p in n["packages"]], [
            ("glibc.x86_64", "security"), ("openssl.x86_64", "security"), ("bash.x86_64", "other"), ("vim.x86_64", "other")])

    def test_apt_node_has_no_metadata_time(self):
        n = patchd.parse_remote("@@BEGIN os\napt\n@@BEGIN upgradable\n@@END\n")
        self.assertIsNone(n["metadata_at"])
        self.assertIsNone(patchd.empty_node()["metadata_at"])


class RemoteScriptTest(unittest.TestCase):
    def test_script_is_valid_shell(self):
        for shell in ("sh", "bash"):
            path = shutil.which(shell)
            if not path:
                continue
            with self.subTest(shell=shell):
                proc = subprocess.run([path, "-n"], input=patchd.REMOTE_SCRIPT, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dnf_sections_and_stdin_safety(self):
        script = patchd.REMOTE_SCRIPT
        self.assertNotIn("pending_security", script)
        self.assertNotIn("pending-security", script)
        for name in ("dnf_meta", "dnf_security", "dnf_all"):
            self.assertEqual(script.count('echo "@@BEGIN %s"' % name), 1)
        self.assertEqual(script.count("export LC_ALL=C"), 1)
        calls = [l for l in script.splitlines() if " dnf " in l and "check-update" in l]
        self.assertEqual(len(calls), 2)
        for line in calls:
            self.assertIn("-C", line.split())
            self.assertIn("</dev/null", line)
            self.assertIn("timeout 150", line)
        self.assertIn("--security", calls[0])
        self.assertNotIn("--security", calls[1])

    def test_meta_block_is_the_reviewed_script(self):
        doc = Path(__file__).resolve().parent.parent.parent / "docs" / "패치정확도" / "dnf-meta.sh"
        if not doc.exists():
            self.skipTest("공개판에는 설계 문서가 없다")
        block = doc.read_text(encoding="utf-8").split('echo "@@BEGIN dnf_meta"\n', 1)[1]
        self.assertIn(block, patchd.REMOTE_SCRIPT)

    # ---- 가짜 sudo, dnf, timeout 등을 PATH에 두고 REMOTE_SCRIPT를 sh -s로 실제 실행한다. 진짜 dnf나 ssh는 쓰지 않는다.

    FAKE_TOOLS = {
        "uname": 'echo 5.15.0-test\n',
        "uptime": 'echo "2026-01-01 00:00:00"\n',
        "systemctl": 'echo disabled\nexit 1\n',
        "timeout": 'shift\nexec "$@"\n',
        "sudo": (
            '[ "$1" = "-n" ] && shift\n'
            'if [ "$1" = sh ] && [ "$2" = -s ]; then\n'
            '  cat > "$FAKE_DIR/meta_stdin"\n'
            '  echo "now $FAKE_NOW"; echo "repo $FAKE_REPO ol9_baseos_latest"; exit 0\n'
            'fi\n'
            'exec "$@"\n'),
        "dnf": (
            'case " $* " in *" --security "*) k=sec;; *) k=all;; esac\n'
            'echo "$*" >> "$FAKE_DIR/dnf_calls"\n'
            '[ -f "$FAKE_DIR/eat_stdin" ] && cat >/dev/null\n'
            'cat "$FAKE_DIR/$k.out" 2>/dev/null\n'
            'exit "$(cat "$FAKE_DIR/$k.rc")"\n'),
    }
    REAL_TOOLS = ("cat", "date", "tail", "nice")

    def run_remote_script(self, sec, all_, sec_rc, all_rc, eat_stdin=False, repo_age=3600):
        sh = shutil.which("sh")
        for tool in self.REAL_TOOLS:
            if not shutil.which(tool):
                self.skipTest("%s가 없는 환경이다" % tool)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fakebin = root / "bin"
            fakebin.mkdir()
            for tool in self.REAL_TOOLS:
                (fakebin / tool).symlink_to(shutil.which(tool))
            for name, body in self.FAKE_TOOLS.items():
                f = fakebin / name
                f.write_text("#!/bin/sh\n" + body, encoding="utf-8")
                f.chmod(0o755)
            data = root / "data"
            data.mkdir()
            (data / "sec.out").write_text(sec, encoding="utf-8")
            (data / "all.out").write_text(all_, encoding="utf-8")
            (data / "sec.rc").write_text(str(sec_rc), encoding="utf-8")
            (data / "all.rc").write_text(str(all_rc), encoding="utf-8")
            if eat_stdin:
                (data / "eat_stdin").write_text("", encoding="utf-8")
            # PATH를 가짜 폴더 하나로 둔다. 리눅스에서 진짜 apt가 잡히면 dnf 갈래를 타지 않기 때문이다.
            env = {"PATH": str(fakebin), "FAKE_DIR": str(data), "FAKE_NOW": str(NOW), "FAKE_REPO": str(NOW - repo_age)}
            proc = subprocess.run([sh, "-s"], input=patchd.REMOTE_SCRIPT, capture_output=True, text=True, timeout=60, env=env)
            self.dnf_calls = (data / "dnf_calls").read_text(encoding="utf-8").splitlines() if (data / "dnf_calls").exists() else []
            self.meta_stdin = (data / "meta_stdin").read_text(encoding="utf-8") if (data / "meta_stdin").exists() else ""
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_real_run_prints_every_section_after_the_nested_heredoc(self):
        out = self.run_remote_script("openssl.x86_64 3.0.7-27.el9 ol9_baseos_latest\n", "", 100, 0)
        sections = [l[len("@@BEGIN "):] for l in out.splitlines() if l.startswith("@@BEGIN ")]
        self.assertEqual(sections, ["kernel", "uptime", "tz", "os", "auto_timers", "needs_restarting", "rpm_log",
                                    "uptrack_unit", "uptrack_uname", "dnf_meta", "dnf_security", "dnf_all"])
        self.assertTrue(out.rstrip().endswith("@@END"))
        self.assertIn('echo "now $(date +%s)"', self.meta_stdin)  # 안쪽 heredoc 본문이 sudo의 sh -s로 갔다.
        self.assertEqual(self.dnf_calls, ["-C -q --security check-update", "-C -q check-update"])

    def test_real_run_rc_values_reach_parse_remote(self):
        sec_list = "openssl.x86_64 3.0.7-27.el9 ol9_baseos_latest\n"
        all_list = "openssl.x86_64 3.0.7-27.el9 ol9_baseos_latest\nvim.x86_64 9.0-1.el9 ol9_appstream\n"
        cases = [
            ((sec_list, 100), (all_list, 100), {"security": 1, "other": 1}),
            (("", 0), ("", 0), {"security": 0, "other": 0}),
            (("", 1), (all_list, 100), {"security": None, "other": None}),
            ((sec_list, 100), ("", 124), {"security": 1, "other": None}),
            ((sec_list, 100), ("", 1), {"security": 1, "other": None}),
        ]
        for (sec, sec_rc), (all_, all_rc), want in cases:
            with self.subTest(sec_rc=sec_rc, all_rc=all_rc):
                out = self.run_remote_script(sec, all_, sec_rc, all_rc)
                self.assertIn("@@RC %d\n" % sec_rc, out)
                self.assertIn("@@RC %d\n" % all_rc, out)
                node = patchd.parse_remote(out)
                self.assertTrue(node["scan_ok"])
                self.assertEqual(node["pending"], want)

    def test_real_run_old_repo_cache_makes_counts_unknown(self):
        out = self.run_remote_script("", "", 0, 0, repo_age=97 * 3600)
        self.assertEqual(patchd.parse_remote(out)["pending"], {"security": None, "other": None})
        out = self.run_remote_script("", "", 0, 0, repo_age=3600)
        self.assertEqual(patchd.parse_remote(out)["pending"], {"security": 0, "other": 0})

    def test_real_run_dnf_that_eats_stdin_does_not_cut_the_script(self):
        out = self.run_remote_script("openssl.x86_64 3.0.7-27.el9 ol9_baseos_latest\n", "", 100, 0, eat_stdin=True)
        self.assertTrue(out.rstrip().endswith("@@END"))
        self.assertIn("@@BEGIN dnf_all", out)
        self.assertEqual(patchd.parse_remote(out)["pending"], {"security": 1, "other": 0})

    def test_timeouts(self):
        self.assertEqual(patchd.SCAN_TIMEOUT, 420)
        self.assertEqual(patchd.IMAGES_TIMEOUT, 120)
        self.assertGreater(patchd.SCAN_TIMEOUT, 150 * 2)
        self.assertEqual(patchd.DNF_META_MAX_AGE, 96 * 3600)

    def test_timeout_messages_use_each_limit(self):
        def slow(alias):
            raise subprocess.TimeoutExpired("ssh", 1)
        self.assertIn("420", patchd.scan_node({"id": "a", "ssh": "u@h"}, slow, lambda i, t: i)["error"])

        def slow_images(node_id, alias):
            raise subprocess.TimeoutExpired("ssh", 1)
        pub, _ = patchd.scan_images_node("a", "a", slow_images, None)
        self.assertIn("120", pub["error"])
        self.assertEqual(patchd.run_images_script.__defaults__, (patchd.IMAGES_TIMEOUT,))
        self.assertEqual(patchd.run_remote.__defaults__, (patchd.SCAN_TIMEOUT,))


class KevTest(unittest.TestCase):
    TODAY = datetime(2026, 11, 14, 12, 0, tzinfo=UTC)

    def catalog(self):
        return {"catalogVersion": "2026.11.13", "vulnerabilities": [
            kev_item("CVE-2026-0001", "OpenBSD", "OpenSSH", "2026-11-09"),
            kev_item("CVE-2026-0002", "Home-Assistant", "Core", "2026-10-15"),
            kev_item("CVE-2026-0003", "Microsoft", "Windows", "2026-11-01", name="x" * 200),
            kev_item("CVE-2026-0004", "OpenBSD", "OpenSSH", "2026-10-14"),  # 31일 전이라 뺀다
            kev_item("not-a-cve", "OpenBSD", "OpenSSH", "2026-11-10"),
        ]}

    def test_match_and_cutoff(self):
        items = patchd.build_kev(self.catalog(), SOFTWARE, self.TODAY)
        self.assertEqual([i["cve"] for i in items], ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"])
        matched = {i["cve"]: i["matched"] for i in items}
        self.assertEqual(matched, {"CVE-2026-0001": True, "CVE-2026-0003": False, "CVE-2026-0002": True})
        self.assertEqual(len(items[1]["name"]), patchd.NAME_MAX)

    def test_matched_items_carry_nodes_and_names(self):
        catalog = {"vulnerabilities": [kev_item("CVE-2026-0001", "OpenBSD", "OpenSSH", "2026-11-10")]}
        items = patchd.build_kev(catalog, SOFTWARE, datetime(2026, 11, 14, tzinfo=UTC))
        self.assertEqual(items[0]["nodes"], ["web1"])
        self.assertEqual(items[0]["software"], ["OpenSSH"])

    def test_match_software_case_insensitive(self):
        self.assertTrue(patchd.match_software("OPENBSD", "OpenSSH Server", SOFTWARE))
        self.assertFalse(patchd.match_software("Apple", "macOS", SOFTWARE))

    def test_input_file(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "kev.src.json"
            src.write_text(json.dumps(self.catalog()), encoding="utf-8")
            rc = patchd.cmd_kev(Path(d), str(src), assets={"software": SOFTWARE},
                                now=lambda: self.TODAY.timestamp())
            self.assertEqual(rc, 0)
            out = json.loads((Path(d) / "kev.json").read_text(encoding="utf-8"))
            self.assertEqual(len(out["items"]), 3)

    def test_download_failure_keeps_old_file(self):
        def fail():
            raise OSError("network down")
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "kev.json"
            old.write_text('{"old": true}\n', encoding="utf-8")
            with mock.patch("sys.stderr"):
                rc = patchd.cmd_kev(Path(d), None, assets={"software": SOFTWARE}, fetch=fail)
            self.assertNotEqual(rc, 0)
            self.assertEqual(old.read_text(encoding="utf-8"), '{"old": true}\n')
            self.assertEqual(sorted(os.listdir(d)), ["kev.json"])


class AtomicWriteTest(unittest.TestCase):
    def test_replace_and_no_leftover(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "patch.json"
            path.write_text("old", encoding="utf-8")
            patchd.write_atomic(path, {"generated_at": 1, "nodes": {}})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["generated_at"], 1)
            self.assertEqual(os.listdir(d), ["patch.json"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_failure_keeps_old_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "patch.json"
            path.write_text("old", encoding="utf-8")
            with mock.patch("os.replace", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    patchd.write_atomic(path, {"x": 1})
            self.assertEqual(path.read_text(encoding="utf-8"), "old")
            self.assertEqual(os.listdir(d), ["patch.json"])

    def test_scan_continues_after_failure(self):
        def runner(alias):
            if alias == "web1":
                raise RuntimeError("ssh 종료 코드 255: Connection timed out")
            return "@@BEGIN os\napt\n@@BEGIN reboot\nno\n@@END\n"
        assets = {"ssh_nodes": [{"id": "web1", "ssh": "deploy@h1"}, {"id": "db1", "ssh": "deploy@h2"}],
                  "software": []}
        with tempfile.TemporaryDirectory() as d, mock.patch("sys.stdout"):
            rc = patchd.cmd_scan(Path(d), assets, runner=runner, alias_of=lambda i, t: i, now=lambda: 5)
            out = json.loads((Path(d) / "patch.json").read_text(encoding="utf-8"))
        self.assertEqual(rc, 1)
        self.assertFalse(out["nodes"]["web1"]["scan_ok"])
        self.assertIn("255", out["nodes"]["web1"]["error"])
        self.assertTrue(out["nodes"]["db1"]["scan_ok"])
        self.assertEqual(out["generated_at"], 5)


class AssetsTest(unittest.TestCase):
    def test_parse_assets(self):
        text = """\
nodes:
  - id: edge
    title: 프록시
  - id: web1
    # 주석
    ssh: deploy@192.0.2.20
software:
  - {name: "OpenSSH", match: ["openssh"], nodes: [web1, db1]}
  - {name: "Home Assistant", match: ["Home Assistant", "home-assistant"], nodes: [ha]}
log_sources: [web1]
"""
        a = patchd.parse_assets(text)
        self.assertEqual(a["ssh_nodes"], [{"id": "web1", "ssh": "deploy@192.0.2.20"}])
        self.assertEqual(a["software"][1]["match"], ["home assistant", "home-assistant"])
        self.assertEqual(a["software"][0]["nodes"], ["web1", "db1"])

    def test_real_assets_file(self):
        # 실제 assets.yml은 환경마다 달라 노드 이름 대신 읽은 결과의 모양만 본다.
        # 공개판에는 assets.yml이 없어 예시 파일을 읽는다.
        config = Path(__file__).resolve().parent.parent.parent / "config"
        a = patchd.load_assets(config / "assets.yml" if (config / "assets.yml").exists() else config / "assets.example.yml")
        self.assertTrue(a["ssh_nodes"])
        for n in a["ssh_nodes"]:
            self.assertRegex(n["id"], r"^[a-z0-9][a-z0-9-]{0,31}$")
            self.assertTrue(n["ssh"])
        self.assertTrue(a["software"])
        for sw in a["software"]:
            self.assertTrue(sw["name"] and sw["match"])


class SettingsTest(unittest.TestCase):
    """config/patchd.json 읽기와 검사."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "patchd.json"
        patcher = mock.patch.dict(patchd.SETTINGS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def load(self, data):
        self.path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return patchd.load_settings(self.path)

    def bad(self, data):
        with self.assertRaises(patchd.SettingsError):
            self.load(data)

    def test_missing_file_gives_defaults(self):
        got = patchd.load_settings(Path(self._tmp.name) / "none.json")
        self.assertEqual(got, {"local_node": None, "proxy_node": None, "timezone": "UTC", "cli_image": None,
                               "caution": {"name_prefixes": [], "image_contains": []}, "telegram_env": None,
                               "health_units": [], "health_nft_table": None, "stop_protect": None})
        got["caution"]["name_prefixes"].append("x")  # 기본값 원본이 바뀌면 안 된다.
        self.assertEqual(patchd.DEFAULT_SETTINGS["caution"]["name_prefixes"], [])

    def test_full_file(self):
        data = {"local_node": "mgmt", "proxy_node": "edge", "timezone": "Asia/Seoul",
                "cli_image": "docker:29.10.1-cli@sha256:" + "a" * 64,
                "caution": {"name_prefixes": ["shop-gw", "blog.web"], "image_contains": ["oauth2-proxy", "a/b"]},
                "telegram_env": "~/.config/bot/tg.env",
                "health_units": ["fail2ban", "nginx_proxy"], "health_nft_table": "geo_filter",
                "stop_protect": ["secdash-web", "login-gate"]}
        self.assertEqual(self.load(data), data)

    def test_stop_protect_null_empty_and_list(self):
        self.assertIsNone(self.load({})["stop_protect"])  # 키가 없으면 중지 기능이 꺼진다.
        self.assertIsNone(self.load({"stop_protect": None})["stop_protect"])
        self.assertEqual(self.load({"stop_protect": []})["stop_protect"], [])  # 빈 목록은 켜짐이다.
        self.assertEqual(self.load({"stop_protect": ["a", "b.c-d_e"]})["stop_protect"], ["a", "b.c-d_e"])
        self.assertEqual(self.load({"stop_protect": ["x"] * 50})["stop_protect"], ["x"] * 50)

    def test_stop_protect_checks(self):
        for bad in ("web", {"a": 1}, 5, ["bad name"], [1], ["a/b"], ["-x"], [""], ["a\n"], ["x"] * 51, [None]):
            with self.subTest(bad=bad):
                self.bad({"stop_protect": bad})

    def test_partial_file_keeps_other_defaults(self):
        got = self.load({"local_node": "mgmt", "caution": {"image_contains": ["x"]}})
        self.assertEqual(got["local_node"], "mgmt")
        self.assertEqual((got["proxy_node"], got["timezone"], got["cli_image"]), (None, "UTC", None))
        self.assertEqual(got["caution"], {"name_prefixes": [], "image_contains": ["x"]})
        self.assertEqual(self.load({"local_node": None})["local_node"], None)

    def test_broken_files_raise(self):
        self.bad("{broken")
        self.bad("[]")
        self.bad('"text"')
        self.bad({"unknown": 1})
        self.bad({"caution": {"names": []}})

    def test_value_checks(self):
        for value in ("Mgmt", "mgmt_1", "-a", "", "a" * 33, 5, True, ["a"]):
            with self.subTest(local_node=value):
                self.bad({"local_node": value})
            with self.subTest(proxy_node=value):
                self.bad({"proxy_node": value})
        for value in ("Nowhere/Land", "", 5, None, ["UTC"]):
            with self.subTest(timezone=value):
                self.bad({"timezone": value})
        for value in ("a b", "", "-x", 5, "x" * 300):
            with self.subTest(cli_image=value):
                self.bad({"cli_image": value})
        for value in ("x", 5, None, []):
            with self.subTest(caution=value):
                self.bad({"caution": value})
        for key in ("name_prefixes", "image_contains"):
            for value in ("x", {"a": 1}, [""], ["bad word"], ["x" * 65], [5], ["a;b"], None):
                with self.subTest(key=key, value=value):
                    self.bad({"caution": {key: value}})

    def test_health_value_checks(self):
        for value in ("fail2ban", {"a": 1}, None, [""], ["a b"], ["a;b"], ["$(id)"], ["a'b"], ["x" * 65], [5], [["a"]],
                      ["u%d" % i for i in range(11)],
                      # parse_health가 읽지 못하는 모양과 출력 키가 겹치는 예약 이름이다.
                      ["getty@tty1"], ["a-b"], ["a.service"], ["Fail2ban"], ["docker"], ["geo"], ["boot_id"], ["sshd"]):
            with self.subTest(health_units=value):
                self.bad({"health_units": value})
        for value in ("a-b", "a b", "", "x" * 33, "a;b", "a'b", 5, ["a"]):
            with self.subTest(health_nft_table=value):
                self.bad({"health_nft_table": value})
        got = self.load({"health_units": ["u%d" % i for i in range(10)], "health_nft_table": "a_B1"})
        self.assertEqual((len(got["health_units"]), got["health_nft_table"]), (10, "a_B1"))
        self.assertEqual(self.load({"health_units": [], "health_nft_table": None})["health_units"], [])

    def test_error_message_does_not_echo_values(self):
        self.path.write_text('{"local_node": "SECRET-VALUE"', encoding="utf-8")
        with self.assertRaises(patchd.SettingsError) as cm:
            patchd.load_settings(self.path)
        self.assertNotIn("SECRET-VALUE", str(cm.exception))

    def test_apply_settings_replaces_in_place(self):
        same = patchd.SETTINGS
        patchd.apply_settings({"local_node": "mgmt", "proxy_node": None, "timezone": "UTC", "cli_image": None,
                               "caution": {"name_prefixes": [], "image_contains": []}})
        self.assertIs(patchd.SETTINGS, same)
        self.assertEqual(patchd.SETTINGS["local_node"], "mgmt")

    def test_import_does_not_read_the_file(self):
        import subprocess
        code = "import sys; sys.path.insert(0, %r); import patchd; print(patchd.SETTINGS['local_node'])" % str(
            Path(patchd.__file__).resolve().parent)
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual((out.returncode, out.stdout.strip()), (0, "None"))

    def test_local_node_must_not_overlap_ssh_nodes(self):
        assets = {"ssh_nodes": [{"id": "web1", "ssh": "deploy@h1"}], "nodes": [{"id": "web1"}, {"id": "mgmt"}]}
        patchd.check_local_node(assets)  # local_node가 null이면 통과한다.
        with mock.patch.dict(patchd.SETTINGS, {"local_node": "mgmt"}):
            patchd.check_local_node(assets)  # ssh가 없는 노드와 같은 이름은 괜찮다.
        with mock.patch.dict(patchd.SETTINGS, {"local_node": "web1"}):
            with self.assertRaises(patchd.SettingsError) as cm:
                patchd.check_local_node(assets)
            self.assertIn("web1", str(cm.exception))

    def test_load_assets_checks_overlap_and_main_exits_2(self):
        import contextlib
        import io
        assets_path = Path(self._tmp.name) / "assets.yml"
        assets_path.write_text("nodes:\n  - id: web1\n    ssh: deploy@192.0.2.20\n", encoding="utf-8")
        self.path.write_text('{"local_node": "web1"}', encoding="utf-8")
        real = patchd.load_assets
        with mock.patch.object(patchd, "SETTINGS_PATH", self.path), \
                mock.patch.object(patchd, "load_assets", lambda: real(assets_path)):
            patchd.apply_settings(patchd.load_settings())
            with self.assertRaises(patchd.SettingsError):
                real(assets_path)
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = patchd.main(["--state-dir", self._tmp.name, "images"])
        self.assertEqual(rc, 2)
        self.assertIn("web1", err.getvalue())
        self.assertFalse((Path(self._tmp.name) / "images.json").exists())

    def test_main_stops_with_2_on_broken_settings(self):
        import contextlib
        import io
        self.path.write_text("{broken", encoding="utf-8")
        err = io.StringIO()
        with mock.patch.object(patchd, "SETTINGS_PATH", self.path), \
                mock.patch.object(patchd, "cmd_scan", side_effect=AssertionError("실행하면 안 된다")), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()) as out:
            rc = patchd.main(["--state-dir", self._tmp.name, "scan"])
        self.assertEqual(rc, 2)
        self.assertIn("설정 오류", err.getvalue())
        self.assertNotIn("시작", out.getvalue())


class NotifyTest(unittest.TestCase):
    PATCH = {"generated_at": 1000, "nodes": {
        "web1": {"scan_ok": True, "reboot_required": True, "reboot_pkgs": ["linux-image"], "pending": {"security": 0}},
        "db1": {"scan_ok": False, "error": "timeout"},
        "arm": {"scan_ok": True, "reboot_required": False, "pending": {"security": 2}}}}
    KEV = {"items": [{"cve": "CVE-2026-1", "vendor": "OpenBSD", "product": "OpenSSH", "matched": True},
                     {"cve": "CVE-2026-2", "vendor": "X", "product": "Y", "matched": False}]}

    def test_alerts(self):
        keys = [k for k, _ in patchd.build_alerts(self.PATCH, self.KEV, 1100)]
        self.assertEqual(keys, ["sec:arm:2", "scan_fail:db1", "kev:CVE-2026-1"])

    def test_stale(self):
        keys = [k for k, _ in patchd.build_alerts({"generated_at": 1000, "nodes": {}}, {}, 1000 + 40 * 3600)]
        self.assertEqual(keys, ["stale"])

    def test_dedup_and_repeat(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            (sd / "patch.json").write_text(json.dumps(self.PATCH))
            (sd / "kev.json").write_text(json.dumps(self.KEV))
            sent = []
            send = lambda text, creds, buttons=None: sent.append(text)
            loader = lambda: ("1:a", "2")
            self.assertEqual(patchd.cmd_notify(sd, now=lambda: 1100, send=send, creds_loader=loader), 0)
            self.assertEqual(len(sent), 2)  # 알림 1건과 재부팅 승인 요청 1건
            patchd.cmd_notify(sd, now=lambda: 1200, send=send, creds_loader=loader)
            self.assertEqual(len(sent), 2)  # 같은 일은 다시 보내지 않는다
            patchd.cmd_notify(sd, now=lambda: 1100 + patchd.NOTIFY_REPEAT_SECONDS + 5, send=send, creds_loader=loader)
            self.assertEqual(len(sent), 3)  # 7일 뒤 알림만 다시 간다(승인 요청은 대기 중이라 그대로)

    def test_send_failure_keeps_unsent(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            (sd / "patch.json").write_text(json.dumps(self.PATCH))
            def boom(text, creds, buttons=None):
                raise RuntimeError("x")
            self.assertEqual(patchd.cmd_notify(sd, now=lambda: 1100, send=boom, creds_loader=lambda: ("1:a", "2")), 1)
            self.assertFalse((sd / "notified.json").exists())

    def test_creds_parse(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            p.write_text("TELEGRAM_BOT_TOKEN=123:abc_DEF-9\nTELEGRAM_CHAT_ID='456'\n")
            self.assertEqual(patchd.load_tg_credentials(p), ("123:abc_DEF-9", "456"))
            p.write_text("TELEGRAM_BOT_TOKEN=bad\nTELEGRAM_CHAT_ID=1\n")
            with self.assertRaises(ValueError):
                patchd.load_tg_credentials(p)

    def test_tg_env_path_order(self):
        # 환경 변수가 먼저이고 그다음 설정의 telegram_env, 둘 다 없으면 기본 경로다. 설정 값의 ~는 홈으로 푼다.
        saved = dict(patchd.SETTINGS)
        try:
            with mock.patch.dict("os.environ", {}, clear=False):
                os.environ.pop("SECDASH_TG_ENV", None)
                patchd.SETTINGS["telegram_env"] = None
                self.assertEqual(patchd.tg_env_path(), patchd.TG_ENV_DEFAULT)
                patchd.SETTINGS["telegram_env"] = "~/bot/tg.env"
                self.assertEqual(patchd.tg_env_path(), Path(os.path.expanduser("~/bot/tg.env")))
                os.environ["SECDASH_TG_ENV"] = "/srv/tg.env"
                self.assertEqual(patchd.tg_env_path(), Path("/srv/tg.env"))
        finally:
            patchd.SETTINGS.clear()
            patchd.SETTINGS.update(saved)

    def test_unconfigured_telegram_skips_notify_quietly(self):
        # 텔레그램 설정이 없으면 알림을 보내지 않고 오류도 아니다. sent는 쓰지 않아 설정 뒤에 다시 알릴 수 있다.
        def unconfigured():
            raise patchd.TelegramNotConfigured("없음")
        send = mock.Mock()
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            (sd / "patch.json").write_text(json.dumps(self.PATCH))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = patchd.cmd_notify(sd, now=lambda: 1100, send=send, creds_loader=unconfigured)
            self.assertEqual(rc, 0)
            self.assertFalse((sd / "notified.json").exists())
            send.assert_not_called()
            self.assertIn("[notify] 텔레그램 설정이 없어 알림을 보내지 않습니다 (알릴 일 2건)", out.getvalue())
            self.assertEqual(err.getvalue(), "")

    def test_unconfigured_telegram_records_reboot_request_as_pending(self):
        def unconfigured():
            raise patchd.TelegramNotConfigured("없음")
        send = mock.Mock()
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = patchd.request_reboots(sd, self.PATCH, 1100, send, unconfigured)
                again = patchd.request_reboots(sd, self.PATCH, 1200, send, unconfigured)
            self.assertEqual((rc, again), (0, 0))
            send.assert_not_called()
            reqs = json.loads((sd / "requests.json").read_text())["requests"]
            self.assertEqual(len(reqs), 1)  # 두 번째 호출은 pending이라 건너뛴다.
            rid, req = next(iter(reqs.items()))
            self.assertEqual((req["node"], req["status"]), ("web1", "pending"))
            self.assertIn("[request] web1 재부팅이 필요합니다. 텔레그램 설정이 없어 승인 요청을 보내지 않았습니다. "
                          "승인하려면 state/approvals/%s.json에 {\"decision\": \"approve\"}를 쓰세요" % rid, out.getvalue())
            self.assertEqual(err.getvalue(), "")

    def test_other_credential_errors_still_fail_reboot_request(self):
        def broken():
            raise ValueError("형식")
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            with contextlib.redirect_stderr(io.StringIO()):
                rc = patchd.request_reboots(sd, self.PATCH, 1100, mock.Mock(), broken)
            self.assertEqual(rc, 1)
            self.assertFalse((sd / "requests.json").exists())

    def test_load_tg_credentials_default_path_missing_is_not_configured(self):
        with tempfile.TemporaryDirectory() as d:
            env = {k: v for k, v in os.environ.items() if k != "SECDASH_TG_ENV"}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.dict(patchd.SETTINGS, {"telegram_env": None}), \
                    mock.patch.object(patchd, "TG_ENV_DEFAULT", Path(d) / "없는" / "telegram.env"):
                with self.assertRaises(patchd.TelegramNotConfigured):
                    patchd.load_tg_credentials()
                # 기본 경로에 파일이 있으면 읽는다.
                default = Path(d) / "telegram.env"
                default.write_text("TELEGRAM_BOT_TOKEN=123:abc\nTELEGRAM_CHAT_ID=4\n")
                with mock.patch.object(patchd, "TG_ENV_DEFAULT", default):
                    self.assertEqual(patchd.load_tg_credentials(), ("123:abc", "4"))

    def test_load_tg_credentials_explicit_path_missing_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            missing = str(Path(d) / "없음.env")
            env = {k: v for k, v in os.environ.items() if k != "SECDASH_TG_ENV"}
            with mock.patch.object(patchd, "TG_ENV_DEFAULT", Path(d) / "default.env"):
                with mock.patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(FileNotFoundError):
                        patchd.load_tg_credentials(Path(missing))
                    with mock.patch.dict(patchd.SETTINGS, {"telegram_env": missing}):
                        with self.assertRaises(FileNotFoundError):
                            patchd.load_tg_credentials()
                with mock.patch.dict(os.environ, {**env, "SECDASH_TG_ENV": missing}, clear=True), \
                        mock.patch.dict(patchd.SETTINGS, {"telegram_env": None}):
                    with self.assertRaises(FileNotFoundError):
                        patchd.load_tg_credentials()

    def test_settings_telegram_env_checked(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "patchd.json"
            p.write_text(json.dumps({"telegram_env": "~/x.env"}))
            self.assertEqual(patchd.load_settings(p)["telegram_env"], "~/x.env")
            for bad in (5, "", "a\nb"):
                p.write_text(json.dumps({"telegram_env": bad}))
                with self.assertRaises(patchd.SettingsError):
                    patchd.load_settings(p)

    def test_send_error_hides_token(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("https://api.telegram.org/bot123:SECRET/x")):
            with self.assertRaises(RuntimeError) as cm:
                patchd.send_telegram("hi", ("123:SECRET", "1"))
        self.assertNotIn("SECRET", str(cm.exception))


class HealthScriptTest(unittest.TestCase):
    """재부팅 전후 점검 스크립트가 설정에서 만들어지는지 본다."""

    def setUp(self):
        patcher = mock.patch.dict(patchd.SETTINGS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_has_no_unit_loop_and_no_nft_line(self):
        patchd.apply_settings(patchd.DEFAULT_SETTINGS)
        text = patchd.health_script()
        self.assertNotIn("for u in", text)
        self.assertNotIn("systemctl", text)
        self.assertNotIn("nft", text)
        self.assertNotIn("geo", text)
        self.assertIn("boot_id=", text)
        self.assertIn("docker=", text)

    def test_configured_units_and_table(self):
        patchd.SETTINGS.update(health_units=["fail2ban", "nginx"], health_nft_table="geo_filter")
        text = patchd.health_script()
        self.assertIn("for u in fail2ban nginx; do", text)
        self.assertIn("nft list table inet geo_filter ", text)
        self.assertIn("geo=yes", text)

    def test_only_table_or_only_units(self):
        patchd.SETTINGS.update(health_units=["a"], health_nft_table=None)
        self.assertIn("for u in a; do", patchd.health_script())
        self.assertNotIn("geo", patchd.health_script())
        patchd.SETTINGS.update(health_units=[], health_nft_table="t1")
        self.assertNotIn("for u in", patchd.health_script())
        self.assertIn("nft list table inet t1 ", patchd.health_script())

    def test_values_are_shell_quoted(self):
        patchd.SETTINGS.update(health_units=["a;b", "c d"], health_nft_table="x;y")
        text = patchd.health_script()
        self.assertIn("for u in 'a;b' 'c d'; do", text)
        self.assertIn("inet 'x;y' ", text)

    def test_patch_health_script_appends_sshd_check(self):
        patchd.SETTINGS.update(health_units=["fail2ban"], health_nft_table=None)
        text = patchd.patch_health_script()
        self.assertTrue(text.startswith(patchd.health_script()))
        self.assertTrue(text.rstrip().endswith("echo sshd=bad; fi"))

    def test_summary_follows_settings(self):
        after = {"docker": "4", "fail2ban": "active", "geo": "yes"}
        patchd.SETTINGS.update(health_units=["fail2ban"], health_nft_table="geo_filter")
        self.assertEqual(patchd.health_summary(after), "docker 4, fail2ban active, geo yes")
        patchd.SETTINGS.update(health_units=[], health_nft_table=None)
        self.assertEqual(patchd.health_summary(after), "docker 4")


class ApprovalTest(unittest.TestCase):
    ASSETS = {"ssh_nodes": [{"id": "web1", "ssh": "u@1.2.3.4"}, {"id": "db1", "ssh": "u@1.2.3.5"}]}
    PATCH = {"nodes": {"web1": {"scan_ok": True, "reboot_required": True, "reboot_pkgs": ["k"], "pending": {}}}}

    def setUp(self):
        patcher = mock.patch.dict(patchd.SETTINGS, {"health_units": ["fail2ban", "nginx"], "health_nft_table": "geo_filter"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.td = tempfile.TemporaryDirectory()
        self.sd = Path(self.td.name)
        self.sent = []
        self.send = lambda text, creds, buttons=None: self.sent.append((text, buttons))
        self.loader = lambda: ("1:a", "2")

    def tearDown(self):
        self.td.cleanup()

    def request(self, t=1000):
        patchd.request_reboots(self.sd, self.PATCH, t, self.send, self.loader)
        reqs = json.loads((self.sd / "requests.json").read_text())["requests"]
        return next(iter(reqs))

    def decide(self, rid, decision):
        (self.sd / "approvals").mkdir(exist_ok=True)
        (self.sd / "approvals" / (rid + ".json")).write_text(json.dumps({"decision": decision}))

    def run_approvals(self, scan_reboot=True, reboot=None, t=1100):
        runner = lambda alias: "@@BEGIN reboot\n%s\n" % ("yes" if scan_reboot else "no")
        with mock.patch.object(patchd, "scan_node", return_value={"scan_ok": True, "reboot_required": scan_reboot}):
            return patchd.cmd_approvals(self.sd, self.ASSETS, now=lambda: t, send=self.send, active_units=lambda alias: [],
                                        creds_loader=self.loader, alias_of=lambda i, s: i,
                                        runner=runner, reboot=reboot or (lambda a: (True, "ok")))

    def status(self, rid):
        return json.loads((self.sd / "requests.json").read_text())["requests"][rid]["status"]

    def test_approvals_tell_is_silent_without_telegram(self):
        rid = self.request()
        self.decide(rid, "approve")
        def unconfigured():
            raise patchd.TelegramNotConfigured("없음")
        self.loader = unconfigured
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.run_approvals()
        self.assertEqual(self.status(rid), "done")
        self.assertEqual(err.getvalue(), "")

    def test_request_has_buttons_and_is_sent_once(self):
        rid = self.request()
        text, buttons = self.sent[0]
        self.assertEqual([b[1] for b in buttons], ["sd:ok:" + rid, "sd:no:" + rid])
        patchd.request_reboots(self.sd, self.PATCH, 1200, self.send, self.loader)
        self.assertEqual(len(self.sent), 1)

    def test_approve_reboots(self):
        rid = self.request()
        calls = []
        self.decide(rid, "approve")
        self.assertEqual(self.run_approvals(reboot=lambda a: calls.append(a) or (True, "ok")), 0)
        self.assertEqual(calls, ["web1"])
        self.assertEqual(self.status(rid), "done")

    def test_hold_does_not_reboot_and_no_reask_for_7_days(self):
        rid = self.request()
        self.decide(rid, "hold")
        calls = []
        self.run_approvals(reboot=lambda a: calls.append(a) or (True, "ok"))
        self.assertEqual(calls, [])
        self.assertEqual(self.status(rid), "held")
        n = len(self.sent)
        patchd.request_reboots(self.sd, self.PATCH, 1100 + 3600, self.send, self.loader)
        self.assertEqual(len(self.sent), n)
        patchd.request_reboots(self.sd, self.PATCH, 1100 + patchd.HELD_REPEAT + 5, self.send, self.loader)
        self.assertEqual(len(self.sent), n + 1)

    def test_expires_after_24h(self):
        rid = self.request()
        self.run_approvals(t=1000 + patchd.REQUEST_TTL + 1)
        self.assertEqual(self.status(rid), "expired")

    def test_cancel_when_no_longer_needed(self):
        rid = self.request()
        self.decide(rid, "approve")
        calls = []
        self.run_approvals(scan_reboot=False, reboot=lambda a: calls.append(a) or (True, "ok"))
        self.assertEqual(calls, [])
        self.assertEqual(self.status(rid), "cancelled")

    def test_failure_is_reported_and_stops(self):
        rid = self.request()
        self.decide(rid, "approve")
        self.assertEqual(self.run_approvals(reboot=lambda a: (False, "geo: yes → no")), 1)
        self.assertEqual(self.status(rid), "failed")
        self.assertIn("실패", self.sent[-1][0])

    def test_paused_sends_no_request(self):
        (self.sd / "patch-paused").write_text("")
        patchd.request_reboots(self.sd, self.PATCH, 1000, self.send, self.loader)
        self.assertEqual(self.sent, [])

    def test_bad_request_id_ignored(self):
        (self.sd / "requests.json").write_text(json.dumps({"requests": {"../x": {"node": "web1", "status": "pending", "created": 1000}}}))
        self.decide("../x", "approve")
        self.run_approvals()
        self.assertEqual(json.loads((self.sd / "requests.json").read_text())["requests"]["../x"]["status"], "pending")

    def test_health_diff_and_parse(self):
        b = patchd.parse_health("boot_id=a\nfail2ban=active\ndocker=7\ngeo=yes\nbad line\nx=$(rm)\n")
        self.assertEqual(b, {"boot_id": "a", "fail2ban": "active", "docker": "7", "geo": "yes"})
        a = dict(b, boot_id="b", docker="5")
        self.assertEqual(patchd.health_diff(b, a), ["docker: 7 → 5"])

    def test_do_reboot_waits_for_new_boot(self):
        outs = iter(["boot_id=a\ndocker=3\n", "", Exception("down"), "boot_id=b\ndocker=3\n"])
        def ssh(alias, cmd, stdin=None, timeout=60):
            if cmd != "sh -s":
                return ""
            v = next(outs)
            if isinstance(v, Exception):
                raise v
            return v
        clock = [0]
        ok, msg = patchd.do_reboot("web1", ssh=ssh, sleep=lambda s: clock.__setitem__(0, clock[0] + s), now=lambda: clock[0])
        self.assertTrue(ok, msg)
        self.assertEqual(msg, "재부팅 전과 같은 상태입니다 (docker 3, fail2ban None, nginx None, geo None)")


if __name__ == "__main__":
    unittest.main(verbosity=1)
