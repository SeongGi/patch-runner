"""patchd의 조회 확장(assets 읽기, apt 필드, 상태 잠금, 컨테이너 이미지 조회)을 검증한다. 네트워크와 ssh를 쓰지 않는다.

실행: python3 -I scripts/tests/test_patchd_images.py
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "patch"))
import patchd  # noqa: E402

# 이 파일의 시험은 로컬 노드 mgmt와 gateway 접두사의 주의 판정을 쓴다(실제 설정 파일에는 기대지 않는다).
TEST_SETTINGS = {"local_node": "mgmt", "proxy_node": "edge", "timezone": "Asia/Seoul", "cli_image": None,
                 "caution": {"name_prefixes": ["gateway"], "image_contains": ["oauth2-proxy"]}}
_settings_patch = mock.patch.dict(patchd.SETTINGS, TEST_SETTINGS)


def setUpModule():
    _settings_patch.start()


def tearDownModule():
    _settings_patch.stop()


def real_assets_path() -> Path:
    """config/assets.yml이 있으면 그것을 없으면 공개판의 예시 파일을 돌려준다."""
    config = Path(__file__).resolve().parent.parent.parent / "config"
    return config / "assets.yml" if (config / "assets.yml").exists() else config / "assets.example.yml"


D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
ID1 = "sha256:" + "1" * 64
ID2 = "sha256:" + "2" * 64
ID3 = "sha256:" + "3" * 64
ID4 = "sha256:" + "4" * 64
HASH = "c" * 64


def cline(name, image, image_id, project="", service="", wdir="", files="", state="running", restarts=0,
          health="none", chash=HASH):
    return "|".join(["/" + name, image, image_id, state, str(restarts), health, project, service, wdir, files, chash])


def output(containers, images, docker="yes", host_files=()):
    return "@@BEGIN docker\n%s\n@@BEGIN containers\n%s\n@@BEGIN images\n%s\n@@BEGIN host_files\n%s\n@@END\n" % (
        docker, "\n".join(containers), "\n".join("%s|%s" % (k, json.dumps(v)) for k, v in images.items()),
        "\n".join(host_files))


class AssetsExtendTest(unittest.TestCase):
    TEXT = """\
nodes:
  - id: nas
    ssh: u@1.2.3.4
    schedule: {start: "09:00", end: "11:00"}
  - id: sensor
    powered: false
  - id: ha
domains:
  - {name: a.example.com, upstream: "192.0.2.20:8081", node: mgmt, auth: oauth2}
  - {name: b.example.com, node: db1, auth: public}
  - {name: bad_name, node: x}
"""

    def test_nodes_and_domains(self):
        a = patchd.parse_assets(self.TEXT)
        byid = {n["id"]: n for n in a["nodes"]}
        self.assertTrue(byid["nas"]["schedule"])
        self.assertIs(byid["sensor"]["powered"], False)
        self.assertNotIn("schedule", byid["ha"])
        self.assertEqual(a["domains"], [
            {"name": "a.example.com", "node": "mgmt", "upstream": "192.0.2.20:8081", "auth": "oauth2"},
            {"name": "b.example.com", "node": "db1", "upstream": "", "auth": "public"}])

    def test_real_assets(self):
        # 공개판에는 assets.yml이 없어 예시 파일을 읽는다.
        a = patchd.load_assets(real_assets_path())
        # 실제 assets.yml은 환경마다 달라 노드와 도메인 이름 대신 읽은 결과의 모양만 본다.
        self.assertTrue(a["nodes"])
        self.assertTrue(all(n["id"] for n in a["nodes"]))
        self.assertTrue(a["domains"])
        for d in a["domains"]:
            self.assertRegex(d["name"], r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
            self.assertEqual(sorted(d), ["auth", "name", "node", "upstream"])


class AptFieldsTest(unittest.TestCase):
    BASE = "@@BEGIN os\napt\n@@BEGIN kernel\n6.8.0\n@@BEGIN reboot\nno\n"

    def test_installed_and_auto_reboot(self):
        n = patchd.parse_remote(self.BASE + "@@BEGIN uu_installed\ninstall ok installed\n\n"
                                '@@BEGIN auto_reboot\nUnattended-Upgrade::Automatic-Reboot "true";\n@@END\n')
        self.assertTrue(n["uu_installed"])
        self.assertTrue(n["auto_reboot"])

    def test_not_installed_and_commented(self):
        n = patchd.parse_remote(self.BASE + "@@BEGIN uu_installed\ndeinstall ok config-files\n"
                                '@@BEGIN auto_reboot\n//Unattended-Upgrade::Automatic-Reboot "true";\n'
                                'Unattended-Upgrade::Automatic-Reboot-Time "02:00";\n@@END\n')
        self.assertFalse(n["uu_installed"])
        self.assertFalse(n["auto_reboot"])

    def test_remote_script_has_new_sections(self):
        self.assertIn("dpkg-query -W -f='${Status}' unattended-upgrades", patchd.REMOTE_SCRIPT)
        self.assertIn("Unattended-Upgrade::Automatic-Reboot", patchd.REMOTE_SCRIPT)
        self.assertIn("@@BEGIN uu_log", patchd.REMOTE_SCRIPT)  # 기존 구역은 그대로다.


class StateLockTest(unittest.TestCase):
    def test_second_holder_times_out(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            with patchd.state_lock(sd):
                ticks = iter(range(100))
                with self.assertRaises(TimeoutError):
                    with patchd.state_lock(sd, wait=1, sleep=lambda s: None, clock=lambda: next(ticks)):
                        pass
            with patchd.state_lock(sd, wait=0):  # 놓은 뒤에는 얻는다.
                pass

    def test_merge_node_keeps_others(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "patch.json").write_text(json.dumps({"generated_at": 5, "nodes": {"a": {"x": 1}, "b": {"x": 2}}}))
            patchd.merge_node(sd, "patch.json", "a", {"x": 9}, now=lambda: 100)
            data = json.loads((sd / "patch.json").read_text())
            self.assertEqual(data["nodes"], {"a": {"x": 9}, "b": {"x": 2}})
            self.assertEqual(data["generated_at"], 5)

    def test_rescan_node_merges_one(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "patch.json").write_text(json.dumps({"generated_at": 5, "nodes": {"b": {"scan_ok": True, "marker": 1}}}))
            runner = lambda alias: "@@BEGIN os\napt\n@@BEGIN reboot\nyes\n@@END\n"
            r = patchd.rescan_node(sd, {"id": "a", "ssh": "u@h"}, runner, lambda i, t: t, now=lambda: 100)
            self.assertTrue(r["reboot_required"])
            data = json.loads((sd / "patch.json").read_text())
            self.assertEqual(sorted(data["nodes"]), ["a", "b"])
            self.assertEqual(data["nodes"]["b"]["marker"], 1)

    def test_cmd_scan_still_writes(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            assets = {"ssh_nodes": [{"id": "a", "ssh": "u@h"}]}
            runner = lambda alias: "@@BEGIN os\napt\n@@END\n"
            rc = patchd.cmd_scan(sd, assets, runner, lambda i, t: t, now=lambda: 7)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads((sd / "patch.json").read_text())["generated_at"], 7)


class RefTest(unittest.TestCase):
    def test_parse_image_ref(self):
        p = patchd.parse_image_ref
        self.assertEqual(p("eclipse-mosquitto:2"), ("registry-1.docker.io", "library/eclipse-mosquitto", "2", ""))
        self.assertEqual(p("grafana/grafana"), ("registry-1.docker.io", "grafana/grafana", "latest", ""))
        self.assertEqual(p("docker.io/library/redis:7"), ("registry-1.docker.io", "library/redis", "7", ""))
        self.assertEqual(p("ghcr.io/a/b:Main"), ("ghcr.io", "a/b", "Main", ""))
        self.assertEqual(p("localhost:5000/x:1"), ("localhost:5000", "x", "1", ""))
        self.assertEqual(p("redis@" + D1), ("registry-1.docker.io", "library/redis", "latest", D1))
        self.assertIsNone(p("bad ref"))
        self.assertIsNone(p("x;rm"))


class FakeHttp:
    """레지스트리 응답을 흉내 낸다. routes는 (method, url, 토큰 유무) -> (상태, 헤더, 본문)이다."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, headers):
        auth = "Authorization" in headers
        self.calls.append((method, url, auth, headers))
        return self.routes.get((method, url, auth), (404, {}, b""))


HUB_URL = "https://registry-1.docker.io/v2/library/eclipse-mosquitto/manifests/2"
TOKEN_URL = ("https://auth.docker.io/token?scope=repository%3Alibrary%2Feclipse-mosquitto%3Apull"
             "&service=registry.docker.io")


def hub_routes(digest):
    return {
        ("HEAD", HUB_URL, False): (401, {"www-authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}, b""),
        ("GET", TOKEN_URL, False): (200, {}, b'{"token": "tok123"}'),
        ("HEAD", HUB_URL, True): (200, {"docker-content-digest": digest}, b""),
    }


class RegistryTest(unittest.TestCase):
    def test_token_flow(self):
        http = FakeHttp(hub_routes(D1))
        self.assertEqual(patchd.fetch_digest(http, "registry-1.docker.io", "library/eclipse-mosquitto", "2"), D1)
        self.assertEqual([c[0] for c in http.calls], ["HEAD", "GET", "HEAD"])
        self.assertIn("application/vnd.oci.image.index.v1+json", http.calls[0][3]["Accept"])
        self.assertEqual(http.calls[2][3]["Authorization"], "Bearer tok123")

    def test_rate_limited_and_rejects_http_realm(self):
        http = FakeHttp({("HEAD", HUB_URL, False): (429, {}, b"")})
        with self.assertRaises(patchd.RateLimited):
            patchd.fetch_digest(http, "registry-1.docker.io", "library/eclipse-mosquitto", "2")
        bad = FakeHttp({("HEAD", HUB_URL, False): (401, {"www-authenticate": 'Bearer realm="http://evil/token"'}, b"")})
        with self.assertRaises(ValueError):
            patchd.fetch_digest(bad, "registry-1.docker.io", "library/eclipse-mosquitto", "2")

    def test_lookup_caches_and_limits_registry(self):
        http = FakeHttp({("HEAD", HUB_URL, False): (429, {}, b"")})
        lookup = patchd.make_lookup(http)
        self.assertEqual(lookup("registry-1.docker.io", "library/eclipse-mosquitto", "2"), ("rate_limited", "", "요청 제한(429)"))
        n = len(http.calls)
        self.assertEqual(lookup("registry-1.docker.io", "library/other", "1"), ("rate_limited", "", "요청 제한(429)"))
        self.assertEqual(len(http.calls), n)  # 같은 레지스트리는 다시 묻지 않는다.


class ParseOutputTest(unittest.TestCase):
    def test_parse(self):
        text = output([cline("web", "nginx:1", ID1, "p", "s", "/srv/x/p", "/srv/x/p/compose.yml,/srv/x/p/o.yml"),
                       cline("bad name!", "nginx:1", ID1), "garbage|line"],
                      {ID1: ["nginx@" + D1, "evil;rm@" + D2]})
        state, containers, digests = patchd.parse_images_output(text)
        self.assertEqual(state, "yes")
        self.assertEqual([c["name"] for c in containers], ["web"])
        self.assertEqual(containers[0]["config_files"], ["/srv/x/p/compose.yml", "/srv/x/p/o.yml"])
        self.assertTrue(containers[0]["compose"])
        self.assertEqual(digests[ID1], ["nginx@" + D1])

    def test_invalid_compose_labels_are_dropped(self):
        c = patchd.parse_container_line(cline("web", "nginx:1", ID1, "p;x", "s", "/w", "/w/c.yml"))
        self.assertFalse(c["compose"])
        self.assertEqual(c["project"], "")

    def test_absent_and_error(self):
        self.assertEqual(patchd.parse_images_output("@@BEGIN docker\nabsent\n@@END\n")[0], "absent")
        self.assertEqual(patchd.parse_images_output("garbage")[0], "error")

    def test_scripts(self):
        local = patchd.images_script(True)
        self.assertIn("D=" + patchd.DOCKER_BIN, local)
        self.assertNotIn("sudo", local.split("@@BEGIN", 1)[0])
        self.assertIn('D="sudo -n docker"', patchd.images_script(False))


class ClassifyTest(unittest.TestCase):
    def containers(self):
        w, f = "/srv/x/p", "/srv/x/p/compose.yml"
        return [
            cline("mq", "eclipse-mosquitto:2", ID1, "iot", "mq", w, f),
            cline("old", "eclipse-mosquitto:2", ID2, "iot", "old", w, f),
            cline("mine", "myapp:dev", ID3, "iot", "mine", w, f),
            cline("edge-portainer", "portainer/portainer-ce:2", ID4),
            cline("gateway", "jc21/nginx-proxy-manager:2", ID4, "stack", "gateway", "/data/portainer/compose/1", "/data/portainer/compose/1/docker-compose.yml"),
            cline("auth", "quay.io/oauth2-proxy/oauth2-proxy:v7", ID4, "web", "auth", w, f),
        ]

    def images(self):
        return {ID1: ["eclipse-mosquitto@" + D1], ID2: ["eclipse-mosquitto@" + D2], ID3: [],
                ID4: ["portainer/portainer-ce@" + D1]}

    def run_classify(self, lookup, host_files=()):
        _, cs, _ = patchd.parse_images_output(output(self.containers(), self.images(), host_files=host_files))
        return {e["name"]: e for e in patchd.classify_containers(cs, self.images(), lookup)}

    def test_portainer_stack_with_compose_file_on_host_can_update(self):
        r = self.run_classify(lambda *a: ("ok", D2, ""), host_files=["/data/portainer/compose/1/docker-compose.yml"])
        self.assertEqual(r["gateway"]["status"], "update_available")
        self.assertIn("Portainer", r["gateway"]["note"])
        self.assertTrue(r["gateway"]["caution"])

    def test_portainer_stack_host_file_must_match_label_exactly(self):
        bad = ["/data/portainer/compose/1/other.yml", "/data/portainer/compose/1/docker-compose.yml;rm"]
        r = self.run_classify(lambda *a: ("ok", D2, ""), host_files=bad)
        self.assertEqual(r["gateway"]["status"], "portainer_stack")

    def test_images_script_checks_host_files_only_under_portainer_dirs(self):
        body = patchd.images_script(False)
        self.assertIn("@@BEGIN host_files", body)
        self.assertIn("/data/compose/*|/data/portainer/compose/*)", body)

    def test_statuses(self):
        def lookup(registry, repo, tag):
            if repo == "library/eclipse-mosquitto":
                return "ok", D1, ""
            return "unknown", "", "연결 실패"
        r = self.run_classify(lookup)
        self.assertEqual(r["mq"]["status"], "up_to_date")
        self.assertEqual(r["old"]["status"], "update_available")
        self.assertEqual(r["mine"]["status"], "local_build")
        self.assertEqual(r["edge-portainer"]["status"], "no_compose")
        self.assertEqual(r["gateway"]["status"], "portainer_stack")
        self.assertTrue(r["gateway"]["caution"])
        self.assertTrue(r["auth"]["caution"])
        self.assertEqual(r["auth"]["status"], "unknown")
        self.assertEqual(r["auth"]["note"], "연결 실패")
        self.assertFalse(r["mq"]["caution"])

    def test_rate_limited_status(self):
        r = self.run_classify(lambda *a: ("rate_limited", "", "요청 제한(429)"))
        self.assertEqual(r["mq"]["status"], "rate_limited")
        self.assertEqual(r["mq"]["note"], "요청 제한(429)")

    def test_public_fields_exclude_paths(self):
        r = self.run_classify(lambda *a: ("ok", D1, ""))
        pub = patchd.public_container(r["mq"])
        self.assertEqual(sorted(pub), ["caution", "image", "image_id", "name", "note", "project", "service", "status"])


class CmdImagesTest(unittest.TestCase):
    ASSETS = {"ssh_nodes": [{"id": "web1", "ssh": "u@1"}, {"id": "db1", "ssh": "u@2"}]}

    def runner(self, node_id, alias):
        if node_id == "web1":
            return "@@BEGIN docker\nabsent\n@@END\n"
        if node_id == "db1":
            raise RuntimeError("ssh 종료 코드 255")
        return output([cline("mq", "eclipse-mosquitto:2", ID1, "iot", "mq", "/srv/x/p", "/srv/x/p/c.yml")],
                      {ID1: ["eclipse-mosquitto@" + D1]})

    def test_writes_images_json(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            http = FakeHttp(hub_routes(D1))
            rc = patchd.cmd_images(sd, self.ASSETS, self.runner, lambda i, t: t, http, now=lambda: 50)
            self.assertEqual(rc, 1)  # db1 조회 실패
            data = json.loads((sd / "images.json").read_text())
            self.assertEqual(data["generated_at"], 50)
            self.assertEqual(sorted(data["nodes"]), ["db1", "mgmt"])  # web1은 Docker가 없어 빠진다.
            self.assertEqual(data["nodes"]["mgmt"]["containers"][0]["status"], "up_to_date")
            self.assertFalse(data["nodes"]["db1"]["scan_ok"])

    def test_rescan_images_node_keeps_others(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "images.json").write_text(json.dumps({"generated_at": 1, "nodes": {"db1": {"scan_ok": True, "marker": 1, "containers": []}}}))
            http = FakeHttp(hub_routes(D2))
            pub = patchd.rescan_images_node(sd, "mgmt", self.ASSETS, self.runner, lambda i, t: t, http, now=lambda: 9)
            self.assertEqual(pub["containers"][0]["status"], "update_available")
            data = json.loads((sd / "images.json").read_text())
            self.assertEqual(data["nodes"]["db1"]["marker"], 1)
            self.assertIn("mgmt", data["nodes"])
            self.assertIsNone(patchd.rescan_images_node(sd, "nope", self.ASSETS, self.runner, lambda i, t: t, http))


def hub_chain(repo, tag, final_status, final_headers=None):
    """토큰을 받은 뒤 마지막 HEAD가 final_status로 끝나는 Docker Hub 응답 묶음이다."""
    url = "https://registry-1.docker.io/v2/%s/manifests/%s" % (repo, tag)
    token = "https://auth.docker.io/token?scope=repository%%3A%s%%3Apull&service=registry.docker.io" % repo.replace("/", "%2F")
    return {
        ("HEAD", url, False): (401, {"www-authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}, b""),
        ("GET", token, False): (200, {}, b'{"token": "t"}'),
        ("HEAD", url, True): (final_status, final_headers or {}, b""),
    }


class RegistrySafetyTest(unittest.TestCase):
    def lookup(self, http, registry="registry-1.docker.io", repo="library/x", tag="1"):
        return patchd.make_lookup(http)(registry, repo, tag)

    def test_not_found_means_local_build(self):
        http = FakeHttp({("HEAD", "https://registry-1.docker.io/v2/library/x/manifests/1", False): (404, {}, b"")})
        self.assertEqual(self.lookup(http), ("local_build", "", "레지스트리에 없음"))

    def test_denied_after_token_means_local_build(self):
        for status in (401, 403):
            http = FakeHttp(hub_chain("library/x", "1", status))
            self.assertEqual(self.lookup(http), ("local_build", "", "레지스트리에 없음"), status)

    def test_other_errors_have_fixed_notes(self):
        http = FakeHttp(hub_chain("library/x", "1", 502))
        self.assertEqual(self.lookup(http), ("unknown", "", "레지스트리 응답 오류 502"))

        def boom(method, url, headers):
            raise urllib.error.URLError("secret detail")
        self.assertEqual(self.lookup(boom), ("unknown", "", "연결 실패"))
        http = FakeHttp(hub_chain("library/x", "1", 200, {}))
        self.assertEqual(self.lookup(http), ("unknown", "", "digest 헤더 없음"))

    def test_registry_outside_allow_list_sends_nothing(self):
        http = FakeHttp({})
        self.assertEqual(self.lookup(http, registry="evil.example", repo="a/b"), ("unknown", "", "허용 목록 밖 레지스트리"))
        self.assertEqual(self.lookup(http, registry="localhost:5000", repo="a"), ("unknown", "", "허용 목록 밖 레지스트리"))
        self.assertEqual(http.calls, [])

    def test_realm_host_is_fixed_per_registry(self):
        def challenge(realm):
            return FakeHttp({("HEAD", "https://ghcr.io/v2/a/b/manifests/1", False): (401, {"www-authenticate": 'Bearer realm="%s"' % realm}, b"")})
        for realm in ("https://evil.example/token", "http://ghcr.io/token", "https://ghcr.io:8443/token",
                      "https://user@ghcr.io/token", "https://auth.docker.io/token"):
            http = challenge(realm)
            self.assertEqual(self.lookup(http, "ghcr.io", "a/b"), ("unknown", "", "허용 목록 밖 레지스트리"), realm)
            self.assertEqual([c[0] for c in http.calls], ["HEAD"])  # 토큰 요청은 나가지 않는다.
        routes = challenge("https://ghcr.io/token").routes
        routes[("GET", "https://ghcr.io/token?scope=repository%3Aa%2Fb%3Apull", False)] = (200, {}, b'{"token": "t"}')
        routes[("HEAD", "https://ghcr.io/v2/a/b/manifests/1", True)] = (200, {"docker-content-digest": D1}, b"")
        self.assertEqual(self.lookup(FakeHttp(routes), "ghcr.io", "a/b"), ("ok", D1, ""))
        lscr = FakeHttp({("HEAD", "https://lscr.io/v2/a/b/manifests/1", False): (401, {"www-authenticate": 'Bearer realm="https://lscr.io/token"'}, b"")})
        self.assertEqual(self.lookup(lscr, "lscr.io", "a/b")[2], "허용 목록 밖 레지스트리")

    def test_registry_http_never_follows_redirects(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError("https://ghcr.io/x", 302, "Found", {"Location": "http://169.254.169.254/"}, None)
        with mock.patch.object(patchd.urllib.request, "build_opener", return_value=opener) as build:
            status, headers, body = patchd.registry_http("HEAD", "https://ghcr.io/x", {})
        self.assertEqual((status, headers["location"], body), (302, "http://169.254.169.254/", b""))
        self.assertIs(build.call_args[0][0], patchd._NoRedirect)
        self.assertIsNone(patchd._NoRedirect().redirect_request(None, None, 302, "", {}, "http://x"))

    def test_pinned_status(self):
        c = cline("pin", "redis@" + D1, ID1, "p", "s", "/srv/x/p", "/srv/x/p/c.yml")
        _, cs, _ = patchd.parse_images_output(output([c], {ID1: ["redis@" + D1]}))
        (e,) = patchd.classify_containers(cs, {ID1: ["redis@" + D1]}, lambda *a: self.fail("조회하면 안 됩니다"))
        self.assertEqual((e["status"], e["note"]), ("pinned", "digest로 고정된 이미지"))

    def test_local_registryless_digest_becomes_local_build_in_classify(self):
        # RepoDigests가 my-app@sha256:... 꼴이어도 레지스트리가 모른다고 답하면 직접 만든 이미지로 본다.
        c = cline("cloud", "my-app", ID1, "p", "s", "/srv/x/p", "/srv/x/p/c.yml")
        _, cs, digests = patchd.parse_images_output(output([c], {ID1: ["my-app@" + D1]}))
        http = FakeHttp(hub_chain("library/my-app", "latest", 401))
        (e,) = patchd.classify_containers(cs, digests, patchd.make_lookup(http))
        self.assertEqual((e["status"], e["note"]), ("local_build", "레지스트리에 없음"))


class MergeTest(unittest.TestCase):
    ASSETS = {"ssh_nodes": [{"id": "a", "ssh": "u@1"}, {"id": "b", "ssh": "u@2"}]}
    RUNNER = staticmethod(lambda alias: "@@BEGIN os\napt\n@@END\n")

    def test_cmd_scan_keeps_node_written_after_start(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "patch.json").write_text(json.dumps({"generated_at": 1, "nodes": {
                "a": {"scan_ok": True, "marker": 1, "scanned_at": 999}, "b": {"scan_ok": True, "scanned_at": 3}}}))
            patchd.cmd_scan(sd, self.ASSETS, self.RUNNER, lambda i, t: t, now=lambda: 7)
            data = json.loads((sd / "patch.json").read_text())
            self.assertEqual(data["nodes"]["a"]["marker"], 1)
            self.assertEqual(data["nodes"]["b"]["scanned_at"], 7)
            self.assertNotIn("marker", data["nodes"]["b"])
            self.assertEqual(data["generated_at"], 7)

    def test_rescan_node_skips_when_file_is_newer(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "patch.json").write_text(json.dumps({"generated_at": 1, "nodes": {"a": {"scan_ok": True, "marker": 1, "scanned_at": 500}}}))
            patchd.rescan_node(sd, {"id": "a", "ssh": "u@1"}, self.RUNNER, lambda i, t: t, now=lambda: 100)
            self.assertEqual(json.loads((sd / "patch.json").read_text())["nodes"]["a"]["marker"], 1)
            patchd.rescan_node(sd, {"id": "a", "ssh": "u@1"}, self.RUNNER, lambda i, t: t, now=lambda: 600)
            self.assertNotIn("marker", json.loads((sd / "patch.json").read_text())["nodes"]["a"])

    def test_cmd_images_keeps_newer_and_stamps(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "images.json").write_text(json.dumps({"generated_at": 1, "nodes": {
                "db1": {"scan_ok": True, "marker": 1, "containers": [], "scanned_at": 999}}}))
            assets = {"ssh_nodes": [{"id": "db1", "ssh": "u@2"}]}

            def runner(node_id, alias):
                if node_id == "db1":
                    raise RuntimeError("ssh 종료 코드 255")
                return "@@BEGIN docker\nyes\n@@BEGIN containers\n@@BEGIN images\n@@END\n"
            patchd.cmd_images(sd, assets, runner, lambda i, t: t, FakeHttp({}), now=lambda: 50)
            data = json.loads((sd / "images.json").read_text())
            self.assertEqual(data["nodes"]["db1"]["marker"], 1)
            self.assertEqual(data["nodes"]["mgmt"]["scanned_at"], 50)
            self.assertEqual(data["generated_at"], 50)

    def test_rescan_images_node_skips_when_newer(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "images.json").write_text(json.dumps({"generated_at": 1, "nodes": {
                "mgmt": {"scan_ok": True, "marker": 1, "containers": [], "scanned_at": 500}}}))
            runner = lambda n, a: "@@BEGIN docker\nyes\n@@BEGIN containers\n@@BEGIN images\n@@END\n"
            patchd.rescan_images_node(sd, "mgmt", {"ssh_nodes": []}, runner, lambda i, t: t, FakeHttp({}), now=lambda: 100)
            self.assertEqual(json.loads((sd / "images.json").read_text())["nodes"]["mgmt"]["marker"], 1)


class StderrTest(unittest.TestCase):
    SECRET = "Permission denied password=hunter2"

    def fake(self):
        return mock.Mock(returncode=255, stdout="", stderr=self.SECRET + "\n")

    def test_run_remote_hides_stderr_from_error_but_logs_it(self):
        buf = io.StringIO()
        with mock.patch.object(patchd.subprocess, "run", return_value=self.fake()), contextlib.redirect_stdout(buf):
            with self.assertRaises(RuntimeError) as cm:
                patchd.run_remote("alias")
        self.assertNotIn("hunter2", str(cm.exception))
        self.assertIn("hunter2", buf.getvalue())

    def test_scan_node_error_is_fixed_text(self):
        with mock.patch.object(patchd.subprocess, "run", return_value=self.fake()), contextlib.redirect_stdout(io.StringIO()):
            r = patchd.scan_node({"id": "a", "ssh": "u@h"}, patchd.run_remote, lambda i, t: t)
        self.assertEqual(r["error"], "RuntimeError: ssh 종료 코드 255")
        alerts = patchd.build_alerts({"generated_at": 100, "nodes": {"a": r}}, {}, 100)
        self.assertFalse(any("hunter2" in a[1] for a in alerts))

    def test_images_script_error_is_fixed_text(self):
        buf = io.StringIO()
        with mock.patch.object(patchd.subprocess, "run", return_value=self.fake()), contextlib.redirect_stdout(buf):
            pub, _ = patchd.scan_images_node("web2", "u@h", patchd.run_images_script, lambda *a: None)
        self.assertEqual(pub["error"], "RuntimeError: 종료 코드 255")
        self.assertIn("hunter2", buf.getvalue())

    def test_safe_error_keeps_only_type_for_other_exceptions(self):
        self.assertEqual(patchd.safe_error(OSError("/secret/path")), "OSError")
        self.assertEqual(patchd.safe_error(RuntimeError("ssh 종료 코드 1")), "RuntimeError: ssh 종료 코드 1")


class OsPackageTest(unittest.TestCase):
    TEXT = """\
software:
  - {name: "OpenSSH", match: ["openssh"], nodes: [web1, db1], os_package: true}
  - {name: "DSM", match: ["synology"], nodes: [nas], os_package: false}
  - {name: "HA", match: ["home assistant"], nodes: [ha]}
"""

    def test_parse_assets(self):
        sw = patchd.parse_assets(self.TEXT)["software"]
        self.assertEqual([x["os_package"] for x in sw], [True, False, False])
        self.assertEqual(sw[0]["nodes"], ["web1", "db1"])
        self.assertEqual(sw[0]["name"], "OpenSSH")

    def test_real_assets(self):
        sw = {x["name"]: x for x in patchd.load_assets(real_assets_path())["software"]}
        self.assertTrue(sw["OpenSSH"]["os_package"])
        self.assertTrue(sw["Linux Kernel"]["os_package"])
        self.assertTrue(sw["OpenSSH"]["nodes"])
        self.assertFalse(any(x["os_package"] for n, x in sw.items() if n not in ("OpenSSH", "Linux Kernel")))
        text = real_assets_path().read_text(encoding="utf-8")
        for name in ("OpenSSH", "Linux Kernel"):  # 한 줄 흐름 매핑을 유지한다.
            line = next(l for l in text.splitlines() if 'name: "%s"' % name in l)
            self.assertTrue(line.startswith("  - {") and line.endswith("os_package: true}"), line)

    def test_build_kev_os_package_field(self):
        sw = patchd.parse_assets(self.TEXT)["software"]
        catalog = {"vulnerabilities": [
            {"cveID": "CVE-2026-0001", "vendorProject": "OpenBSD", "product": "OpenSSH", "dateAdded": "2026-11-20"},
            {"cveID": "CVE-2026-0002", "vendorProject": "Synology", "product": "DSM", "dateAdded": "2026-11-21"},
            {"cveID": "CVE-2026-0003", "vendorProject": "Other", "product": "Thing", "dateAdded": "2026-11-22"},
            {"cveID": "CVE-2026-0004", "vendorProject": "Synology", "product": "OpenSSH DSM", "dateAdded": "2026-11-23"}]}
        items = {i["cve"]: i for i in patchd.build_kev(catalog, sw, patchd.datetime(2026, 11, 30, tzinfo=patchd.timezone.utc))}
        self.assertTrue(items["CVE-2026-0001"]["os_package"])
        self.assertFalse(items["CVE-2026-0002"]["os_package"])
        self.assertFalse(items["CVE-2026-0003"]["os_package"])
        self.assertTrue(items["CVE-2026-0004"]["os_package"])  # 맞은 제품 가운데 하나라도 true면 true다.
        self.assertEqual(items["CVE-2026-0001"]["nodes"], ["db1", "web1"])


class AckAlertTest(unittest.TestCase):
    KEV = {"items": [
        {"cve": "CVE-2024-10441", "matched": True, "vendor": "Synology", "product": "DSM", "nodes": ["nas", "edge"]},
        {"cve": "CVE-2025-00001", "matched": True, "vendor": "V", "product": "P", "nodes": []},
        {"cve": "CVE-2025-00002", "matched": False, "vendor": "V", "product": "Q", "nodes": ["nas"]}]}

    def keys(self, acks):
        return [a[0] for a in patchd.build_alerts({"generated_at": 100, "nodes": {}}, self.KEV, 100, acks=acks)]

    def test_alert_kept_without_or_with_partial_acks(self):
        self.assertEqual(self.keys(None), ["kev:CVE-2024-10441", "kev:CVE-2025-00001"])
        self.assertEqual(self.keys({"nas|CVE-2024-10441": {"at": 1}}), ["kev:CVE-2024-10441", "kev:CVE-2025-00001"])
        self.assertEqual(self.keys({"edge|CVE-2025-00001": {"at": 1}, "nas|CVE-2099-1": {}}),
                         ["kev:CVE-2024-10441", "kev:CVE-2025-00001"])

    def test_alert_dropped_when_every_node_is_acked(self):
        acks = {"nas|CVE-2024-10441": {"at": 1}, "edge|CVE-2024-10441": {"at": 1}}
        self.assertEqual(self.keys(acks), ["kev:CVE-2025-00001"])  # nodes가 비면 조치함이 있을 수 없어 알림을 유지한다.

    def test_cmd_notify_reads_acks_file(self):
        sent = []
        send = lambda text, creds, buttons=None: sent.append(text)
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "kev.json").write_text(json.dumps({"items": self.KEV["items"][:1]}))
            (sd / "patch.json").write_text(json.dumps({"generated_at": 100, "nodes": {}}))
            with contextlib.redirect_stdout(io.StringIO()):
                patchd.cmd_notify(sd, now=lambda: 100, send=send, creds_loader=lambda: ("1:a", "2"))
                self.assertEqual(len(sent), 1)
                self.assertIn("CVE-2024-10441", sent[0])
                (sd / "notified.json").unlink()
                (sd / "vuln-acks.json").write_text(json.dumps({"acks": {
                    "nas|CVE-2024-10441": {"at": 1}, "edge|CVE-2024-10441": {"at": 1}}}))
                patchd.cmd_notify(sd, now=lambda: 100, send=send, creds_loader=lambda: ("1:a", "2"))
            self.assertEqual(len(sent), 1)  # 모두 조치함이라 새로 알리지 않는다.
            (sd / "vuln-acks.json").write_text("not json")  # 깨진 파일은 조치함 없음으로 본다.
            with contextlib.redirect_stdout(io.StringIO()):
                patchd.cmd_notify(sd, now=lambda: 100, send=send, creds_loader=lambda: ("1:a", "2"))
            self.assertEqual(len(sent), 2)


class SettingsEffectTest(unittest.TestCase):
    """설정 값(local_node, caution)이 이미지 조회에 미치는 영향이다."""
    ASSETS = {"ssh_nodes": [{"id": "web1", "ssh": "u@1"}]}

    def test_images_nodes_without_local_node(self):
        self.assertEqual(patchd.images_nodes(self.ASSETS), [("mgmt", None), ("web1", "u@1")])
        with mock.patch.dict(patchd.SETTINGS, {"local_node": None}):
            self.assertEqual(patchd.images_nodes(self.ASSETS), [("web1", "u@1")])

    def test_cmd_images_skips_local_when_null(self):
        calls = []

        def runner(node_id, alias):
            calls.append((node_id, alias))
            return "@@BEGIN docker\nyes\n@@BEGIN containers\n@@BEGIN images\n@@END\n"
        with mock.patch.dict(patchd.SETTINGS, {"local_node": None}), tempfile.TemporaryDirectory() as td, \
                contextlib.redirect_stdout(io.StringIO()):
            patchd.cmd_images(Path(td), self.ASSETS, runner, lambda i, t: t, FakeHttp({}), now=lambda: 5)
            data = json.loads((Path(td) / "images.json").read_text())
        self.assertEqual(calls, [("web1", "u@1")])
        self.assertEqual(sorted(data["nodes"]), ["web1"])

    def test_rescan_local_node_is_unknown_when_null(self):
        runner = lambda n, a: "@@BEGIN docker\nyes\n@@BEGIN containers\n@@BEGIN images\n@@END\n"
        with mock.patch.dict(patchd.SETTINGS, {"local_node": None}), tempfile.TemporaryDirectory() as td:
            self.assertIsNone(patchd.rescan_images_node(Path(td), "mgmt", self.ASSETS, runner, lambda i, t: t, FakeHttp({})))

    def test_caution_rules_come_from_settings(self):
        cs = [{"name": "gateway-a", "image": "x/y:1", "image_id": ID1, "compose": False, "config_files": [], "on_host": False},
              {"name": "other", "image": "quay.io/oauth2-proxy/oauth2-proxy:v7", "image_id": ID1, "compose": False,
               "config_files": [], "on_host": False},
              {"name": "plain", "image": "x/y:1", "image_id": ID1, "compose": False, "config_files": [], "on_host": False}]
        flags = lambda: [e["caution"] for e in patchd.classify_containers(cs, {ID1: [D1]}, lambda *a: None)]
        self.assertEqual(flags(), [True, True, False])
        with mock.patch.dict(patchd.SETTINGS, {"caution": {"name_prefixes": [], "image_contains": []}}):
            self.assertEqual(flags(), [False, False, False])
        with mock.patch.dict(patchd.SETTINGS, {"caution": {"name_prefixes": ["plain"], "image_contains": []}}):
            self.assertEqual(flags(), [False, False, True])


class MainTest(unittest.TestCase):
    def test_help(self):
        with self.assertRaises(SystemExit) as cm:
            patchd.main(["images", "--help"])
        self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
