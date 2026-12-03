"""Real backends, no mocks: FFmpeg (and LibreOffice when installed) through the
gateway with the LocalSandbox, and the ContainerSandbox when OC_TEST_CONTAINER=1
(rootless Podman/Docker plus the image from deploy/Containerfile.tools-ffmpeg).
Outputs are verified by running the real ffprobe on them. Skips (with the
reason) when a backend is missing; CI installs FFmpeg so these run there."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from universal_tools import discovery
from universal_tools.executor import ContainerSandbox, ExecutorUnavailable, local_sandbox_available
from universal_tools.gateway import Gateway, Grants, Registry

LINUX = sys.platform.startswith("linux")
HAVE_FFMPEG = bool(shutil.which("ffmpeg") and shutil.which("ffprobe"))
CONTAINER = os.environ.get("OC_TEST_CONTAINER") == "1"
LOCAL_OK, LOCAL_WHY = local_sandbox_available() if LINUX else (False, "not Linux")
IMAGE = "localhost/openconsensus-tools-ffmpeg:1"


def all_grants():
    return Grants({"schema": "oc.tools.grants/1", "principals": {
        "studio/claude": {"tools": {"ffmpeg": {"operations": "*"}, "libreoffice": {"operations": "*"}}}}})


class RealMixin:
    sandbox = "local"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-real-"))
        os.chmod(self.tmp, 0o711)  # sandboxed uid must traverse to its workspace
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.registry = Registry()
        self.gw = Gateway(self.tmp / "home", self.registry, all_grants(), sandbox=self.sandbox)
        self.addCleanup(self.gw.store.close)

    def run_op(self, op, params=None, inputs=None, tool="ffmpeg"):
        r = self.gw.submit("studio", "claude", tool, op, params or {}, inputs or {})
        job = self.gw.store.job(r["job"])
        self.assertEqual(r["status"], "succeeded", job.get("error") or job.get("result"))
        return job

    def probe(self, ref):
        job = self.run_op("probe", inputs={"input": ref})
        return job["result"]["data"]

    def test_ffmpeg_pipeline_real_outputs(self):
        src = self.run_op("test_pattern", {"seconds": 2, "size": "320x240", "fps": 25, "tone_hz": 880})
        video = src["result"]["outputs"]["video.mp4"]
        data = self.probe(video["ref"])
        vstream = [s for s in data["streams"] if s["codec_type"] == "video"][0]
        self.assertEqual((vstream["codec_name"], vstream["width"], vstream["height"]), ("h264", 320, 240))
        self.assertAlmostEqual(float(data["format"]["duration"]), 2.0, delta=0.1)

        thumb = self.run_op("thumbnail", {"at_seconds": 1, "width": 160}, {"input": video["ref"]})
        png = thumb["result"]["outputs"]["frame.png"]
        self.assertEqual(png["media"], "image/png")
        pdata = self.probe(png["ref"])
        self.assertEqual((pdata["streams"][0]["width"], pdata["streams"][0]["height"]), (160, 120))

        clip = self.run_op("trim", {"start": 0.5, "duration": 1}, {"input": video["ref"]})
        cdata = self.probe(clip["result"]["outputs"]["clip.mp4"]["ref"])
        self.assertAlmostEqual(float(cdata["format"]["duration"]), 1.0, delta=0.15)

        small = self.run_op("transcode", {"height": 120, "crf": 30}, {"input": video["ref"]})
        sdata = self.probe(small["result"]["outputs"]["video.mp4"]["ref"])
        self.assertEqual([s["height"] for s in sdata["streams"] if s["codec_type"] == "video"], [120])

        wav = self.run_op("extract_audio", {"sample_rate": "16000", "channels": 1}, {"input": video["ref"]})
        wdata = self.probe(wav["result"]["outputs"]["audio.wav"]["ref"])
        self.assertEqual((wdata["streams"][0]["codec_name"], wdata["streams"][0]["sample_rate"]), ("pcm_s16le", "16000"))

        gif = self.run_op("gif", {"fps": 5, "width": 96, "duration": 1}, {"input": video["ref"]})
        self.assertEqual(gif["result"]["outputs"]["preview.gif"]["media"], "image/gif")

        text = self.gw.result("studio", "claude", src["id"])
        self.assertIn("video.mp4 artifact:sha256:", text)
        usage = self.gw.store.usage_today("studio", "claude")
        self.assertEqual(usage["jobs"], 11)  # 6 operations + 5 probes
        self.assertGreater(usage["out_bytes"], 0)

    def test_discovery_reports_real_capabilities(self):
        d = discovery.discover_backend(self.registry.get("ffmpeg"), self.gw.sandbox)
        self.assertGreater(d["capabilities"]["encoders"], 10)
        self.assertTrue(d["operations"]["probe"]["available"])
        self.assertIn("ffmpeg version", d["capabilities"]["version"])

    def test_timeout_kills_backend(self):
        tool = json.loads(json.dumps(self.registry.tools["ffmpeg"]))
        tool["operations"]["test_pattern"]["limits"] = {"timeout_s": 1}
        tool["operations"]["test_pattern"]["params"]["seconds"]["max"] = 3600
        self.registry.tools["ffmpeg"] = tool
        r = self.gw.submit("studio", "claude", "ffmpeg", "test_pattern", {"seconds": 3600, "size": "1920x1080"})
        job = self.gw.store.job(r["job"])
        self.assertEqual(job["status"], "failed")
        self.assertIn("timeout", job["error"])
        self.assertLess(job["usage"]["wall_ms"], 40000)


@unittest.skipUnless(LINUX and HAVE_FFMPEG, "needs Linux with ffmpeg/ffprobe installed")
@unittest.skipUnless(LOCAL_OK, "LocalSandbox cannot isolate the network here: " + LOCAL_WHY)
class LocalSandboxReal(RealMixin, unittest.TestCase):
    sandbox = "local"

    def raw(self, argv):
        ws = self.tmp / "raw"
        ws.mkdir(exist_ok=True)
        logs = self.tmp / "rawlogs"
        logs.mkdir(exist_ok=True)
        sb = self.gw.sandbox
        sb.prepare_workspace(ws)
        limits = {"timeout_s": 10, "cpu_s": 10, "memory_mb": 256, "max_output_bytes": 1 << 20,
                  "max_stdout_bytes": 1 << 16, "max_inputs": 0}
        return sb.run(argv, ws, logs, limits)

    def test_no_network_and_unprivileged(self):
        try:
            res = self.raw(["/bin/cat", "/proc/net/dev"])
        except ExecutorUnavailable as exc:
            self.skipTest(str(exc))
        ifaces = [l.split(":")[0].strip() for l in res.stdout.decode().splitlines()[2:]]
        self.assertEqual(ifaces, ["lo"], "only loopback inside the sandbox")
        if os.geteuid() == 0:
            self.assertEqual(self.raw(["/usr/bin/id", "-u"]).stdout.strip(), b"65534")
        self.assertNotEqual(self.raw(["/bin/sh", "-c", "ulimit -c"]).stdout.strip(), b"unlimited")

    @unittest.skipUnless(shutil.which("soffice"), "LibreOffice not installed")
    def test_libreoffice_real_conversion(self):
        self.registry.tools["libreoffice"] = dict(self.registry.tools["libreoffice"], status="enabled")
        doc = self.gw.put_artifact("studio", "claude", "OpenConsensus - teste real\n".encode())
        job = self.run_op("to_pdf", inputs={"document": doc["ref"]}, tool="libreoffice")
        pdf = job["result"]["outputs"]["document.pdf"]
        self.assertEqual(pdf["media"], "application/pdf")
        self.assertGreater(pdf["bytes"], 1000)


@unittest.skipUnless(CONTAINER, "set OC_TEST_CONTAINER=1 with podman/docker and the tools image built")
class ContainerSandboxReal(RealMixin, unittest.TestCase):
    sandbox = "container"

    def test_container_isolation_facts(self):
        sb = self.gw.sandbox
        self.assertIsInstance(sb, ContainerSandbox)
        manifest = self.registry.get("ffmpeg")
        ws, logs = self.tmp / "cws", self.tmp / "clogs"
        ws.mkdir()
        logs.mkdir()
        sb.prepare_workspace(ws)
        limits = {"timeout_s": 30, "cpu_s": 30, "memory_mb": 256, "max_output_bytes": 1 << 20,
                  "max_stdout_bytes": 1 << 16, "max_inputs": 0}
        res = sb.run(["sh", "-c", "cat /proc/net/dev; id -u; touch /x 2>/dev/null && echo ROOTWRITE; "
                      "cat /proc/self/status | grep CapEff"], ws, logs, limits, manifest)
        out = res.stdout.decode()
        ifaces = [l.split(":")[0].strip() for l in out.splitlines() if ":" in l and not l.startswith("Cap")]
        self.assertEqual([i for i in ifaces if i not in ("Inter-|   Receive", "face |bytes")], ["lo"])
        self.assertNotIn("ROOTWRITE", out)
        self.assertIn("CapEff:\t0000000000000000", out)


if __name__ == "__main__":
    unittest.main()
