import hashlib
import shutil
import unittest

from universal_tools.catalog import PolicyDenied
from universal_tools.ffmpeg import TOOL_ID, render_tone


class FFmpegTests(unittest.TestCase):
    def test_denial_precedes_approval_and_execution(self):
        def unexpected(_):
            self.fail("Unexpected approval prompt")

        with self.assertRaises(PolicyDenied):
            render_tone("test", "agent", {"frequency": "440"}, {}, approve=unexpected)
        with self.assertRaises(PolicyDenied):
            render_tone("test", "agent", {"frequency": "440:extra=1"},
                        {("test", "agent"): {TOOL_ID}}, approve=unexpected)

    @unittest.skipUnless(shutil.which("ffmpeg"), "Requires FFmpeg")
    def test_real_render_after_human_approval(self):
        grants = {("test", "agent"): {TOOL_ID}}
        denied, payload = render_tone("test", "agent", {"frequency": "440"},
                                      grants, approve=lambda intent: False)
        self.assertFalse(denied["executed"])
        self.assertIsNone(payload)

        def approve(intent):
            self.assertEqual(intent["status"], "approval_required")
            self.assertEqual(intent["arguments"], {"frequency": "440"})
            return True

        result, payload = render_tone("test", "agent", {"frequency": "440"},
                                      grants, approve=approve)
        self.assertEqual(result["artifact"], "artifact:sha256:" + hashlib.sha256(payload).hexdigest())
        self.assertEqual(result["frames"], 16000)
        self.assertTrue(any(payload[100:1000]))
        print(result)
