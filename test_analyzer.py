import copy
import unittest

from analyzer import analyze

UA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"
VIEW = {"userAgent": UA, "platform": "Linux armv81", "hardwareConcurrency": 8, "uaPlatform": "Android"}
PHONE = {
    "navigator": {**VIEW, "maxTouchPoints": 5, "webdriver": False, "pdfViewerEnabled": False},
    "uaData": {"platform": "Android", "mobile": True, "architecture": "", "model": "Pixel 8",
               "fullVersionList": [{"brand": "Chromium", "version": "140.0.1.2"}]},
    "webgl": {"renderer": "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)", "mediumpPrecision": 10, "astc": True},
    "screen": {"width": 412, "height": 915, "dpr": 2.6, "scrollbar": 0},
    "media": {"coarse": True, "hover": False, "anyFine": False},
    "motion": {"events": 60, "gravity": 9.8}, "fonts": [], "features": {"contacts": True},
    "tamper": {"patched": [], "automationGlobals": []},
    "worker": {**VIEW, "renderer": "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"}, "iframe": VIEW,
    "camera": {"label": "camera2 1, facing front", "facingMode": "user", "measuredFps": 30},
}
HEADERS = {"User-Agent": UA, "Sec-CH-UA-Platform": '"Android"', "Sec-CH-UA-Mobile": "?1"}


class Tests(unittest.TestCase):
    def run_with(self, section=None, **changes):
        phone = copy.deepcopy(PHONE)
        if section:
            phone[section].update(changes)
        return analyze(phone, HEADERS)

    def test_phone_passes(self):
        r = self.run_with()
        self.assertEqual((r["verdict"], r["score"]), ("PASS", 0),
                         [c for c in r["checks"] if c["status"] == "flag"])

    def test_attacks_block(self):
        for section, change in [
            ("webgl", {"renderer": "ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)"}),
            ("camera", {"label": "OBS Virtual Camera"}),
            ("tamper", {"patched": ["getUserMedia"]}),
            ("worker", {"platform": "Win32"}),
        ]:
            self.assertEqual(self.run_with(section, **change)["verdict"], "BLOCK", change)

    def test_junk_never_passes(self):
        for junk in (None, [], {}, {"navigator": {"userAgent": UA}}, {"navigator": "x", "fonts": 5}):
            self.assertEqual(analyze(junk, HEADERS)["verdict"], "BLOCK")


unittest.main()
