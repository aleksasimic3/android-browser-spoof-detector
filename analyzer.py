"""Server-side scoring. Everything here treats the client payload as untrusted."""
import re

WEIGHTS = {"critical": 100, "high": 40, "medium": 20, "low": 8, "info": 0}
VIRTUAL_CAMS = r"obs|virtual|manycam|snap camera|xsplit|droidcam|iriun|camo\b|epoccam|splitcam|mmhmm|v4l2|loopback|fake"


def _d(v):
    return v if isinstance(v, dict) else {}


def _s(v):
    return v if isinstance(v, str) else ""


def _n(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _l(v):
    return v if isinstance(v, list) else []


def analyze(client, headers):
    c = _d(client)
    h = {k.lower(): v for k, v in headers.items()}
    nav, uad, gl = _d(c.get("navigator")), _d(c.get("uaData")), _d(c.get("webgl"))
    scr, media, tamper = _d(c.get("screen")), _d(c.get("media")), _d(c.get("tamper"))
    worker, frame, motion = _d(c.get("worker")), _d(c.get("iframe")), _d(c.get("motion"))
    feat, cam = _d(c.get("features")), _d(c.get("camera"))
    checks = []

    def check(group, name, bad, severity, evidence, why):
        """bad: True = flagged, False = passed, None = could not test."""
        status = "skip" if bad is None else "flag" if bad else "pass"
        checks.append(dict(group=group, name=name, status=status, severity=severity,
                           evidence=str(evidence)[:300], why=why))

    ua = _s(nav.get("userAgent"))
    firefox = "Firefox/" in ua
    chromium = "Chrome/" in ua
    platform = _s(nav.get("platform"))
    renderer = _s(gl.get("renderer"))

    missing = [k for k in ("navigator", "screen", "media", "webgl", "motion", "tamper", "worker", "iframe")
               if not _d(c.get(k))]
    check("Tampering", "Report is complete", bool(missing), "critical", ", ".join(missing) or "all sections present",
          "Stripped or hand-written payload, or a blocked collector.")

    # --- Claimed identity
    check("Identity", "User-Agent claims Android", "Android" not in ua, "critical", ua,
          "Not presenting as Android at all. Includes Android 'desktop site' mode.")
    check("Identity", "navigator.platform is ARM Linux",
          not re.match(r"Linux (armv|aarch64)|Android", platform), "high", platform or "(empty)",
          "Win32, MacIntel or Linux x86_64 under an Android UA means a desktop host.")
    if chromium:
        check("Identity", "Client Hints API present", not uad, "medium", "present" if uad else "missing",
              "Chromium on HTTPS exposes userAgentData. Missing means insecure origin or removal.")
    if uad:
        check("Identity", "Client Hints platform is Android", uad.get("platform") != "Android", "critical",
              uad.get("platform"), "UA string was changed but Client Hints were not.")
        arch = _s(uad.get("architecture"))
        check("Identity", "CPU architecture is not x86", arch.lower().startswith("x86"), "critical",
              arch or "(blank, normal on Android)", "x86 points to a PC, emulator or Android-on-PC layer.")
        check("Identity", "Device model reported", not _s(uad.get("model")), "medium",
              uad.get("model") or "(empty)", "Real Android Chrome normally reports a model.")
        majors = [b.get("version", "").split(".")[0] for b in map(_d, _l(uad.get("fullVersionList")))
                  if _s(b.get("brand")) in ("Chromium", "Google Chrome")]
        m = re.search(r"Chrome/(\d+)", ua)
        check("Identity", "Browser version consistent", (m.group(1) not in majors) if m and majors else None,
              "high", f"UA {m.group(1) if m else '?'} / hints {majors}", "Edited UA with a different real browser.")

    # --- HTTP headers against JavaScript
    check("Headers", "HTTP User-Agent equals JS User-Agent", h.get("user-agent", "") != ua, "critical",
          h.get("user-agent", "(missing)"), "Header and page disagree: proxy rewrite, JS override or forged POST.")
    if chromium:
        hp = h.get("sec-ch-ua-platform")
        check("Headers", "Sec-CH-UA-Platform is Android", None if hp is None else hp.strip('"') != "Android",
              "critical", hp or "(not sent)", "The browser itself reports another OS.")
        hm = h.get("sec-ch-ua-mobile")
        check("Headers", "Sec-CH-UA-Mobile matches JS",
              None if hm is None or "mobile" not in uad else (hm == "?1") != bool(uad.get("mobile")),
              "high", f"header {hm}, js {uad.get('mobile')}", "Two views of one browser disagree.")

    # --- Hardware
    check("Hardware", "WebGL available", not renderer, "medium", renderer or "(none)",
          "Blocked WebGL removes the strongest hardware evidence.")
    desktop_gpu = re.search(r"Direct3D|D3D1|NVIDIA|GeForce|Radeon|Intel|Apple|Metal|Mesa (?!.*(Mali|Adreno))",
                            renderer, re.I)
    check("Hardware", "GPU is not a desktop GPU", bool(desktop_gpu) if renderer else None, "critical",
          renderer, "A phone does not render with Direct3D, NVIDIA, Intel or Apple graphics.")
    virtual_gpu = re.search(r"SwiftShader|llvmpipe|Android Emulator|VirtualBox|VMware|virgl", renderer, re.I)
    check("Hardware", "GPU is not software or virtual", bool(virtual_gpu) if renderer else None, "critical",
          renderer, "Emulator, VM or headless browser.")
    mp = _n(gl.get("mediumpPrecision"))
    check("Hardware", "Shader mediump precision is mobile-like", None if mp is None else mp >= 23, "high", mp,
          "Desktop GPUs usually run mediump at 23 bits; many phone GPUs report about 10.")
    check("Hardware", "ASTC texture support", None if not renderer else not gl.get("astc"), "medium",
          gl.get("astc"), "Standard on modern phone GPUs, absent on most desktop GPUs.")
    tp = _n(nav.get("maxTouchPoints"))
    check("Hardware", "Multi-touch screen", tp is None or tp < 2, "high", tp, "Phones report 2 or more.")
    check("Hardware", "Primary pointer is touch", media.get("coarse") is not True or media.get("hover") is True,
          "medium", f"coarse={media.get('coarse')} hover={media.get('hover')}",
          "A mouse or trackpad is the main input.")
    check("Hardware", "No mouse-class pointer attached", media.get("anyFine") is True, "low",
          media.get("anyFine"), "Legitimate with a stylus or paired mouse.")
    sw, dpr = _n(scr.get("width")), _n(scr.get("dpr"))
    check("Hardware", "Screen looks like a handset or tablet",
          None if sw is None or dpr is None else (min(sw, _n(scr.get("height")) or sw) > 1100 or dpr < 1.3),
          "medium", f"{sw}x{scr.get('height')} @ {dpr}", "Desktop-sized or low-density display.")
    gravity = _n(motion.get("gravity"))
    check("Hardware", "Motion sensor reports gravity", gravity is None or not 7 < gravity < 13, "medium",
          f"{motion.get('events')} events, |g|={gravity}",
          "Desktops have no accelerometer. Some privacy settings block it too.")

    # --- Platform traits
    fonts = _l(c.get("fonts"))
    check("Platform", "No Windows or Apple fonts", bool(fonts), "high", ", ".join(map(str, fonts)) or "none",
          "These fonts ship with desktop or Apple systems, not Android.")
    sb = _n(scr.get("scrollbar"))
    check("Platform", "Overlay scrollbars", None if sb is None else sb > 0, "low", f"{sb}px",
          "Classic scrollbars take width on desktop.")
    if chromium:
        check("Platform", "No built-in PDF viewer", nav.get("pdfViewerEnabled") is True, "medium",
              nav.get("pdfViewerEnabled"), "Desktop Chrome has one, Android Chrome does not.")
        check("Platform", "Android-only Contact Picker", not feat.get("contacts"), "low",
              feat.get("contacts"), "Also absent in WebViews and some Android browsers.")
    check("Platform", "Not an Android WebView", "; wv)" in ua, "low", "; wv)" in ua,
          "In-app browser. Camera behaviour is easier to control there.")

    # --- Tampering and automation
    check("Tampering", "Not automation controlled", nav.get("webdriver") is True, "critical",
          nav.get("webdriver"), "navigator.webdriver is set.")
    check("Tampering", "No headless markers", "Headless" in ua + str(uad.get("brands")), "critical",
          "Headless" in ua + str(uad.get("brands")), "Headless browser.")
    autos = _l(tamper.get("automationGlobals"))
    check("Tampering", "No automation globals", bool(autos), "critical", autos,
          "Left behind by Selenium, Playwright and similar tools.")
    patched = _l(tamper.get("patched"))
    check("Tampering", "Browser APIs are native", bool(patched) if tamper else True, "critical",
          ", ".join(map(str, patched)) or ("none" if tamper else "no tamper data"),
          "A script or extension replaced a built-in used by these checks or by the camera.")

    for label, other in (("Web Worker", worker), ("iframe", frame)):
        if not other or other.get("error"):
            check("Tampering", f"{label} agrees with page", True, "medium", other.get("error", "no data"),
                  "This context could not be read, so it may be blocked.")
            continue
        mine = {"userAgent": ua, "platform": platform,
                "hardwareConcurrency": nav.get("hardwareConcurrency"), "uaPlatform": uad.get("platform")}
        if label == "Web Worker" and other.get("renderer"):
            mine["renderer"] = renderer
        diff = [f"{k}: page={v!r} {label}={other.get(k)!r}" for k, v in mine.items() if other.get(k) != v]
        check("Tampering", f"{label} agrees with page", bool(diff), "critical", "; ".join(diff) or "match",
              "Spoofers often patch the main page only.")

    # --- Camera (only after the person runs the camera test)
    label = _s(cam.get("label"))
    if cam.get("error"):
        check("Camera", "Camera opened", True, "medium", cam.get("error"), "Verification cannot proceed.")
    elif not cam:
        check("Camera", "Camera test", None, "info", "not run", "Press 'Run with camera'.")
    else:
        check("Camera", "Not a known virtual camera", bool(re.search(VIRTUAL_CAMS, label, re.I)), "critical",
              label, "Virtual camera software is the usual way to inject video.")
        check("Camera", "Label follows Android naming", not re.match(r"camera2? \d+, facing (front|back)", label),
              "high", label or "(empty)", "Android Chrome labels look like 'camera2 1, facing front'.")
        check("Camera", "Track reports facing mode", cam.get("facingMode") not in ("user", "environment"),
              "medium", cam.get("facingMode"), "Webcams and virtual cameras often omit it.")
        fps = _n(cam.get("measuredFps"))
        check("Camera", "Frames are arriving", None if fps is None else fps < 5, "medium", f"{fps} fps",
              "Still image or stalled source.")

    flags = [x for x in checks if x["status"] == "flag"]
    score = sum(WEIGHTS[x["severity"]] for x in flags)
    if any(x["severity"] == "critical" for x in flags) or score >= 80:
        verdict = "BLOCK"
    elif score >= 28 or not cam:
        verdict = "REVIEW"
    else:
        verdict = "PASS"
    return {"verdict": verdict, "score": score, "checks": checks}
