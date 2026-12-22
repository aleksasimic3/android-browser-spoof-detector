# Android Detection Lab
Python 3, no dependencies.

    python3 server.py                      # http://127.0.0.1:8000
    python3 test_analyzer.py

## Testing on a real phone
Camera, motion sensors and Client Hints need HTTPS. Easiest: enable Chrome USB debugging, then
`adb reverse tcp:8000 tcp:8000` and open http://localhost:8000 on the phone.
Or serve TLS: `python3 server.py --host 0.0.0.0 --cert cert.pem --key key.pem` (e.g. certificates from mkcert),
or put it behind an HTTPS tunnel or reverse proxy (the proxy must pass Sec-CH-UA headers through).

## Verdicts
BLOCK: any critical flag, or score 80+. REVIEW: score 28+, or camera not tested. PASS: otherwise.
Weights and rules are in analyzer.py.

## Limits
- Every signal comes from the client and can be forged. Someone who reads collect.js can post a fake report.
  A rooted phone, custom browser or hardware capture device can pass all checks.
- Thresholds are heuristics. Calibrate on real devices (Samsung, Pixel, Xiaomi, cheap phones, tablets,
  Firefox, Samsung Internet) before rejecting users.
- Before production: rate limiting, session binding, obfuscated collector, server-side liveness and
  injection detection on the video itself. For strong device proof use a native app with Play Integrity.
- The reports are personal data: decide what you store and for how long.
