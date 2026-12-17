#!/usr/bin/env python3
"""Loads the console's real wasm client under the BMC's real policy.

The console's VNC client is WebAssembly, and a browser refuses to compile ANY
module unless the policy says `'wasm-unsafe-eval'`. That refusal is invisible
to every Rust test: the page simply never paints. This loads the bundle
contrib/build-console.sh produced, served under the Content-Security-Policy
parsed out of projects/bmc/src/lib.rs so the two cannot drift, and fails if
either engine refuses it.

    python3 contrib/tests/console-wasm-csp.py [--engine chromium|firefox|both]

Needs Playwright and its browsers; --browser names a Chromium binary when the
bundled one is absent.
"""

import argparse
import http.server
import pathlib
import re
import sys
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
ASSETS = ROOT / 'projects/bmc/assets'
BUNDLE = ['qrab_console_wasm.js', 'qrab_console_wasm_bg.wasm']

PAGE = """<!doctype html><title>wasm under the console's policy</title>
<script type="module" src="/boot.js"></script>
<p id="verdict">loading</p>
"""

# A module script, not inline: `script-src 'self'` refuses inline script, and
# that refusal reads exactly like a wasm refusal if the two are confused.
BOOT = """const verdict = document.getElementById('verdict');
try {
    await WebAssembly.compileStreaming(fetch('/qrab_console_wasm_bg.wasm'));
    verdict.textContent = 'wasm-ok';
} catch (error) {
    verdict.textContent = `wasm-refused: ${error}`;
}
"""


def policy():
    """The BMC's own Content-Security-Policy, read from its source."""
    source = (ROOT / 'projects/bmc/src/lib.rs').read_text()
    found = re.search(r'"(default-src \'none\';[^"]*)"', source)
    if not found:
        sys.exit('projects/bmc/src/lib.rs: no Content-Security-Policy found to test against')
    return found.group(1)


def serve(csp):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):  # noqa: N802 - the base class names it
            name = self.path.lstrip('/')
            if name == '':
                body, kind = PAGE.encode(), 'text/html; charset=utf-8'
            elif name == 'boot.js':
                body, kind = BOOT.encode(), 'text/javascript; charset=utf-8'
            elif name in BUNDLE:
                asset = ASSETS / name
                if not asset.is_file():
                    self.send_error(404)
                    return
                body = asset.read_bytes()
                kind = 'application/wasm' if name.endswith('.wasm') else 'text/javascript; charset=utf-8'
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('content-type', kind)
            self.send_header('content-security-policy', csp)
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check(playwright, engine, url, browser_path):
    launch = {'executable_path': browser_path} if browser_path and engine == 'chromium' else {}
    browser = getattr(playwright, engine).launch(**launch)
    page = browser.new_page()
    messages = []
    page.on('console', lambda message: messages.append(message.text))
    page.on('pageerror', lambda error: messages.append(str(error)))
    try:
        page.goto(url)
        # A function, not an expression: the policy refuses to evaluate a string.
        page.wait_for_function("() => document.getElementById('verdict').textContent !== 'loading'", timeout=30000)
        verdict = page.inner_text('#verdict')
    finally:
        browser.close()
    refusals = [m for m in messages if 'WebAssembly' in m or 'wasm' in m.lower()]
    return verdict, refusals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', default='both', choices=['chromium', 'firefox', 'both'])
    parser.add_argument('--browser', help='a Chromium binary, when Playwright has none')
    args = parser.parse_args()

    missing = [name for name in BUNDLE if not (ASSETS / name).is_file()]
    if missing:
        sys.exit(f"{', '.join(missing)} absent: run contrib/build-console.sh first")

    from playwright.sync_api import sync_playwright

    csp = policy()
    if "'wasm-unsafe-eval'" not in csp:
        sys.exit("the BMC's policy has no 'wasm-unsafe-eval': its wasm client cannot load")
    print(f'policy under test: {csp}')

    server = serve(csp)
    url = f'http://127.0.0.1:{server.server_address[1]}/'
    engines = ['chromium', 'firefox'] if args.engine == 'both' else [args.engine]
    failures = 0
    with sync_playwright() as playwright:
        for engine in engines:
            verdict, refusals = check(playwright, engine, url, args.browser)
            ok = verdict == 'wasm-ok' and not refusals
            print(f'{engine}: {verdict}' + (f' | {refusals}' if refusals else ''))
            failures += not ok
    server.shutdown()

    if failures:
        print(f'{failures} engine(s) refused the console client')
        return 1
    print(f'the console client loads under the BMC policy in: {", ".join(engines)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
