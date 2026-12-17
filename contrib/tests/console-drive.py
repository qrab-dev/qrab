"""Drive the published BMC console in a real browser against the standalone
Compose stack: a local-account sign-in, only the page's own scripts, a drawn
framebuffer, keyboard and pointer delivery proven inside the guest, the two
scale modes, Ctrl Alt Del restarting the guest, every status panel, every
power and guest-agent button, the sign-out, and no CSP violation in any of it.

It restarts the VM several times and leaves it running.

Keyboard and pointer are proven from the guest's side: the guest
echoes a marker to its serial port only if the keystrokes arrived.
"""
import argparse, collections, re, subprocess, sys, time
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument('--origin', required=True)
ap.add_argument('--name', required=True)
ap.add_argument('--password-file', required=True)
ap.add_argument('--browser', required=True)
ap.add_argument('--serial', required=True, help='the manager container')
args = ap.parse_args()
password = open(args.password_file).read().strip()

shifted = dict(zip('!@#$%^&*()', ['Digit1','Digit2','Digit3','Digit4','Digit5','Digit6','Digit7','Digit8','Digit9','Digit0']))
shifted.update({'_':'Minus','+':'Equal',':':'Semicolon','"':'Quote','>':'Period','<':'Comma','?':'Slash','|':'Backslash','{':'BracketLeft','}':'BracketRight','~':'Backquote'})

def type_keys(page, text):
    for char in text:
        key = ('Shift+Key' + char if char.isascii() and char.isupper()
               else 'Shift+' + shifted[char] if char in shifted else char)
        page.keyboard.press(key)

def command(page, text):
    type_keys(page, text)
    page.keyboard.press('Enter')

def log():
    out = subprocess.run(['podman', 'logs', args.serial], capture_output=True)
    return (out.stdout + out.stderr).decode('utf-8', 'replace')

def marker(name, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if name in log():
            return True
        time.sleep(.2)
    return False

def boots():
    return log().count('QRAB_GUEST_BOOTED')

def until(page, condition, timeout=60):
    """Whether `condition` comes true in time, polled from Python: see the
    note on wait_for_function below."""
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return True
        page.wait_for_timeout(250)
    return bool(condition())

def rows(page, panel):
    """A panel's rows, by their names."""
    return dict(page.evaluate("""id => [...document.querySelectorAll(`#${id} dt`)]
        .map(dt => [dt.textContent.trim(), dt.nextElementSibling.textContent.trim()])""", panel))

def tab(page, name):
    page.click(f'#tab-{name}')
    return page.is_visible(f'#panel-{name}')

def power(page, kind, twice):
    """Press one power button once the page offers it, and wait until the
    page says that the VM accepted the action."""
    button = page.locator(f'#power button[data-type="{kind}"]')
    advanced = page.locator('#advanced-power')
    if advanced.locator(f'button[data-type="{kind}"]').count() and advanced.get_attribute('open') is None:
        advanced.locator('summary').click()
    if not until(page, lambda: button.is_visible() and button.is_enabled(), 90):
        return False
    label = button.get_attribute('data-label')
    button.click()
    if twice:
        if button.inner_text() != f'Confirm {label.lower()}':
            return False
        button.click()
    return until(page, lambda: page.inner_text('#action-status') == f'{label}: request accepted.', 30)

def agent_action(page, name, twice):
    """Press one guest-agent button; its report, or None without one."""
    button = page.locator(f'[data-agent="{name}"]')
    if not until(page, lambda: button.is_enabled(), 60):
        return None
    label = button.get_attribute('data-label').rstrip('…')
    for _ in range(2 if twice else 1):
        button.click()
    if not until(page, lambda: page.inner_text('#action-status') == f'{label}: request accepted.', 30):
        return None
    until(page, lambda: button.get_attribute('aria-busy') is None, 30)
    return rows(page, 'agent').get('Last action')

def state(page, wanted, timeout=60):
    return until(page, lambda: page.get_attribute('#vm-status', 'data-state') == wanted, timeout)

ok, fail = [], []
def check(good, message):
    (ok if good else fail).append(message)
    print(('ok: ' if good else 'FAIL: ') + message, flush=True)

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=args.browser, headless=True,
                                args=['--no-sandbox'])
    context = browser.new_context(viewport={'width': 1600, 'height': 1000})
    page = context.new_page()
    violations, errors, failed, requests = [], [], [], []
    page.on('console', lambda m: violations.append(m.text)
            if 'Content Security Policy' in m.text else None)
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('requestfailed', lambda r: failed.append(r.url))
    page.on('request', lambda r: requests.append(r.url))

    page.goto(args.origin, wait_until='domcontentloaded')
    page.wait_for_selector('#login:not([hidden])', timeout=30000)
    page.fill('#login-name', args.name)
    page.fill('#login-password', password)
    page.click('#sign-in')
    page.wait_for_selector('#dashboard:not([hidden])', timeout=30000)
    check(True, 'signed in with a local account')

    scripts = sorted({r[len(args.origin):] for r in requests if r.endswith('.js')})
    foreign = [r for r in requests if not r.startswith(args.origin)]
    check(not foreign and scripts, f'the page loads only its own scripts ({", ".join(scripts)})')

    page.click('#connect')
    # Polled from Python, for two reasons. has_text='Connected' matches
    # case-insensitively as a substring, so "Console disconnected" satisfies
    # it and the wait is vacuous -- the wasm client's slower load exposed
    # that. And wait_for_function evaluates a string as JavaScript, which this
    # page's own policy refuses: 'wasm-unsafe-eval' permits compiling a module
    # and NOT eval(), which is the point of using it instead of 'unsafe-eval'.
    deadline = time.time() + 60
    while time.time() < deadline:
        if page.inner_text('#console-status').startswith('Connected'):
            break
        page.wait_for_timeout(250)
    else:
        raise SystemExit('the console never reported Connected')
    status = page.locator('#console-status').inner_text()
    check(True, f'the console connects ({status.strip()})')

    shot = {'lit': 0}
    for _ in range(60):
        shot = page.evaluate("""() => {
            const c = document.querySelector('#screen canvas');
            if (!c) return {lit: 0};
            const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
            let lit = 0;
            for (let i = 0; i < d.length; i += 4)
                if (d[i] | d[i + 1] | d[i + 2]) lit++;
            const r = c.getBoundingClientRect();
            return {w: c.width, h: c.height, cw: Math.round(r.width), ch: Math.round(r.height), lit};
        }""")
        if shot['lit'] > 500:
            break
        page.wait_for_timeout(1000)
    check(shot['lit'] > 500,
          f"the display shows the guest: {shot['w']}x{shot['h']}, {shot['lit']} lit pixels, "
          f"drawn at {shot['cw']}px x {shot['ch']}px")

    canvas = page.locator('#screen canvas')
    canvas.click(position={'x': 100, 'y': 100})
    command(page, 'echo QRAB_BROWSER_KEYBOARD_OK > /dev/ttyS0')
    check(marker('QRAB_BROWSER_KEYBOARD_OK'),
          'typing reaches the guest (scancodes, with Shift)')

    command(page, 'timeout 6 cat /dev/input/event1 > /tmp/mouse &')
    command(page, 'echo QRAB_MOUSE_CAPTURE_STARTED > /dev/ttyS0')
    started = marker('QRAB_MOUSE_CAPTURE_STARTED')
    box = canvas.bounding_box()
    page.mouse.move(box['x'] + 80, box['y'] + 80)
    page.mouse.move(box['x'] + 240, box['y'] + 180, steps=20)
    page.mouse.move(box['x'] + 120, box['y'] + 240, steps=20)
    time.sleep(.5)
    command(page, 'test -s /tmp/mouse && echo QRAB_BROWSER_MOUSE_OK > /dev/ttyS0')
    check(started and marker('QRAB_BROWSER_MOUSE_OK'),
          'the pointer reaches the guest tablet')

    fit = page.evaluate("() => Math.round(document.querySelector('#screen canvas').getBoundingClientRect().width)")
    page.click('#scale')
    page.wait_for_timeout(500)
    one = page.evaluate("""() => { const c = document.querySelector('#screen canvas');
        const r = c.getBoundingClientRect();
        return {w: Math.round(r.width), h: Math.round(r.height), nat: c.width}; }""")
    page.click('#scale')
    page.wait_for_timeout(500)
    again = page.evaluate("() => Math.round(document.querySelector('#screen canvas').getBoundingClientRect().width)")
    check(one['w'] == one['nat'] and again == fit,
          f"1:1 draws the framebuffer at its own size ({one['w']}px x {one['h']}px), and Fit scales it again")

    boots_before = log().count('QRAB_GUEST_BOOTED')
    page.click('#cad')
    for _ in range(180):
        page.wait_for_timeout(1000)
        if log().count('QRAB_GUEST_BOOTED') > boots_before:
            break
    boots_after = log().count('QRAB_GUEST_BOOTED')
    check(boots_after > boots_before,
          f'Ctrl Alt Del restarts the guest (boot {boots_before} -> {boots_after})')
    check(page.evaluate("() => !!document.querySelector('#screen canvas')"),
          'the console stays connected through the restart')

    # The panels, each against what the VM's Redfish service says.
    system = page.evaluate("async () => (await fetch('/bmc/redfish/v1/Systems/1')).json()")
    view = system['Oem']['Qrab']['Configuration']
    check(state(page, 'on') and page.inner_text('#vm-status') == f"On · {system['Status']['Health']}",
          f"the status chip shows the VM's power and health ({page.inner_text('#vm-status')})")
    agent = until(page, lambda: rows(page, 'overview').get('Guest agent', '').startswith('connected'))
    overview = rows(page, 'overview')
    check(tab(page, 'overview') and agent and overview['Power'] == 'On'
          and overview['vCPUs'] == str(view['cpus']) and overview['Memory'] == f"{view['memory_mib']} MiB"
          and not set(overview.values()) & {'', 'Unavailable'},
          f'the overview shows the VM ({overview})')
    check(tab(page, 'config') and rows(page, 'config').get('Name') == view['name']
          and rows(page, 'config')['Accelerator'] == view['accelerator'],
          f"the configuration panel shows the VM's settings ({len(rows(page, 'config'))} rows)")
    check(tab(page, 'agent') and rows(page, 'agent')['Connected'].startswith('yes')
          and page.inner_text('#agent-note') == 'Connected'
          and '' not in rows(page, 'agent').values(),
          f"the guest agent panel shows the agent ({rows(page, 'agent')})")
    # Just after a restart the page may still show the last boot's agent; its
    # filesystems are known once this boot's has answered.
    until(page, lambda: rows(page, 'agent').get('Filesystems') == 'thawed', 90)
    froze = agent_action(page, 'Freeze', True)
    frozen = until(page, lambda: rows(page, 'agent').get('Filesystems') == 'frozen', 15)
    thawed = agent_action(page, 'Thaw', False)
    check(froze and frozen and thawed and until(page, lambda: rows(page, 'agent').get('Filesystems') == 'thawed', 15),
          f'Freeze and Thaw reach the guest agent ({froze}; {thawed})')
    page.once('dialog', lambda dialog: dialog.accept('channel=browser-test'))
    started = agent_action(page, 'Update', False)
    check(re.fullmatch(r'started update run \d+', started or '') and until(page, lambda: 'accepted channel=browser-test' in rows(page, 'agent').get('Update output', ''), 30)
          and 'exit 0' in rows(page, 'agent')['Last update'],
          f"Run update runs the guest's hook with the argument given ({started}; {rows(page, 'agent').get('Last update')})")
    tab(page, 'metrics')
    sampled = until(page, lambda: page.inner_text('#metrics-note').startswith('Sampled'), 30)
    report, resources = rows(page, 'telemetry'), rows(page, 'resources')
    check(sampled and report.get('vCPUs') == str(view['cpus']) and report.get('Memory', '').endswith('iB')
          and all(resources.get(f'{name} process RSS', '').endswith('iB') for name in ('Manager', 'Redfish')),
          f'the metrics panel shows a sample of the VM and its services ({report})')
    first = page.inner_text('#metrics-note')
    check(until(page, lambda: page.inner_text('#metrics-note') != first, 30)
          and page.inner_text('#metrics-note').startswith('Sampled'),
          'the metrics are sampled again while the panel is open')

    # Every power button, each proven by the guest's serial console, the
    # page's status or the VM's own events.
    tab(page, 'events')
    def events(name):
        return page.locator('#events > li', has_text=name).count()
    def new_event(name, before):
        return until(page, lambda: events(name) > before, 30)
    check(page.inner_text('#events-status').startswith('Live') and page.locator('#events > li').count() > 0
          and not page.is_visible('#events-history-status'),
          f"the events panel shows the history and is live ({page.locator('#events > li').count()} events)")
    before = events('STOP')
    check(power(page, 'Pause', False) and state(page, 'paused') and new_event('STOP', before),
          'Pause pauses the VM, and its event arrives in the open panel')
    before = events('RESUME')
    check(power(page, 'Resume', False) and state(page, 'on') and new_event('RESUME', before),
          'Resume runs it again, and so does its event')

    armed = page.locator('#power button[data-type="GracefulShutdown"]')
    until(page, armed.is_enabled)
    label = armed.inner_text()
    armed.click()
    asked = armed.inner_text()
    check(asked == f'Confirm {label.lower()}' and until(page, lambda: armed.inner_text() == label, 10)
          and not state(page, 'off', 5),
          f'one press of a disruptive button only asks ("{asked}") and is forgotten after five seconds')

    for kind, label in (('GracefulRestart', 'Restart guest'), ('ForceRestart', 'Reset'), ('PowerCycle', 'Power cycle')):
        before = boots()
        check(power(page, kind, True) and until(page, lambda: boots() > before, 180) and state(page, 'on'),
              f'{label} restarts the guest (boot {before} -> {boots()})')
    before = boots()
    accepted = power(page, 'Nmi', True)
    page.wait_for_timeout(5000)
    check(accepted and state(page, 'on', 1) and boots() == before, 'NMI is accepted, and the guest keeps running')
    for kind, label in (('GracefulShutdown', 'Shut down'), ('ForceOff', 'Force off')):
        check(power(page, kind, True) and state(page, 'off', 120), f'{label} turns the VM off')
        before = boots()
        check(power(page, 'On', False) and state(page, 'on') and until(page, lambda: boots() > before, 180)
              and until(page, lambda: page.inner_text('#console-status').startswith('Connected'), 60),
              f'Power on boots it (boot {before} -> {boots()}) and reconnects the console')

    # Signing out clears the cookie, so the session is asked for with the old one.
    cookies = context.cookies()
    before_logout = len(failed)
    page.click('#logout')
    signed_out = until(page, lambda: page.is_visible('#login') and not page.is_visible('#dashboard'), 30)
    cleared = not context.cookies()
    context.add_cookies(cookies)
    refused = context.request.get(args.origin + '/api/session').status
    check(cookies and signed_out and cleared and refused == 401,
          'signing out returns to the sign-in and ends the session')

    # The page probes /api/session before sign-in and expects its 401; the
    # browser reports that aborted probe as a failed request, and the event
    # stream that signing out closes.
    probe = [u for u in failed if u.endswith('/api/session')]
    other = [u for i, u in enumerate(failed) if not u.endswith('/api/session')
             and not (i >= before_logout and '/EventService/SSE' in u)]
    check(not violations and not errors and not other,
          'no Content-Security-Policy violation and no page error'
          + (f' (besides {len(probe)} expected 401 from /api/session before sign-in)' if probe else ''))

    if errors or violations or other:
        print('--- unexpected ---', flush=True)
        for e in errors: print('  err:', e, flush=True)
        for v in violations: print('  csp:', v, flush=True)
        for u in other: print('  failed:', u, flush=True)
    print('markers:', dict(collections.Counter(re.findall(r'QRAB_[A-Z_0-9]+', log()))), flush=True)
    browser.close()

print(f"\n{len(ok)} checks pass, {len(fail)} fail")
sys.exit(1 if fail else 0)
