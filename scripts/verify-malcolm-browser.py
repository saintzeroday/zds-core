#!/usr/bin/env python3
"""Exercise Malcolm upload or live sync through Chrome against a disposable Core DB.

Requires Chrome and the websocket-client Python package. Contacts loopback only.
Live mode uses explicitly supplied local research connection settings. Test data
must be synthetic; no production database or capture is opened by this harness.
"""
import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import websocket


def cdp(ws, number, method, params=None):
    ws.send(json.dumps({"id": number, "method": method, "params": params or {}}))
    while True:
        message = json.loads(ws.recv())
        if message.get("id") == number:
            if "error" in message:
                raise RuntimeError("browser command failed: " + method)
            return message.get("result", {})


def evaluate(ws, number, expression):
    result = cdp(ws, number, "Runtime.evaluate", {"expression": expression, "returnByValue": True, "awaitPromise": True})
    if result.get("exceptionDetails"):
        raise RuntimeError("browser expression failed")
    return result.get("result", {}).get("value")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--screenshot", type=Path)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--restart", action="store_true", help="restart Core and reauthenticate between imports")
    parser.add_argument("--migrate", action="store_true", help="copy disposable data through Core data migrate before restart")
    parser.add_argument("--managed-workspace", type=Path, help="test real prepared runtime Start and Check buttons")
    parser.add_argument("--controls-screenshot", type=Path)
    parser.add_argument("--pdf", type=Path, help="save the authenticated existing report PDF")
    parser.add_argument("--tenant-isolation", action="store_true", help="switch to an empty synthetic customer and test stale forms")
    parser.add_argument("--live-connection", type=Path, help="fresh local research connection JSON; never printed")
    parser.add_argument("--from", dest="start", default="2026-11-10T12:09:59Z")
    parser.add_argument("--to", dest="end", default="2026-11-10T12:11:00Z")
    args = parser.parse_args()
    if args.migrate:
        args.restart = True
    if args.managed_workspace and not args.live_connection:
        parser.error("--managed-workspace requires the explicit research --live-connection")
    root = Path(__file__).resolve().parents[1]
    fixture = args.fixture or root / "connector/malcolm/testdata/documents.json"
    expected_documents = len(json.loads(fixture.read_bytes())["results"])
    key = "synthetic-malcolm-browser-key-20261110"
    core = browser = ws = None
    counter = iter(range(1, 100000))
    with tempfile.TemporaryDirectory(prefix="zds-malcolm-browser-") as directory:
        scratch = Path(directory)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch),
               "ZDS_API_KEY": key, "XDG_CONFIG_HOME": str(scratch / "config"),
               "XDG_STATE_HOME": str(scratch / "state")}
        if args.live_connection:
            connection = json.loads(args.live_connection.read_text())
            env.update(ZDS_MALCOLM_URL=connection["url"], ZDS_MALCOLM_USERNAME=connection["username"],
                       ZDS_MALCOLM_PASSWORD=connection["password"], ZDS_MALCOLM_CA_FILE=connection["ca_file"])
        if args.managed_workspace:
            env.update(ZDS_MALCOLM_WORKSPACE=str(args.managed_workspace.resolve()), ZDS_MALCOLM_RUNTIME_HOME=str(Path.home()))
        database = scratch / "core.db"
        # The command initializes a disposable schema and refuses the absent asset.
        seeded = subprocess.run([str(args.core), "--db", str(database), "malcolm", "import",
                                 "--tenant", "1", "--asset", "1", "--input", str(fixture)],
                                cwd=scratch, env=env, capture_output=True, timeout=30)
        if seeded.returncode != 1 or not database.exists():
            raise RuntimeError("disposable schema initialization failed")
        with sqlite3.connect(database) as db:
            if args.tenant_isolation:
                db.execute("INSERT INTO tenants(id,name,slug,enroll_secret) VALUES(2,'Empty demo customer','empty-demo',?)",
                           (secrets.token_hex(16),))
            db.execute("INSERT INTO assets(tenant_id,context,ip_address,hostname,first_seen,last_seen,"
                       "agent_last_heartbeat,last_authenticated_scan) "
                       "VALUES(1,'internal','192.0.2.20','malcolm-browser-fixture',"
                       "'2026-11-10T12:00:00Z','2026-11-10T12:00:00Z',"
                       "'0001-01-01T00:00:00Z','0001-01-01T00:00:00Z')")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        server_log = open(scratch / "server.log", "w+")
        def launch_core():
            process = subprocess.Popen([str(args.core), "--db", str(database), "serve", "--bind",
                                     "127.0.0.1", "--port", str(port), "--chain=false"],
                                    cwd=scratch, env=env, stdout=server_log, stderr=server_log)
            for _ in range(100):
                if process.poll() is not None:
                    server_log.seek(0)
                    raise RuntimeError("Core exited: " + server_log.read()[-2000:])
                try:
                    urllib.request.urlopen(base + "/login", timeout=1).close()
                    break
                except OSError:
                    time.sleep(.1)
            else:
                process.terminate()
                process.wait(timeout=10)
                raise RuntimeError("Core did not become ready")
            return process

        try:
            core = launch_core()
            profile = scratch / "chrome"
            browser = subprocess.Popen(["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                        "--headless", "--disable-gpu", "--no-first-run",
                                        "--no-default-browser-check", "--disable-background-networking",
                                        "--remote-debugging-port=0", "--remote-allow-origins=http://localhost",
                                        "--user-data-dir=" + str(profile), "about:blank"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            active = profile / "DevToolsActivePort"
            for _ in range(100):
                if active.exists():
                    break
                if browser.poll() is not None:
                    raise RuntimeError("Chrome exited")
                time.sleep(.1)
            else:
                raise RuntimeError("Chrome debugger did not start")
            debugport = int(active.read_text().splitlines()[0])
            with urllib.request.urlopen(f"http://127.0.0.1:{debugport}/json", timeout=5) as response:
                targets = json.load(response)
            ws = websocket.create_connection(targets[0]["webSocketDebuggerUrl"], origin="http://localhost", timeout=20)
            cdp(ws, next(counter), "Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 1080, "deviceScaleFactor": 1, "mobile": False})

            def run(expression):
                return evaluate(ws, next(counter), expression)

            def navigate(path, text):
                # Exercise human-paced page transitions under Core's real
                # per-IP limiter, including all static asset requests.
                time.sleep(1.1)
                cdp(ws, next(counter), "Page.navigate", {"url": base + path})
                wait(text)

            def wait(text):
                for _ in range(100):
                    if run("document.readyState === 'complete' && document.body.innerText.includes(" + json.dumps(text) + ")"):
                        return
                    time.sleep(.1)
                state = run("location.href + '\\n' + document.body.innerText")
                server_log.flush()
                server_log.seek(0)
                raise RuntimeError("browser did not render expected content: " + text + "\n" + state[-3000:] + "\nserver: " + server_log.read()[-1500:])

            navigate("/login", "Sign In")
            run("document.querySelector('input[name=key]').value=" + json.dumps(key) + ";document.querySelector('form').requestSubmit()")
            wait("CALDERA")
            navigate("/malcolm", "Import analysis results")
            if args.managed_workspace:
                for action in ("check", "start"):
                    selector = 'form[action="/malcolm/runtime/' + action + '"]'
                    if run("document.querySelector(" + json.dumps(selector) + ").querySelector('button').disabled"):
                        raise RuntimeError("prepared runtime control is unavailable: " + action)
                    run("document.querySelector(" + json.dumps(selector) + ").requestSubmit()")
                    wait("Local runtime controls")
                    deadline = time.monotonic() + 600
                    while time.monotonic() < deadline:
                        state = run("document.querySelector('#malcolm-runtime [role=status]')?.innerText || ''")
                        if action + ": completed" in state:
                            break
                        if "failed" in state:
                            raise RuntimeError("prepared runtime action failed: " + action)
                        time.sleep(.5)
                    else:
                        raise RuntimeError("prepared runtime action timed out: " + action)
                if args.controls_screenshot:
                    import base64
                    picture = cdp(ws, next(counter), "Page.captureScreenshot", {"format": "png"})
                    args.controls_screenshot.parent.mkdir(parents=True, exist_ok=True)
                    with args.controls_screenshot.open("xb") as output:
                        output.write(base64.b64decode(picture["data"]))
                # Let Core's existing per-IP bucket recover after the real page
                # navigations and static requests used by the lifecycle check.
                time.sleep(15)
            for iteration in range(2):
                if args.live_connection:
                    run("document.querySelector('#sync-asset').value='1';" +
                        "document.querySelector('#direction').value='destination';" +
                        "document.querySelector('#malcolm-from').value=" + json.dumps(args.start) + ";" +
                        "document.querySelector('#malcolm-to').value=" + json.dumps(args.end) + ";" +
                        "document.querySelector('form[action=\"/malcolm/sync\"]').requestSubmit()")
                else:
                    run("document.querySelector('#import-asset').value='1'")
                    document = cdp(ws, next(counter), "DOM.getDocument")
                    node = cdp(ws, next(counter), "DOM.querySelector", {"nodeId": document["root"]["nodeId"], "selector": "#malcolm-export"})
                    cdp(ws, next(counter), "DOM.setFileInputFiles", {"nodeId": node["nodeId"], "files": [str(fixture)]})
                    run("document.querySelector('form[action=\"/malcolm/import\"]').requestSubmit()")
                wait("Synthetic lab detection")
                if run("location.pathname") != "/malcolm" or run("new URLSearchParams(location.search).get('batch')") != "1":
                    raise RuntimeError("import did not retain stable batch identity")
                if args.live_connection:
                    evidence_text = run("document.querySelector('#main-content').innerText")
                    if evidence_text.count("udp observation") != 2 or not all(engine + " · " in evidence_text for engine in ("arkime", "zeek", "suricata")):
                        raise RuntimeError("native engine or transport metadata missing from evidence")
                    retained = run("[document.querySelector('#sync-asset').value,document.querySelector('#direction').value," +
                                   "document.querySelector('#malcolm-from').value,document.querySelector('#malcolm-to').value]")
                    if retained != ["1", "destination", args.start, args.end]:
                        raise RuntimeError("results page lost the submitted search selection")
                if iteration == 0:
                    if args.restart:
                        core.terminate()
                        core.wait(timeout=15)
                        if args.migrate:
                            destination = scratch / "recovered-data"
                            migration = subprocess.run([str(args.core), "--db", str(database), "data", "migrate", "--to", str(destination)],
                                                       cwd=scratch, env=env, capture_output=True, timeout=45)
                            if migration.returncode:
                                raise RuntimeError("disposable Core data migration failed")
                            database = destination / "zds-core.db"
                            if not database.is_file():
                                raise RuntimeError("migrated Core database missing")
                        core = launch_core()
                        navigate("/login", "Sign In")
                        run("document.querySelector('input[name=key]').value=" + json.dumps(key) +
                            ";document.querySelector('form').requestSubmit()")
                        wait("CALDERA")
                    navigate("/malcolm", "Import analysis results")
            if args.screenshot:
                import base64
                run("document.querySelector('#main-content').scrollTop=document.querySelector('#main-content').scrollHeight")
                size = cdp(ws, next(counter), "Page.getLayoutMetrics")["cssContentSize"]
                picture = cdp(ws, next(counter), "Page.captureScreenshot", {"format": "png", "captureBeyondViewport": True,
                              "clip": {"x": 0, "y": 0, "width": size["width"], "height": size["height"], "scale": 1}})
                args.screenshot.parent.mkdir(parents=True, exist_ok=True)
                with args.screenshot.open("xb") as output:
                    output.write(base64.b64decode(picture["data"]))
            time.sleep(1.1)
            downloaded = run("fetch('/malcolm/exports/1').then(async r => ({status:r.status, body:await r.text()}))")
            if downloaded["status"] != 200:
                raise RuntimeError("stored source download failed")
            navigate("/findings", "Synthetic lab detection")
            with sqlite3.connect(database) as db:
                counts = {table: db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                          for table in ("malcolm_batches", "malcolm_documents", "findings")}
                envelope, digest = db.execute("SELECT envelope,report_sha256 FROM malcolm_batches").fetchone()
            if counts != {"malcolm_batches": 1, "malcolm_documents": expected_documents, "findings": 1}:
                raise RuntimeError("browser import duplicated or lost data")
            if hashlib.sha256(envelope).hexdigest() != digest or downloaded["body"].encode() != bytes(envelope):
                raise RuntimeError("stored source download/hash differs from evidence")
            if not args.live_connection and bytes(envelope) != fixture.read_bytes():
                raise RuntimeError("stored source evidence differs from upload")
            request = urllib.request.Request(base + "/api/v1/reports/summary", headers={"X-API-Key": key})
            for attempt in range(8):
                try:
                    with urllib.request.urlopen(request, timeout=5) as response:
                        report = json.load(response)
                    break
                except urllib.error.HTTPError as error:
                    if error.code != 429 or attempt == 7:
                        raise
                    time.sleep(2)
            if report["findings"].get("medium") != 1:
                raise RuntimeError("imported alert missing from existing report")
            if args.pdf:
                import base64
                time.sleep(2)
                pdf = run("fetch('/reports/download-pdf').then(async r => ({status:r.status, type:r.headers.get('Content-Type'), " +
                          "body:btoa(Array.from(new Uint8Array(await r.arrayBuffer()), b=>String.fromCharCode(b)).join(''))}))")
                contents = base64.b64decode(pdf["body"])
                if pdf["status"] != 200 or pdf["type"] != "application/pdf" or not contents.startswith(b"%PDF-") or len(contents) > 2 << 20:
                    raise RuntimeError("authenticated PDF report download failed")
                args.pdf.parent.mkdir(parents=True, exist_ok=True)
                with args.pdf.open("xb") as output:
                    output.write(contents)
            if args.tenant_isolation:
                time.sleep(15)
                navigate("/malcolm?batch=1", "Synthetic lab detection")
                old_form = run("Object.fromEntries(new FormData(document.querySelector('form[action=\"/malcolm/sync\"]')))")
                run("document.querySelector('form[action=\"/switch-tenant\"] select').value='2';" +
                    "document.querySelector('form[action=\"/switch-tenant\"]').requestSubmit()")
                for _ in range(100):
                    if run("document.readyState==='complete' && location.pathname==='/' && " +
                           "document.querySelector('form[action=\"/switch-tenant\"] select')?.value==='2'"):
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError("browser customer selection did not change")
                foreign = run("Promise.all(['/malcolm?batch=1','/malcolm/exports/1','/findings','/api/v1/reports/summary'].map(" +
                              "p=>fetch(p).then(async r=>({status:r.status,body:await r.text()}))))")
                if foreign[0]["status"] != 200 or "Synthetic lab detection" in foreign[0]["body"] or foreign[1]["status"] != 404:
                    raise RuntimeError("import history or source evidence crossed customers")
                if foreign[2]["status"] != 200 or "Synthetic lab detection" in foreign[2]["body"] or json.loads(foreign[3]["body"])["findings"].get("total") != 0:
                    raise RuntimeError("findings or reports crossed customers")
                for values, expected in [(old_form, 409), (dict(old_form, tenant_id="2"), 404)]:
                    for attempt in range(8):
                        denied = run("fetch('/malcolm/sync',{method:'POST',body:new URLSearchParams(" + json.dumps(values) +
                                     ")}).then(r=>r.status)")
                        if denied != 429:
                            break
                        time.sleep(2)
                    if denied != expected:
                        raise RuntimeError(f"stale customer or foreign asset import returned {denied}, expected {expected}")
                for attempt in range(8):
                    switched = run("fetch('/switch-tenant',{method:'POST',body:new URLSearchParams({tenant_id:'1',csrf_token:" +
                                   json.dumps(old_form["csrf_token"]) + "})}).then(r=>r.status)")
                    if switched != 429:
                        break
                    time.sleep(2)
                if switched != 200:
                    raise RuntimeError("could not restore the source customer selection")
                time.sleep(15)
                navigate("/malcolm?batch=1", "Synthetic lab detection")
                with sqlite3.connect(database) as db:
                    after = {table: db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table in counts}
                if after != counts:
                    raise RuntimeError("denied customer imports changed stored evidence")
            print(json.dumps({"login": "passed", "page": "passed", "live_sync" if args.live_connection else "upload": "passed",
                              "repeat_import": "passed", "findings_page": "passed",
                              "stored_evidence": "passed", "report_summary": "passed", "rows": counts,
                              "core_restart": "passed" if args.restart else "not exercised",
                              "data_migration": "passed" if args.migrate else "not exercised",
                              "pdf_download": "passed" if args.pdf else "not exercised",
                              "tenant_isolation": "passed" if args.tenant_isolation else "not exercised",
                              "runtime_start_and_check": "passed" if args.managed_workspace else "not exercised"}))
        finally:
            if ws:
                ws.close()
            for process in (browser, core):
                if process and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            server_log.close()


if __name__ == "__main__":
    main()
