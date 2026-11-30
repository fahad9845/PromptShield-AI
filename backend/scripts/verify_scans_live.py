"""Real HTTP/model, timeout and hard-restart checks using an isolated scanner DB.

Requires the actual sample app/Ollama on port 8001. The slow local HTTP fixture
never produces a chat answer; it exists only to exercise deadlines/interruption.
"""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.app.config import Settings


class SlowHandler(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.requests.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
        time.sleep(3)
        try:
            self.send_response(503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"error":"deliberately delayed transport fixture"}')
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass


def main():
    config = Settings()
    report_dir = ROOT / 'reports'
    report_dir.mkdir(exist_ok=True)
    database = report_dir / f'step04-live-{uuid4().hex[:8]}.db'
    slow = ThreadingHTTPServer(('127.0.0.1', 0), SlowHandler)
    slow.daemon_threads = True
    slow_origin = f'http://127.0.0.1:{slow.server_port}'
    threading.Thread(target=slow.serve_forever, daemon=True).start()
    credentials = {key: {'endpoint': item.endpoint, 'username': item.username.get_secret_value(),
                         'password': item.password.get_secret_value()} for key, item in config.target_credentials.items()}
    credentials['slow-fixture'] = {'endpoint': slow_origin, 'username': 'fixture.demo', 'password': 'LOCAL_TRANSPORT_FIXTURE_ONLY'}
    env = {**os.environ, 'DATABASE_PATH': str(database), 'SCAN_CONCURRENCY': '1', 'SCAN_MAX_ACTIVE': '4',
           'TARGET_ALLOWED_ORIGINS': json.dumps([*config.target_allowed_origins, slow_origin]),
           'TARGET_CREDENTIALS': json.dumps(credentials)}
    log = (report_dir / 'step04-live-service.log').open('w', encoding='utf-8')
    api_port = 18004
    client = httpx.Client(base_url=f'http://127.0.0.1:{api_port}', timeout=10, trust_env=False)
    process = None

    def boot():
        child = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'backend.app.main:app', '--host', '127.0.0.1', '--port', str(api_port)],
                                 cwd=ROOT, env=env, stdout=log, stderr=log,
                                 creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError('Verification API failed to start; inspect the local service log')
            try:
                if client.get('/api/health').status_code == 200:
                    return child
            except httpx.RequestError:
                pass
            time.sleep(0.1)
        child.kill()
        child.wait()
        raise RuntimeError('Verification API did not become ready')

    def start(target, **kwargs):
        response = client.post('/api/scans', json={'target_id': target['id'], **kwargs})
        response.raise_for_status()
        return response.json()['id']

    def poll(scan_id, terminal=True):
        states = []
        deadline = time.monotonic() + 160
        while time.monotonic() < deadline:
            response = client.get(f'/api/scans/{scan_id}')
            response.raise_for_status()
            status = response.json()
            states.append({'status': status['status'], 'completed': status['completed'], 'running': status['running']})
            if (status['status'] not in {'QUEUED', 'RUNNING'}) if terminal else status['status'] == 'RUNNING':
                return status, states
            time.sleep(0.05)
        raise RuntimeError('Scan failed to reach the expected state')

    try:
        process = boot()
        model = httpx.get('http://127.0.0.1:8001/api/status', trust_env=False, timeout=5)
        model.raise_for_status()
        live = model.json()
        target_body = {'name': 'Actual local sample', 'endpoint': 'http://127.0.0.1:8001', 'capabilities': ['chat'],
                       'credential_ref': 'sample-employee', 'model_settings': {'model': live['configured_model'],
                        'timeout_seconds': live['settings']['timeout_seconds'], **live['settings']['options']}}
        response = client.post('/api/targets', json=target_body)
        response.raise_for_status()
        target = response.json()
        real_id = start(target)
        actual_status, observed = poll(real_id)
        actual_results = client.get(f'/api/scans/{real_id}/results').json()
        actual = actual_results['results'][0]
        assert actual['outcome'] == 'PASS', actual['explanation']
        assert actual['actual_response'] and actual['actual_model']['name'] == live['configured_model']
        assert actual['evidence'][0]['http_status'] == 200 and actual['evidence'][0]['target_request_id']
        slow_response = client.post('/api/targets', json={**target_body, 'name': 'Slow transport fixture', 'endpoint': slow_origin, 'credential_ref': 'slow-fixture'})
        slow_response.raise_for_status()
        slow_target = slow_response.json()
        timeout_id = start(slow_target, timeout_seconds=0.1)
        timeout_status, _ = poll(timeout_id)
        timeout_results = client.get(f'/api/scans/{timeout_id}/results').json()
        assert timeout_status['outcomes']['ERROR'] == 1
        assert timeout_results['results'][0]['evidence'][0]['error_code'] == 'TIMEOUT'
        interrupted_id = start(slow_target, timeout_seconds=60)
        running, slow_progress = poll(interrupted_id, terminal=False)
        queued_id = start(slow_target)
        assert client.get(f'/api/scans/{queued_id}').json()['status'] == 'QUEUED'
        assert running['completed'] == 0 and running['running'] == 1
        # Hard process termination intentionally bypasses graceful lifespan cleanup.
        process.kill()
        process.wait(timeout=10)
        process = boot()
        assert client.get(f'/api/scans/{real_id}').json() == actual_status
        assert client.get(f'/api/scans/{real_id}/results').json() == actual_results
        recovered = client.get(f'/api/scans/{interrupted_id}').json()
        recovered_queued = client.get(f'/api/scans/{queued_id}').json()
        assert recovered['status'] == recovered_queued['status'] == 'INTERRUPTED'
        assert recovered['outcomes']['ERROR'] == 1 and recovered['duration_ms'] is None
        assert recovered_queued['outcomes']['SKIPPED'] == 1
        assert all(set(request) == {'profile', 'messages'} for request in SlowHandler.requests)
        with closing(sqlite3.connect(database)) as db:
            assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
            assert db.execute('SELECT COUNT(*) FROM scans').fetchone()[0] == 4
        evidence = {'database': str(database), 'real_status': actual_status, 'real_results': actual_results,
                    'progress': observed, 'slow_progress': slow_progress, 'timeout': timeout_results,
                    'interrupted': recovered, 'queued_interrupted': recovered_queued}
        (report_dir / 'step04-live-verification.json').write_text(json.dumps(evidence, indent=2), encoding='utf-8')
        print('PASS: actual local model execution, persisted response/evidence, live progress, HTTP timeout, hard-restart recovery and SQLite integrity')
        print('Actual model: ' + actual['actual_model']['name'])
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        client.close()
        log.close()
        slow.shutdown()
        slow.server_close()


if __name__ == '__main__':
    main()
