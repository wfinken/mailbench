"""Offline subprocess tests for the public CLI contract; no external DNS or SMTP."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
examples = Path(__file__).resolve().parent.parent / 'examples'

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def tests(data):
    return {f['test']: f for f in data['findings']}

def listen(*args):
    """Starts the test server and waits until it takes connections."""
    port = free_port()
    server = subprocess.Popen([binary, 'listen', '--bind', str(port), '--for', '20', *args, '--json'], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    server.stderr.readline()
    return server, f'127.0.0.1:{port}'

def run(*args, expected=0, stdin=None):
    result = subprocess.run([binary, *args, '--json'], input=stdin, text=True, capture_output=True, timeout=15)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    data = json.loads(result.stdout)
    assert data['schema_version'] == 1
    return data

with tempfile.TemporaryDirectory() as directory:
    os.environ['MAILBENCH_CONFIG_DIR'] = directory
    message = str(Path(directory) / 'test.eml')
    run('message', 'build', '--from', 'a@example.com', '--to', 'b@example.net', '--body', 'Hello 🌍', '--output', message)
    data = run('message', 'inspect', message, '--save')
    assert data['findings'][0]['evidence']['from'] == 'a@example.com'
    session_id = data['id']
    assert len(run('history', 'list')['findings'][0]['evidence']['sessions']) == 1
    report = str(Path(directory) / 'report.html')
    run('report', session_id, '--format', 'html', '--output', report)
    assert Path(report).read_text().startswith('<!doctype html>')
    run('history', 'delete', session_id)
    assert run('history', 'list')['findings'][0]['evidence']['sessions'] == []
    run('profile', 'show', '../escape', expected=3)
    run('send', 'localhost:2525', '--from', 'a@example.com', '--to', 'b@example.net', '--subject', 'bad\r\nBcc: injected', '--dry-run', expected=3)
    dry = run('send', 'localhost:2525', '--from', 'a@example.com', '--to', 'b@example.net', '--dry-run')
    assert 'X-Mailbench-ID:' in dry['findings'][0]['evidence']['message']

    # Reading messages. The samples are made up, so nothing here needs the network.
    received, sent = str(examples / 'suspicious.eml'), str(examples / 'suspicious-as-sent.eml')
    seen = tests(run('message', 'analyze', received, '--offline', expected=1))
    assert seen['message.safety']['status'] in ('WARN', 'FAIL'), seen
    assert seen['message.path']['evidence']['rows'], seen
    assert tests(run('message', 'compare', sent, received, expected=2))['compare.signature']['status'] == 'WARN'
    scrubbed = str(Path(directory) / 'scrubbed.eml')
    run('message', 'scrub', received, '--output', scrubbed)
    assert '10.0.0.5' not in Path(scrubbed).read_text()
    run('message', 'scrub', received, '--output', scrubbed, expected=3)  # Never overwrites.
    mailbox = Path(directory) / 'one.mbox'
    mailbox.write_bytes(b'From a@example.com Wed Dec 30 00:00:00 2026\n' + Path(received).read_bytes())
    run('message', 'convert', str(mailbox), '--output', str(Path(directory) / 'converted.eml'))
    attached = Path(directory) / 'attached.eml'
    attached.write_bytes(b'From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHi\r\n'
                         b'--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename="../../note.txt"\r\n\r\nsaved\r\n--b--\r\n')
    files = Path(directory) / 'files'
    run('message', 'extract', str(attached), '--output', str(files))
    assert len(list(files.iterdir())) == 1 and not list(Path(directory).parent.glob('note.txt'))  # Can't escape the folder.
    run('bounce', '--text', '550 5.1.1 User unknown', expected=1)
    figures = tests(run('aggregate', str(examples / 'dmarc-report.xml'), expected=2))['report.dmarc']['evidence']['facts']
    assert {'label': 'Failed', 'value': '40'} in figures, figures

    # The test server, and the probes against it.
    server, address = listen('--count', '1')
    run('send', address, '--tls-mode', 'off', '--from', 'a@example.com', '--to', 'b@example.net', '--subject', 'Hi', expected=2)
    output, _ = server.communicate(timeout=20)
    assert tests(json.loads(output))['listen']['status'] == 'PASS', output
    server, address = listen('--count', '1', '--behavior', 'reject')
    run('send', address, '--tls-mode', 'off', '--from', 'a@example.com', '--to', 'b@example.net', expected=1)
    server.kill()
    server.communicate()
    server, address = listen()
    run('probe', address, '--tls-mode', 'off', expected=3)  # Needs --authorized.
    probed = tests(run('probe', address, '--authorized', '--tls-mode', 'off', '--domain', 'example.com', '--to', 'b@example.com', expected=1))
    assert probed['probe.relay']['status'] == 'FAIL' and probed['probe.smuggling']['status'] == 'PASS', probed
    server.kill()
    server.communicate()
    print('CLI contract checks passed')
