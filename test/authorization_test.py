# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the opt-in HTTPS control API on an isolated loopback listener."""

import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = pathlib.Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else 'bin/snapserver').resolve()
PASSWORD = 'test-only-password'


def basic(user):
    encoded = base64.b64encode(f'{user}:{PASSWORD}'.encode()).decode()
    return {'Authorization': f'Basic {encoded}'}


def rpc(connection, method='Server.GetStatus', headers=None, params=None):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}})
    connection.request('POST', '/jsonrpc', body, {'Content-Type': 'application/json', **(headers or {})})
    response = connection.getresponse()
    data = response.read()
    return response.status, json.loads(data) if data else {}


@contextmanager
def protected_server(authorization_enabled="true", allow_http=False):
    with tempfile.TemporaryDirectory() as tmpdir:
        directory = pathlib.Path(tmpdir)
        with socket.socket() as control_port, socket.socket() as input_port:
            control_port.bind(('127.0.0.1', 0))
            input_port.bind(('127.0.0.1', 0))
            port = control_port.getsockname()[1]
            source_port = input_port.getsockname()[1]
        salt = bytes(range(16))
        digest = hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), salt, 600_000).hex()
        verifier = f'pbkdf2-sha256${salt.hex()}${digest}'
        config = directory / 'snapserver.conf'
        config.write_text(f'''[server]
mdns_enabled = false
threads = 2
datadir = {directory}
[http]
enabled = {str(allow_http).lower()}
bind_to_address = 127.0.0.1
port = {port}
ssl_enabled = true
ssl_port = {port}
ssl_bind_to_address = 127.0.0.1
[tcp-control]
enabled = false
port = {port}
[tcp-streaming]
enabled = false
[stream]
source = tcp://127.0.0.1:{source_port}?name=Fixture&codec=pcm
[authorization]
enabled = {authorization_enabled}
role = reader:Server.GetStatus
role = admin:Server.GetStatus,Server.GetActivityLog,Control.Notifications
role = speaker:Streaming
user = reader:{verifier}:reader
user = admin:{verifier}:admin
user = speaker:{verifier}:speaker
stream_client = speaker:fixture-speaker
''')
        subprocess.run([BINARY, 'auth', 'setup', '-c', str(config), '--tls-host', '127.0.0.1'],
                       input=f'fixture-setup\n{PASSWORD}\n{PASSWORD}\n', check=True, capture_output=True, text=True, timeout=5)
        generated_cert = next(line.split('=', 1)[1].strip() for line in config.read_text().splitlines()
                              if line.startswith('certificate = '))
        cert = directory / 'server.crt'
        cert.write_bytes(pathlib.Path(generated_cert).read_bytes())
        context = ssl.create_default_context(cafile=str(cert))
        with (directory / 'log').open('w+') as log:
            proc = subprocess.Popen([BINARY, '-c', str(config)], stdout=log, stderr=log)
            try:
                for _ in range(80):
                    if proc.poll() is not None:
                        break
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise AssertionError('Snapserver did not listen')
                if proc.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read())
                yield port, context, directory, source_port
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
            log.seek(0)
            assert PASSWORD not in log.read()


class AuthorizationTest(unittest.TestCase):
    def test_rejects_mistyped_authorization_setting(self):
        with self.assertRaisesRegex(AssertionError, 'enabled must be true or false'):
            with protected_server(authorization_enabled='tru'):
                self.fail('Snapserver accepted a mistyped authorization setting')

    def test_rejects_plain_http_in_protected_mode(self):
        with self.assertRaisesRegex(AssertionError, 'requires HTTPS and disabled HTTP'):
            with protected_server(allow_http=True):
                self.fail('Snapserver enabled authorization with a plaintext listener')

    def test_requires_credentials_per_http_request(self):
        with protected_server() as (port, context, _, _):
            connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=3)
            try:
                self.assertEqual(rpc(connection)[0], 401)
                status, body = rpc(connection, headers=basic('reader'))
                self.assertEqual(status, 200)
                self.assertIn('server', body['result'])
                self.assertEqual(rpc(connection)[0], 401)
            finally:
                connection.close()

    def test_activity_log_requires_its_own_permission(self):
        with protected_server() as (port, context, _, _):
            connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=3)
            try:
                status, body = rpc(connection, 'Server.GetActivityLog', basic('reader'))
                self.assertEqual(status, 200)
                self.assertEqual(body['error']['code'], 403)
                status, body = rpc(connection, 'Server.GetActivityLog', basic('admin'))
                self.assertEqual(status, 200)
                self.assertEqual(body['result']['events'], [])
            finally:
                connection.close()

    def test_snapclient_plays_audio_with_its_device_credentials(self):
        with protected_server() as (port, context, directory, source_port):
            credentials = directory / 'speaker.credentials'
            credentials.write_text(f'speaker:{PASSWORD}\n')
            credentials.chmod(0o600)
            pcm = directory / 'speaker.pcm'
            connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=3)
            with (directory / 'speaker.log').open('w+') as log:
                client = subprocess.Popen([
                    BINARY.with_name('snapclient'), f'--auth-file={credentials}',
                    f'--server-cert={directory / "server.crt"}', '--hostID=fixture-speaker',
                    f'--player=file:filename={pcm}', f'wss://127.0.0.1:{port}',
                ], stdout=log, stderr=log)
                try:
                    for _ in range(20):
                        _, status = rpc(connection, headers=basic('reader'))
                        groups = status['result']['server']['groups']
                        if any(item['id'] == 'fixture-speaker' and item['connected']
                               for group in groups for item in group['clients']):
                            break
                        self.assertIsNone(client.poll())
                        time.sleep(.05)
                    else:
                        log.seek(0)
                        self.fail(f'Snapclient did not finish Hello: {log.read()}')

                    marker = b'\x00\x20' * 8
                    chunk = marker * 240
                    with socket.create_connection(('127.0.0.1', source_port), timeout=3) as source:
                        for _ in range(150):
                            source.sendall(chunk)
                            if pcm.exists() and marker in pcm.read_bytes():
                                break
                            time.sleep(.02)
                        else:
                            log.seek(0)
                            self.fail(f'Snapclient did not play fixture audio: {log.read()}')
                finally:
                    connection.close()
                    if client.poll() is None:
                        client.terminate()
                        client.wait(timeout=5)
                log.seek(0)
                self.assertNotIn(PASSWORD, log.read())


class AuthorizationSetupTest(unittest.TestCase):
    def test_setup_help_describes_account_roles(self):
        result = subprocess.run([BINARY, 'auth', 'setup', '--help'], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--role', result.stdout)

    def setup_account(self, config, fields, role=None, tls_host=None):
        command = [BINARY, 'auth', 'setup', '-c', str(config)]
        if role is not None:
            command += ['--role', role]
        if tls_host is not None:
            command += ['--tls-host', tls_host]
        return subprocess.run(command, input='\n'.join([*fields, '']), capture_output=True, text=True, timeout=5)

    def test_creates_a_controller_without_enabling_authentication(self):
        with tempfile.TemporaryDirectory() as temp:
            config = pathlib.Path(temp) / 'snapserver.conf'
            config.write_text('# local config\n[authorization]\nenabled = false\n\n[http]\nport = 19123\n')
            config.chmod(0o640)
            result = self.setup_account(config, ['homeassistant', PASSWORD, PASSWORD])
            self.assertEqual(result.returncode, 0, result.stderr)
            output = config.read_text()
            authorization = output.split('[authorization]', 1)[1].split('[', 1)[0]
            self.assertIn('enabled = false', authorization.splitlines())
            self.assertTrue(output.endswith('[http]\nport = 19123\n'))
            self.assertEqual(output.count('[authorization]'), 1)
            self.assertEqual(config.stat().st_mode & 0o777, 0o640)
            line = next(line for line in output.splitlines() if line.startswith('user = homeassistant:'))
            verifier = line.split(':')[1]
            algorithm, salt, digest = verifier.split('$')
            self.assertEqual(algorithm, 'pbkdf2-sha256')
            self.assertEqual(hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), bytes.fromhex(salt), 600_000).hex(), digest)
            self.assertNotIn(PASSWORD, output + result.stdout + result.stderr)

            duplicate = self.setup_account(config, ['homeassistant', PASSWORD, PASSWORD])
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertEqual(config.read_text(), output)

    def test_creates_a_speaker_bound_to_its_client_id(self):
        with tempfile.TemporaryDirectory() as temp:
            config = pathlib.Path(temp) / 'snapserver.conf'
            config.write_text('[server]\nthreads = 2\n')
            result = self.setup_account(config, ['speaker', 'fixture-speaker#2', PASSWORD, PASSWORD], role='speaker')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(config.read_text().splitlines()[-1], 'stream_client = speaker:fixture-speaker#2')

    def test_generates_self_signed_tls_for_the_requested_host(self):
        with tempfile.TemporaryDirectory() as temp:
            config = pathlib.Path(temp) / 'snapserver.conf'
            config.write_text('[http]\nenabled = true\nssl_enabled = false\n')
            result = self.setup_account(config, ['homeassistant', PASSWORD, PASSWORD], tls_host='snapcast.local')
            self.assertEqual(result.returncode, 0, result.stderr)
            output = config.read_text()
            self.assertIn('ssl_enabled = false', output)
            self.assertNotIn('enabled', output.split('[authorization]', 1)[1].split('[', 1)[0])
            certificate, key = (pathlib.Path(line.split('=', 1)[1].strip()) for line in output.splitlines()
                                if line.startswith(('certificate = ', 'certificate_key = ')))
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            context = ssl.create_default_context(cafile=str(certificate))
            context.load_cert_chain(certificate, key)
            subprocess.run(['openssl', 'verify', '-CAfile', str(certificate), '-verify_hostname', 'snapcast.local', str(certificate)],
                           check=True, capture_output=True)
            duplicate = self.setup_account(config, ['second', PASSWORD, PASSWORD], tls_host='127.0.0.1')
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertEqual(config.read_text(), output)

    def test_password_mismatch_leaves_config_untouched(self):
        with tempfile.TemporaryDirectory() as temp:
            config = pathlib.Path(temp) / 'snapserver.conf'
            original = '[authorization]\nenabled = false\n'
            config.write_text(original)
            result = self.setup_account(config, ['homeassistant', PASSWORD, 'different'])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Passwords do not match', result.stderr)
            self.assertEqual(config.read_text(), original)


if __name__ == '__main__':
    unittest.main()
