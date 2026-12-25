"""Test cầu nối Web qua HTTP thật; bỏ qua nếu máy chưa cài Flask."""
import http.client
import importlib.util
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
USER = {'username': 'alice', 'password': 'password123'}


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


@unittest.skipUnless(importlib.util.find_spec('flask'), 'Chưa cài Flask')
class WebTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name)
        self.sid = ''
        port, self.port = free_port(), free_port()
        self.start([str(ROOT / 'server/file_server'), str(port), 'metadata.db'], port)
        self.start([sys.executable, str(ROOT / 'web/app.py'), '127.0.0.1', str(port),
                    str(self.port)], self.port)
        self.call('POST', '/api/register', USER)
        self.root = self.login()
        self.content = os.urandom(20_000_000)
        self.file_id = self.call('PUT', self.upload_url('big'), self.content)[1]['data']['id']

    def start(self, args, port):
        process = subprocess.Popen(args, cwd=self.dir, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.terminate)
        for _ in range(200):
            try:
                socket.create_connection(('127.0.0.1', port)).close()
                return
            except OSError:
                time.sleep(.05)
        self.fail('Không khởi động được ' + args[0])

    def call(self, method, url, body=None):
        headers = {'Cookie': 'sid=' + self.sid}
        if isinstance(body, dict):
            headers['Content-Type'] = 'application/json'
            body = json.dumps(body)
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, url, body, headers)
        reply = connection.getresponse()
        data = reply.read()
        cookie = reply.getheader('Set-Cookie')
        if cookie:
            self.sid = cookie.split('sid=')[1].split(';')[0]
        is_json = reply.getheader('Content-Type', '').startswith('application/json')
        if is_json:
            return reply.status, json.loads(data)
        return reply.status, data

    def command(self, cmd, **args):
        return self.call('POST', '/api/command', {'cmd': cmd, 'args': args})[1]

    def login(self):
        return self.call('POST', '/api/login', USER)[1]['data']['root_id']

    def upload_url(self, name):
        return f'/api/upload?parent_id={self.root}&name={name}'

    def interrupt(self, request_line, extra=b''):
        """Gửi request rồi đóng socket khi mới xong một phần."""
        with socket.create_connection(('127.0.0.1', self.port)) as sock:
            sock.sendall(f'{request_line} HTTP/1.1\r\nCookie: sid={self.sid}\r\n'.encode() + extra)
            time.sleep(.2)
        time.sleep(.3)

    def test_interrupted_transfers_return_connections(self):
        for i in range(3):  # Nhiều hơn 2 kết nối truyền file của một phiên.
            self.interrupt(f'GET /api/download/{self.file_id}', b'\r\n')
            self.interrupt('PUT ' + self.upload_url('part'),
                           b'Content-Length: 9999999\r\n\r\n' + b'x' * 300000)
        self.assertEqual(self.call('HEAD', f'/api/download/{self.file_id}')[0], 405)
        self.assertEqual(self.call('GET', f'/api/download/{self.file_id}')[1], self.content)
        self.assertEqual(list((self.dir / 'storage/tmp').iterdir()), [])
        self.assertTrue(self.command('DELETE', id=self.file_id)['ok'])
        with sqlite3.connect(self.dir / 'metadata.db') as db:
            uploads = db.execute("SELECT count(*) FROM audit_logs WHERE action = 'UPLOAD' "
                                 "AND result = 'IO_ERROR'").fetchone()[0]
            downloads = db.execute("SELECT count(*) FROM audit_logs "
                                   "WHERE action = 'DOWNLOAD'").fetchone()[0]
        self.assertEqual(uploads, 3)
        self.assertEqual(downloads, 4)  # 3 lượt bị ngắt + 1 lượt đủ, mỗi lượt đúng một dòng.

    def test_login_again_closes_old_session(self):
        for _ in range(12):  # 12 phiên x 3 kết nối sẽ vượt 30 nếu phiên cũ không được đóng.
            self.assertEqual(self.login(), self.root)

    def test_errors(self):
        self.assertEqual(self.command('DOWNLOAD_BEGIN', id=self.file_id)['code'], 'BAD_REQUEST')
        self.assertEqual(self.call('PUT', self.upload_url('big'), self.content)[1]['code'],
                         'CONFLICT')
        entries = [{'path': 'a', 'kind': 'DIR'}, {'path': 'a/thieu/b', 'kind': 'DIR'}]
        reply = self.call('POST', '/api/manifest', {'parent_id': self.root, 'entries': entries})[1]
        self.assertEqual(reply['code'], 'NOT_FOUND')
        names = [i['name'] for i in self.command('LIST', parent_id=self.root)['data']['items']]
        self.assertEqual(names, ['big'])  # Trang manifest lỗi không để lại thư mục.


if __name__ == '__main__':
    unittest.main()
