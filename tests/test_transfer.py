"""Test tích hợp phần quyền, truyền file và thư mục qua TCP."""
import hashlib
import io
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'web'))
from tcp_client import FILE_DATA, FILE_END, FileClient, ServerError  # noqa: E402

PASSWORD = 'password123'


class TransferTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]
        self.server = subprocess.Popen([str(ROOT / 'server/file_server'), str(self.port),
                                        str(self.dir / 'metadata.db')],
                                       cwd=self.dir, stderr=subprocess.DEVNULL)
        self.addCleanup(self.server.wait)
        self.addCleanup(self.server.terminate)
        for _ in range(100):
            try:
                FileClient('127.0.0.1', self.port).close()
                break
            except OSError:
                time.sleep(.02)
        self.a, self.a_root = self.user('alice')
        self.b, self.b_root = self.user('bobby')

    def login(self, name):
        client = FileClient('127.0.0.1', self.port)
        self.addCleanup(client.close)
        return client, client.request('LOGIN', username=name, password=PASSWORD)['root_id']

    def user(self, name):
        client = FileClient('127.0.0.1', self.port)
        client.request('REGISTER', username=name, password=PASSWORD)
        client.close()
        return self.login(name)

    def put(self, client, parent, name, content):
        return client.upload(parent, name, len(content), io.BytesIO(content))

    def get(self, client, file_id):
        client.download_begin(file_id)
        return b''.join(client.download_chunks())

    def fails(self, code, action, *args, **kwargs):
        with self.assertRaises(ServerError) as caught:
            action(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def names(self, client, parent):
        return [i['name'] for i in client.request('LIST', parent_id=parent)['items']]

    def temp_files(self):
        return list((self.dir / 'storage/tmp').iterdir())

    def blobs(self):
        return list((self.dir / 'storage/blobs').iterdir())

    def test_roundtrip(self):
        """0 byte, NUL/CRLF, tên Unicode, đúng biên khúc và chunk cuối lẻ."""
        cases = {'rỗng.txt': b'', 'a b\'"đ.bin': b'\0\r\n\xff' * 7, '64k': os.urandom(65536),
                 'lẻ': os.urandom(65536 * 5 + 3)}
        for name, content in cases.items():
            file_id = self.put(self.a, self.a_root, name, content)
            self.assertEqual(self.get(self.a, file_id), content)
        self.assertEqual(self.names(self.a, self.a_root), list(cases))
        self.assertEqual(self.temp_files(), [])

    def test_bad_end_is_rejected(self):
        """Thừa, thiếu byte hoặc sai hash: báo lỗi một lần, không hiện file, không còn .part."""
        good = hashlib.sha256(b'abc').hexdigest()
        for size, sha in ((4, good), (2, good), (3, '0' * 64)):
            self.a.request('UPLOAD_BEGIN', parent_id=self.a_root, name='x', size=size)
            self.assertEqual(self.names(self.b, self.b_root), [])
            self.a.send_frame(FILE_DATA, b'abc')
            self.a.send_frame(FILE_END, b'{"size":%d,"sha256":"%s"}' % (size, sha.encode()))
            self.fails('INTEGRITY_ERROR', self.a.read_response)
        self.assertEqual(self.names(self.a, self.a_root), [])
        self.assertEqual(self.temp_files() + self.blobs(), [])

    def test_disconnect_and_cancel_clean_up(self):
        other, _ = self.login('alice')
        other.request('UPLOAD_BEGIN', parent_id=self.a_root, name='x', size=1000)
        other.send_frame(FILE_DATA, b'abc')
        self.fails('CONFLICT', self.put, self.a, self.a_root, 'x', b'1')
        self.assertEqual(len(self.temp_files()), 1)
        other.close()
        time.sleep(.5)
        self.assertEqual(self.temp_files(), [])
        self.a.request('UPLOAD_BEGIN', parent_id=self.a_root, name='x', size=1000)
        self.fails('INVALID_STATE', self.a.request, 'LIST')
        self.a.request('CANCEL')
        self.put(self.a, self.a_root, 'x', b'1')

    def test_download_lock(self):
        """Đang tải thì không xóa được; hủy tải xong thì xóa được, kết nối vẫn dùng tiếp."""
        file_id = self.put(self.a, self.a_root, 'big', os.urandom(20_000_000))
        self.a.download_begin(file_id)
        chunks = self.a.download_chunks()
        next(chunks)
        other, _ = self.login('alice')
        self.fails('BUSY', other.request, 'DELETE', id=file_id)
        self.assertEqual(self.names(other, self.a_root), ['big'])
        chunks.close()
        self.a.request('DELETE', id=file_id)
        self.assertEqual(self.blobs(), [])

    def test_permissions(self):
        """PRIVATE, GRANT, REVOKE, PUBLIC và chỉ chủ sở hữu được quản lý quyền."""
        folder = self.a.request('MKDIR', parent_id=self.a_root, name='chung')['id']
        file_id = self.put(self.a, folder, 'f', b'data')
        self.fails('FORBIDDEN', self.b.download_begin, file_id)
        self.fails('FORBIDDEN', self.b.request, 'GET_ACL', id=folder)
        self.fails('NOT_FOUND', self.a.request, 'GRANT', id=folder, username='nobody', permissions=5)
        for bad in (0, 8, 1.5, 'r'):
            self.fails('BAD_REQUEST', self.a.request, 'GRANT', id=folder, username='bobby',
                       permissions=bad)
        self.fails('FORBIDDEN', self.a.request, 'SET_VISIBILITY', id=self.a_root, visibility='PUBLIC')

        self.a.request('GRANT', id=folder, username='bobby', permissions=5, recursive=True)
        acl = self.a.request('GET_ACL', id=file_id)
        self.assertEqual((acl['visibility'], acl['entries']),
                         ('SHARED', [{'username': 'bobby', 'permissions': 5}]))
        self.assertEqual(self.get(self.b, file_id), b'data')
        self.fails('FORBIDDEN', self.put, self.b, folder, 'new', b'')
        self.a.request('GRANT', id=folder, username='bobby', permissions=7)
        self.put(self.b, folder, 'new', b'')

        self.a.request('REVOKE', id=folder, username='bobby', recursive=True)
        self.fails('FORBIDDEN', self.b.download_begin, file_id)
        self.a.request('SET_VISIBILITY', id=file_id, visibility='PUBLIC')
        self.assertEqual(self.get(self.b, file_id), b'data')
        self.a.request('SET_VISIBILITY', id=file_id, visibility='PRIVATE')
        self.fails('FORBIDDEN', self.b.download_begin, file_id)

    def test_folder_manifest(self):
        """Cây nhiều cấp, thư mục rỗng, nhiều trang; tải lên rồi tải manifest về phải khớp."""
        entries = [{'path': 'gốc', 'kind': 'DIR'}, {'path': 'gốc/rỗng', 'kind': 'DIR'}]
        for i in range(150):
            entries.append({'path': f'gốc/thư mục "{i}"', 'kind': 'DIR'})
            entries.append({'path': f'gốc/thư mục "{i}"/tệp.bin', 'kind': 'FILE'})
        ids = self.a.send_manifest(self.a_root, entries)
        for entry, folder in zip(entries, ids):
            if entry['kind'] == 'FILE':
                self.put(self.a, folder, entry['path'].split('/')[-1], entry['path'].encode())
        result = self.a.get_manifest(ids[0])
        self.assertEqual([{'path': e['path'], 'kind': e['kind']} for e in result], entries)
        for entry in result:
            if entry['kind'] == 'FILE':
                self.assertEqual(self.get(self.a, entry['id']), entry['path'].encode())

        self.fails('CONFLICT', self.a.send_manifest, self.a_root, entries[:1])
        self.fails('NOT_FOUND', self.a.send_manifest, self.a_root,
                   [{'path': 'khong-co/x', 'kind': 'DIR'}])
        for bad in ('../x', '/x', 'a//b', ''):
            with self.assertRaises(ServerError):
                self.a.send_manifest(self.a_root, [{'path': bad, 'kind': 'DIR'}])
        self.fails('FORBIDDEN', self.b.send_manifest, self.a_root, [{'path': 'x', 'kind': 'DIR'}])
        self.fails('FORBIDDEN', self.b.get_manifest, ids[0])


if __name__ == '__main__':
    unittest.main()
