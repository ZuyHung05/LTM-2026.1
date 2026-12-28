"""Test tích hợp phần quyền, truyền file và thư mục qua TCP."""
import hashlib
import io
import os
import pathlib
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing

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

        # Public và Share 1-1 tồn tại đồng thời + điều chỉnh quyền ghi cho Public.
        c, _ = self.user('charlie')
        self.fails('BAD_REQUEST', self.a.request, 'SET_VISIBILITY', id=folder,
                   visibility='PUBLIC', permissions=0)
        self.fails('BAD_REQUEST', self.a.request, 'SET_VISIBILITY', id=folder,
                   visibility='PUBLIC', permissions=8)
        self.fails('BAD_REQUEST', self.a.request, 'SET_VISIBILITY', id=folder,
                   visibility='PRIVATE', permissions=5)

        self.a.request('SET_VISIBILITY', id=folder, visibility='PUBLIC')
        self.a.request('GRANT', id=folder, username='bobby', permissions=7)
        acl = self.a.request('GET_ACL', id=folder)
        self.assertEqual((acl['visibility'], acl['public_permissions'], acl['entries']),
                         ('PUBLIC', 5, [{'username': 'bobby', 'permissions': 7}]))
        # C chỉ có quyền Public r+x (không ghi được); B có hợp quyền r+x | r+w+x = r+w+x.
        self.assertEqual([i['id'] for i in c.request('LIST_PUBLIC')['items']], [folder])
        self.assertEqual([i['id'] for i in self.b.request('LIST_SHARED')['items']], [folder])
        self.fails('FORBIDDEN', self.put, c, folder, 'c_fail', b'')
        self.put(self.b, folder, 'b_ok', b'ok')

        # Cấp quyền ghi cho Public (r+w+x = 7): C cũng upload được, vẫn giữ quyền riêng của B.
        self.a.request('SET_VISIBILITY', id=folder, visibility='PUBLIC', permissions=7)
        self.assertEqual(self.a.request('GET_ACL', id=folder)['public_permissions'], 7)
        self.put(c, folder, 'c_ok', b'ok')

        # Đổi PUBLIC -> SHARED: giữ nguyên danh sách Share (B vẫn ghi được, C bị chặn).
        self.a.request('SET_VISIBILITY', id=folder, visibility='SHARED')
        self.assertEqual(self.a.request('GET_ACL', id=folder)['public_permissions'], 0)
        self.fails('FORBIDDEN', self.put, c, folder, 'c_blocked', b'')
        self.put(self.b, folder, 'b_still_ok', b'ok')

        # Đổi về PRIVATE: xóa sạch cả Public lẫn Share.
        self.a.request('SET_VISIBILITY', id=folder, visibility='PRIVATE')
        self.assertEqual(self.a.request('GET_ACL', id=folder)['entries'], [])
        self.fails('FORBIDDEN', self.put, self.b, folder, 'b_blocked', b'')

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

    def test_shared_subtree_owner_ops_and_move_cycle(self):
        """Chủ cấp quyền 7, người khác tạo mục bên trong: chủ RENAME/MOVE được, DELETE FORBIDDEN."""
        folder = self.a.request('MKDIR', parent_id=self.a_root, name='shared_dir')['id']
        dest = self.a.request('MKDIR', parent_id=self.a_root, name='dest_dir')['id']
        a_child = self.a.request('MKDIR', parent_id=folder, name='a_child')['id']
        self.a.request('GRANT', id=folder, username='bobby', permissions=7)
        self.b.request('MKDIR', parent_id=folder, name='b_child')
        self.assertEqual(self.a.request('RENAME', id=folder, name='shared_renamed')['name'],
                         'shared_renamed')
        self.fails('BAD_REQUEST', self.a.request, 'MOVE', id=folder, dest_parent_id=a_child)
        self.assertEqual(self.a.request('MOVE', id=folder, dest_parent_id=dest)['parent_id'], dest)
        self.fails('FORBIDDEN', self.a.request, 'DELETE', id=folder)

    def test_download_lock_concurrency_and_parent_busy(self):
        """Đang tải thì RENAME/MOVE file và DELETE cha đều BUSY; phiên khác vẫn tải cùng file."""
        folder = self.a.request('MKDIR', parent_id=self.a_root, name='busy_dir')['id']
        dest = self.a.request('MKDIR', parent_id=self.a_root, name='move_dest')['id']
        payload = os.urandom(20_000_000)
        file_id = self.put(self.a, folder, 'movie.bin', payload)
        self.a.download_begin(file_id)
        chunks = self.a.download_chunks()
        next(chunks)

        other, _ = self.login('alice')
        reader2, _ = self.login('alice')
        self.fails('BUSY', other.request, 'RENAME', id=file_id, name='new.bin')
        self.fails('BUSY', other.request, 'MOVE', id=file_id, dest_parent_id=dest)
        self.fails('BUSY', other.request, 'DELETE', id=folder)
        self.assertEqual(self.get(reader2, file_id), payload)
        chunks.close()
        self.a.request('DELETE', id=folder)

    def test_oversized_upload_3mb_returns_one_error_without_hanging(self):
        """Khai size 10 rồi gửi 3 MB: trả đúng một INTEGRITY_ERROR, không treo, socket sống tiếp."""
        self.a.request('UPLOAD_BEGIN', parent_id=self.a_root, name='oversize.bin', size=10)
        chunk = b'A' * 65536
        for _ in range(48):  # 48 * 64 KiB = 3 MiB
            self.a.send_frame(FILE_DATA, chunk)
        self.a.send_frame(FILE_END, b'{"size":10,"sha256":"%s"}' % (b'0' * 64))
        self.fails('INTEGRITY_ERROR', self.a.read_response)
        self.assertEqual(self.a.request('PING')['message'], 'PONG')
        self.assertEqual(self.temp_files() + self.blobs(), [])

    def test_search_then_download_and_audit_actions(self):
        """SEARCH lấy id rồi tải bằng id đó; audit_logs có GRANT, REVOKE, SET_VISIBILITY, UPLOAD, DOWNLOAD."""
        folder = self.a.request('MKDIR', parent_id=self.a_root, name='docs')['id']
        data = b'ket qua tim kiem va tai xuong\0\r\n'
        file_id = self.put(self.a, folder, 'baocao_cuoiky.bin', data)
        self.a.request('GRANT', id=file_id, username='bobby', permissions=4)

        found = self.b.request('SEARCH', query='baocao_cuoiky')['items']
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]['id'], file_id)
        self.assertEqual(self.get(self.b, found[0]['id']), data)

        self.a.request('REVOKE', id=file_id, username='bobby')
        self.a.request('SET_VISIBILITY', id=file_id, visibility='PUBLIC')

        with closing(sqlite3.connect(self.dir / 'metadata.db')) as db:
            actions = {row[0] for row in db.execute('SELECT DISTINCT action FROM audit_logs')}
        for expected in ('GRANT', 'REVOKE', 'SET_VISIBILITY', 'UPLOAD', 'DOWNLOAD'):
            self.assertIn(expected, actions)


if __name__ == '__main__':
    unittest.main()
