import json
import hashlib
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import sqlite3
import time
import unittest
from contextlib import closing

ROOT = pathlib.Path(__file__).resolve().parents[1]
PING = b'{"cmd":"PING","args":{}}'

@unittest.skipUnless(sys.platform.startswith('linux'), 'FD_SETSIZE startup case dùng Linux')
class StartupTest(unittest.TestCase):
    """Ép listener nhận fd ngoài giới hạn select trên Linux."""
    def test_listener_rejects_fd_outside_fd_set(self):
        """Giữ nhiều fd hợp lệ; server phải thoát rõ trước bind/listen."""
        import resource
        old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
        if old_limit[1] < 2048:
            self.skipTest('RLIMIT_NOFILE hard limit quá thấp')
        if old_limit[0] < 2048:
            resource.setrlimit(resource.RLIMIT_NOFILE, (2048, old_limit[1]))
        held = []
        try:
            for _ in range(1030):
                held.append(os.open(os.devnull, os.O_RDONLY))
            with tempfile.TemporaryDirectory() as temp:
                result = subprocess.run([str(ROOT/'server/file_server'), '1234',
                                         str(pathlib.Path(temp)/'metadata.db')],
                                        cwd=temp, pass_fds=held, capture_output=True,
                                        timeout=5, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b'listener fd exceeds FD_SETSIZE', result.stderr)
        finally:
            for fd in held:
                os.close(fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)

def frame(payload=PING, kind=1):
    """Nhận payload/type; trả frame TLP dạng bytes."""
    return struct.pack('!BI', kind, len(payload)) + payload

def exact(sock, count):
    """Nhận socket/count; trả đủ byte hoặc lỗi EOF."""
    data = b''
    while len(data) < count:
        chunk = sock.recv(count-len(data))
        if not chunk:
            raise EOFError('Incomplete response')
        data += chunk
    return data

def response(sock):
    """Nhận socket; decode một response JSON hoàn chỉnh."""
    kind, length = struct.unpack('!BI', exact(sock,5))
    assert kind == 2
    return json.loads(exact(sock,length))

class ServerTest(unittest.TestCase):
    """Integration TCP; mỗi test có process server riêng."""
    def setUp(self):
        """Chọn port tạm, khởi động server; đầu ra self.port/process."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = pathlib.Path(self.temp.name)/'metadata.db'
        self.stderr_path = pathlib.Path(self.temp.name)/'server-stderr.log'
        self.stderr_file = self.stderr_path.open('w+')
        self.addCleanup(self.stderr_file.close)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0))
            self.port = probe.getsockname()[1]
        self.process = subprocess.Popen([str(ROOT/'server/file_server'),str(self.port),str(self.db)],
                                        stdout=subprocess.DEVNULL,stderr=self.stderr_file,
                                        cwd=self.temp.name)
        self.addCleanup(self.stop)
        for _ in range(100):
            try:
                with self.connect() as ready:
                    ready.sendall(frame())
                    if not response(ready)['ok']:
                        raise OSError('Server not ready')
                    return
            except (OSError, EOFError):
                time.sleep(.02)
        self.fail('Server did not start')

    def stop(self):
        """Dừng process bằng SIGTERM; xác nhận cleanup kết thúc bình thường."""
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            self.assertEqual(self.process.wait(timeout=3),0)

    def connect(self):
        """Không có tham số; trả socket mới, caller đóng."""
        return socket.create_connection(('127.0.0.1',self.port),timeout=3)

    def test_stream_and_clients(self):
        """Kiểm split, coalesce, hai client và reuse slot."""
        with self.connect() as a, self.connect() as b:
            for byte in frame():
                a.sendall(bytes([byte]))
            self.assertTrue(response(a)['ok'])
            a.sendall(frame()*40)
            b.sendall(frame())
            self.assertTrue(response(b)['ok'])
            for _ in range(40):
                self.assertEqual(response(a)['data']['message'],'PONG')
        for _ in range(60):
            with self.connect() as c:
                c.sendall(frame())
                self.assertTrue(response(c)['ok'])

    def test_errors(self):
        """Sai nghiệp vụ giữ socket; header sai/response từ client đóng socket."""
        for payload,kind,code in [(b'{',1,'BAD_REQUEST'),(b'{"cmd":"X","args":{}}',1,'BAD_REQUEST'),(b'\0\r\n',3,'INVALID_STATE')]:
            with self.connect() as c:
                c.sendall(frame(payload,kind))
                self.assertEqual(response(c)['code'],code)
                c.sendall(frame())
                self.assertTrue(response(c)['ok'])
        for packet in [struct.pack('!BI',9,0),struct.pack('!BI',1,16385),frame(b'{}',2)]:
            with self.connect() as c:
                c.sendall(packet)
                self.assertEqual(c.recv(1),b'')
        with self.connect() as c:
            c.sendall(frame()[:3])
        with self.connect() as c:
            c.sendall(frame())
            self.assertTrue(response(c)['ok'])
        with self.connect() as c:
            c.sendall(frame()*2000)
            # Đóng khi server còn nhiều response để gửi; SIGPIPE không được giết process.
        with self.connect() as c:
            self.assertTrue(self.request(c, 'PING', {})['ok'])

    def test_full_slots_and_slow_reader(self):
        """Giữ 30 slot, kiểm từ chối slot dư và slow reader không chặn client khác."""
        with self.connect() as setup:
            root = self.request(setup, 'REGISTER',
                                {'username':'slowtest','password':'password123'})['data']['root_id']
        time.sleep(.25)  # Đợi connection probe được loop dọn.
        sockets = [self.connect() for _ in range(30)]
        try:
            for c in sockets:
                c.sendall(frame())
                self.assertTrue(response(c)['ok'])
            with self.connect() as extra:
                self.assertEqual(extra.recv(1),b'')
            sockets[0].sendall(frame()*1000)
            started = time.monotonic()
            self.assertTrue(self.request(sockets[1], 'LOGIN',
                                         {'username':'slowtest','password':'password123'})['ok'])
            login_rtt = time.monotonic() - started
            started = time.monotonic()
            self.assertTrue(self.request(sockets[1], 'LIST', {'parent_id':root})['ok'])
            list_rtt = time.monotonic() - started
            started = time.monotonic()
            self.assertTrue(self.request(sockets[1], 'PING', {})['ok'])
            ping_rtt = time.monotonic() - started
            print(f'slow_login_rtt_ms={login_rtt*1000:.2f} '
                  f'slow_list_rtt_ms={list_rtt*1000:.2f} '
                  f'slow_ping_rtt_ms={ping_rtt*1000:.2f}', file=sys.stderr)
        finally:
            for c in sockets:
                c.close()
        time.sleep(.25)
        with self.connect() as c:
            c.sendall(frame())
            self.assertTrue(response(c)['ok'])

    def request(self, sock, cmd, args):
        """Gửi một lệnh control và đọc response đầy đủ."""
        sock.sendall(frame(json.dumps({'cmd':cmd,'args':args}).encode()))
        return response(sock)

    def test_auth_profile_and_session(self):
        """Tạo user/root, kiểm login, profile, logout và phiên độc lập."""
        with self.connect() as a, self.connect() as b:
            self.assertEqual(self.request(a,'GET_PROFILE',{})['code'],'UNAUTHENTICATED')
            registered=self.request(a,'REGISTER',{'username':'hung','password':'password123'})
            self.assertTrue(registered['ok'])
            self.assertGreater(registered['data']['root_id'],0)
            self.assertEqual(self.request(a,'REGISTER',{'username':'hung','password':'password123'})['code'],'CONFLICT')
            self.assertEqual(self.request(a,'REGISTER',{'username':'bad space','password':'password123'})['code'],'BAD_REQUEST')
            self.assertEqual(self.request(a,'LOGIN',{'username':'hung','password':'wrongpass'})['code'],'UNAUTHENTICATED')
            self.assertTrue(self.request(a,'LOGIN',{'username':'hung','password':'password123'})['ok'])
            self.assertEqual(self.request(a,'LOGIN',{'username':'hung','password':'password123'})['code'],'INVALID_STATE')
            self.assertTrue(self.request(b,'LOGIN',{'username':'hung','password':'password123'})['ok'])
            self.assertEqual(self.request(a,'UPDATE_PROFILE',{'display_name':'Hưng'})['data']['display_name'],'Hưng')
            self.assertTrue(self.request(a,'LOGOUT',{})['ok'])
            self.assertEqual(self.request(a,'GET_PROFILE',{})['code'],'UNAUTHENTICATED')
            self.assertEqual(self.request(b,'GET_PROFILE',{})['data']['display_name'],'Hưng')
            self.assertTrue(self.request(b,'LOGOUT',{})['ok'])
            self.assertTrue(self.request(b,'REGISTER',{'username':'hoang','password':'password123'})['ok'])
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute('SELECT count(*) FROM resources WHERE parent_id IS NULL').fetchone()[0],2)
            actor, resource = db.execute(
                "SELECT user_id,resource_id FROM audit_logs WHERE action='REGISTER' "
                "AND result='OK' ORDER BY id LIMIT 1").fetchone()
            self.assertEqual(actor, registered['data']['id'])
            self.assertEqual(resource, registered['data']['root_id'])
            self.assertEqual(db.execute("SELECT count(*) FROM audit_logs WHERE action='PING'")
                             .fetchone()[0], 0)
            salt,digest=db.execute('SELECT salt,password_hash FROM users WHERE username=?',('hung',)).fetchone()
            self.assertEqual((len(salt),len(digest)),(16,32))
            salt2=db.execute('SELECT salt FROM users WHERE username=?',('hoang',)).fetchone()[0]
            self.assertNotEqual(salt,salt2)
        self.stop()
        self.process=subprocess.Popen([str(ROOT/'server/file_server'),str(self.port),str(self.db)],
                                      stdout=subprocess.DEVNULL,stderr=self.stderr_file,
                                      cwd=self.temp.name)
        for _ in range(100):
            try:
                with self.connect() as ready:
                    ready.sendall(frame())
                    if response(ready)['ok']: break
            except (OSError, EOFError): time.sleep(.02)
        with self.connect() as c:
            self.assertEqual(self.request(c,'GET_PROFILE',{})['code'],'UNAUTHENTICATED')
            self.assertTrue(self.request(c,'LOGIN',{'username':'hung','password':'password123'})['ok'])

    def test_register_rollback_and_audit_failure(self):
        """Root insert lỗi rollback user; audit lỗi không đảo thao tác đã commit."""
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TRIGGER fail_root BEFORE INSERT ON resources "
                       "WHEN NEW.parent_id IS NULL BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.connect() as c:
            self.assertEqual(self.request(c, 'REGISTER',
                                          {'username':'atomic','password':'password123'})['code'],
                             'IO_ERROR')
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute("SELECT count(*) FROM users WHERE username='atomic'")
                                 .fetchone()[0], 0)
                db.execute('DROP TRIGGER fail_root')
                db.execute('CREATE TABLE deferred_registration (user_id INTEGER REFERENCES '
                           'users(id) DEFERRABLE INITIALLY DEFERRED)')
                db.execute('CREATE TRIGGER fail_register_commit AFTER INSERT ON resources '
                           'WHEN NEW.parent_id IS NULL BEGIN INSERT INTO deferred_registration '
                           '(user_id) VALUES(999999); END')
            self.assertEqual(self.request(c, 'REGISTER',
                                          {'username':'deferred','password':'password123'})['code'],
                             'IO_ERROR')
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute("SELECT count(*) FROM users WHERE username='deferred'")
                                 .fetchone()[0], 0)
                db.execute('DROP TRIGGER fail_register_commit')
                db.execute('DROP TABLE deferred_registration')
            self.assertTrue(self.request(c, 'REGISTER',
                                         {'username':'atomic','password':'password123'})['ok'])
            self.assertTrue(self.request(c, 'LOGIN',
                                         {'username':'atomic','password':'password123'})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_logs "
                           "BEGIN SELECT RAISE(ABORT,'test'); END")
            self.assertTrue(self.request(c, 'MKDIR', {'name':'still-created'})['ok'])
            self.assertEqual(self.request(c, 'LIST', {})['data']['items'][0]['name'],
                             'still-created')
            self.assertIn('Audit failed: action=MKDIR code=OK',
                          self.stderr_path.read_text())

    def test_audit_core_actions_survive_restart(self):
        """Audit auth/CRUD/search/stub giữ actor, resource, result và không lộ mật khẩu."""
        with self.connect() as c:
            profile = self.request(c, 'REGISTER',
                                   {'username':'auditowner','password':'password123'})['data']
            self.assertEqual(self.request(c, 'LOGIN',
                                          {'username':'auditowner','password':'wrongpass'})['code'],
                             'UNAUTHENTICATED')
            self.assertTrue(self.request(c, 'LOGIN',
                                         {'username':'auditowner','password':'password123'})['ok'])
            self.assertTrue(self.request(c, 'GET_PROFILE', {})['ok'])
            self.assertTrue(self.request(c, 'UPDATE_PROFILE', {'display_name':'Audit Owner'})['ok'])
            folder = self.request(c, 'MKDIR', {'name':'audit-folder'})['data']['id']
            self.assertTrue(self.request(c, 'CWD', {'id':folder})['ok'])
            self.assertTrue(self.request(c, 'CWD', {'id':profile['root_id']})['ok'])
            self.assertTrue(self.request(c, 'LIST', {'parent_id':profile['root_id']})['ok'])
            self.assertTrue(self.request(c, 'SEARCH', {'query':'audit-folder'})['ok'])
            self.assertTrue(self.request(c, 'LIST_SHARED', {})['ok'])
            self.assertTrue(self.request(c, 'LIST_PUBLIC', {})['ok'])
            copied = self.request(c, 'COPY',
                                  {'id':folder,'dest_parent_id':profile['root_id']})
            self.assertEqual(copied['code'], 'CONFLICT')
            target = self.request(c, 'MKDIR', {'name':'target'})['data']['id']
            copy_id = self.request(c, 'COPY',
                                   {'id':folder,'dest_parent_id':target})['data']['id']
            self.assertTrue(self.request(c, 'DELETE', {'id':copy_id})['ok'])
            self.assertTrue(self.request(c, 'MOVE',
                                         {'id':folder,'dest_parent_id':target})['ok'])
            self.assertTrue(self.request(c, 'RENAME',
                                         {'id':folder,'name':'audit-renamed'})['ok'])
            self.assertEqual(self.request(c, 'UPLOAD_BEGIN', {})['code'], 'BAD_REQUEST')
            self.assertTrue(self.request(c, 'LOGOUT', {})['ok'])
            c.sendall(frame(b'{'))
            self.assertEqual(response(c)['code'], 'BAD_REQUEST')
            self.assertTrue(self.request(c, 'PING', {})['ok'])
        with closing(sqlite3.connect(self.db)) as db, db:
            rows = db.execute('SELECT user_id,action,resource_id,result,detail,created_at '
                              'FROM audit_logs ORDER BY id').fetchall()
        self.assertTrue(all(row[5] for row in rows))
        self.assertEqual(next(row for row in rows if row[1]=='REGISTER')[:4],
                         (profile['id'],'REGISTER',profile['root_id'],'OK'))
        self.assertIn((None,'LOGIN',None,'UNAUTHENTICATED'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'LOGIN',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'GET_PROFILE',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'UPDATE_PROFILE',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'MKDIR',folder,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'CWD',folder,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'LIST',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'SEARCH',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'LIST_SHARED',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'LIST_PUBLIC',None,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'DELETE',copy_id,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'MOVE',folder,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'RENAME',folder,'OK'), [row[:4] for row in rows])
        self.assertIn((profile['id'],'UPLOAD_BEGIN',None,'BAD_REQUEST'),
                      [row[:4] for row in rows])
        self.assertIn((profile['id'],'LOGOUT',None,'OK'), [row[:4] for row in rows])
        self.assertEqual(sum(row[1]=='COPY' and row[3]=='OK' for row in rows),1)
        self.assertEqual(sum(row[1]=='PING' for row in rows),0)
        self.assertEqual(sum(row[1]=='INVALID_REQUEST' for row in rows),1)
        self.assertNotIn('password123', str(rows))
        self.assertNotIn('wrongpass', str(rows))
        self.stop()
        self.process = subprocess.Popen([str(ROOT/'server/file_server'),str(self.port),str(self.db)],
                                        stdout=subprocess.DEVNULL,stderr=self.stderr_file,
                                        cwd=self.temp.name)
        restarted = False
        for _ in range(100):
            try:
                with self.connect() as ready:
                    ready.sendall(frame())
                    if response(ready)['ok']:
                        restarted = True
                        break
            except (OSError, EOFError): time.sleep(.02)
        self.assertTrue(restarted)
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute('SELECT count(*) FROM audit_logs').fetchone()[0],len(rows))

    def test_day3_resources(self):
        """Kiểm CRUD ngày 3 trên hai socket và quyền riêng tư qua TLP."""
        with self.connect() as a, self.connect() as b:
            self.assertEqual(self.request(a,'LIST',{})['code'],'UNAUTHENTICATED')
            self.assertTrue(self.request(a,'REGISTER',{'username':'usera','password':'password123'})['ok'])
            self.assertTrue(self.request(b,'REGISTER',{'username':'userb','password':'password123'})['ok'])
            root_a=self.request(a,'LOGIN',{'username':'usera','password':'password123'})['data']['root_id']
            self.assertTrue(self.request(b,'LOGIN',{'username':'userb','password':'password123'})['ok'])
            folder=self.request(a,'MKDIR',{'name':'Thư mục 1'})
            self.assertTrue(folder['ok'])
            folder_id=folder['data']['id']
            self.assertEqual(self.request(b,'LIST',{'parent_id':root_a})['code'],'FORBIDDEN')
            self.assertEqual(self.request(b,'CWD',{'id':folder_id})['code'],'FORBIDDEN')
            self.assertEqual(self.request(a,'MKDIR',{'name':'Thư mục 1'})['code'],'CONFLICT')
            self.assertEqual(self.request(a,'RENAME',{'id':root_a,'name':'new root'})['code'],'FORBIDDEN')
            self.assertEqual(self.request(a,'RENAME',{'id':folder_id,'name':'đã đổi'})['data']['name'],'đã đổi')
            self.assertEqual(self.request(a,'CWD',{'id':folder_id})['data']['cwd_id'],folder_id)
            self.assertTrue(self.request(a,'MKDIR',{'name':'child'})['ok'])
            items=self.request(a,'LIST',{})['data']['items']
            self.assertEqual([item['name'] for item in items],['child'])
            self.assertEqual(self.request(a,'MKDIR',{'name':'../bad'})['code'],'BAD_REQUEST')
            self.assertEqual(self.request(a,'CWD',{'id':999999})['code'],'NOT_FOUND')

    def test_day3_paging(self):
        """Kiểm LIST nhiều trang không mất hoặc lặp item."""
        with self.connect() as a:
            self.request(a,'REGISTER',{'username':'usera','password':'password123'})
            self.request(a,'LOGIN',{'username':'usera','password':'password123'})
            made=[]
            for index in range(7):
                made.append(self.request(a,'MKDIR',{'name':f'dir{index}'})['data']['id'])
            cursor=0
            seen=[]
            while True:
                page=self.request(a,'LIST',{'limit':2,'after_id':cursor})['data']
                seen.extend(item['id'] for item in page['items'])
                cursor=page['next_after_id']
                if cursor is None:
                    break
            self.assertEqual(seen,made)

    def test_day4_delete_move_copy_audit(self):
        """Fixture blob thật, kiểm COPY độc lập, MOVE/DELETE và cwd của hai phiên."""
        with self.connect() as a, self.connect() as second, self.connect() as b:
            self.request(a, 'REGISTER', {'username':'owner','password':'password123'})
            self.request(b, 'REGISTER', {'username':'other','password':'password123'})
            profile = self.request(a, 'LOGIN', {'username':'owner','password':'password123'})['data']
            root = profile['root_id']
            self.request(second, 'LOGIN', {'username':'owner','password':'password123'})
            self.request(b, 'LOGIN', {'username':'other','password':'password123'})
            folder = self.request(a, 'MKDIR', {'name':'folder'})['data']['id']
            child = self.request(a, 'MKDIR', {'parent_id':folder,'name':'child'})['data']['id']
            self.assertEqual(self.request(a, 'MOVE', {'id':folder,'dest_parent_id':child})['code'],
                             'BAD_REQUEST')
            content = bytes([0, 1, 10, 255]) * 524288
            key = 'a' * 64
            (pathlib.Path(self.temp.name)/'storage/blobs'/f'{key}.bin').write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            with closing(sqlite3.connect(self.db)) as db, db:
                file_id = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                    "VALUES(?,?,'sample','FILE',?,?,?)",
                    (profile['id'],folder,len(content),key,digest)).lastrowid
            self.assertEqual(self.request(b, 'DELETE', {'id':file_id})['code'], 'FORBIDDEN')
            a.sendall(frame(json.dumps({'cmd':'COPY','args':
                                        {'id':file_id,'dest_parent_id':root}}).encode()))
            second.sendall(frame())
            self.assertTrue(response(second)['ok'])
            copied = response(a)
            self.assertTrue(copied['ok'])
            copy_id = copied['data']['id']
            with closing(sqlite3.connect(self.db)) as db, db:
                copied_key, copied_hash = db.execute(
                    'SELECT storage_key,sha256 FROM resources WHERE id=?',(copy_id,)).fetchone()
            self.assertNotEqual(copied_key, key)
            self.assertEqual(copied_hash, digest)
            self.assertEqual((pathlib.Path(self.temp.name)/'storage/blobs'/f'{copied_key}.bin').read_bytes(),
                             content)
            self.assertTrue(self.request(a, 'DELETE', {'id':copy_id})['ok'])
            self.assertTrue(self.request(a, 'MOVE', {'id':file_id,'dest_parent_id':root})['ok'])
            self.assertTrue(self.request(a, 'CWD', {'id':folder})['ok'])
            self.assertTrue(self.request(second, 'CWD', {'id':folder})['ok'])
            self.assertTrue(self.request(a, 'DELETE', {'id':folder})['ok'])
            self.assertEqual(self.request(a, 'CWD', {'id':child})['code'], 'NOT_FOUND')
            self.assertTrue(self.request(a, 'MKDIR', {'name':'after-delete'})['ok'])
            self.assertTrue(self.request(second, 'MKDIR', {'name':'second-after-delete'})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                names = {row[0] for row in db.execute(
                    'SELECT name FROM resources WHERE parent_id=?',(root,))}
                self.assertIn('after-delete', names)
                self.assertIn('second-after-delete', names)
                self.assertGreater(db.execute(
                    "SELECT count(*) FROM audit_logs WHERE action='COPY' AND result='OK'").fetchone()[0],0)

    def test_day5_recursive_delete_rollback_and_acl(self):
        """DELETE cây kiểm quyền trước, rollback SQL và xóa blob sau commit."""
        with self.connect() as a, self.connect() as b:
            pa = self.request(a, 'REGISTER', {'username':'ownera','password':'password123'})['data']
            pb = self.request(b, 'REGISTER', {'username':'ownerb','password':'password123'})['data']
            self.request(a, 'LOGIN', {'username':'ownera','password':'password123'})
            self.request(b, 'LOGIN', {'username':'ownerb','password':'password123'})
            folder = self.request(a, 'MKDIR', {'name':'folder'})['data']['id']
            child = self.request(a, 'MKDIR', {'parent_id':folder,'name':'child'})['data']['id']
            self.assertTrue(self.request(b, 'CWD', {'id':pb['root_id']})['ok'])
            payload = b'\0\r\n' * 40
            key = 'd' * 64
            blob = pathlib.Path(self.temp.name)/'storage/blobs'/f'{key}.bin'
            blob.write_bytes(payload)
            with closing(sqlite3.connect(self.db)) as db, db:
                file_id = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                    "VALUES(?,?,'data','FILE',?,?,?)",
                    (pa['id'],child,len(payload),key,hashlib.sha256(payload).hexdigest())
                ).lastrowid
                foreign = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind) VALUES(?,?,'foreign','DIR')",
                    (pb['id'],child)).lastrowid
            self.assertEqual(self.request(a, 'DELETE', {'id':folder})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(a, 'RENAME', {'id':folder,'name':'renamed'})['code'],
                             'OK')
            target = self.request(a, 'MKDIR', {'name':'target'})['data']['id']
            self.assertEqual(self.request(a, 'MOVE',
                                          {'id':folder,'dest_parent_id':target})['code'],
                             'OK')
            self.assertTrue(blob.exists())
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute('DELETE FROM resources WHERE id=?',(foreign,))
                db.execute("CREATE TRIGGER deny_delete BEFORE DELETE ON resources "
                           f"WHEN OLD.id={file_id} BEGIN SELECT RAISE(ABORT,'test'); END")
            self.assertEqual(self.request(a, 'DELETE', {'id':folder})['code'], 'IO_ERROR')
            self.assertTrue(blob.exists())
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute('SELECT count(*) FROM resources WHERE id IN (?,?,?)',
                                            (folder,child,file_id)).fetchone()[0],3)
                db.execute('DROP TRIGGER deny_delete')
                db.execute('CREATE TABLE deferred_failure (user_id INTEGER REFERENCES '
                           'users(id) DEFERRABLE INITIALLY DEFERRED)')
                db.execute('CREATE TRIGGER fail_commit AFTER DELETE ON resources '
                           f'WHEN OLD.id={file_id} BEGIN INSERT INTO deferred_failure '
                           '(user_id) VALUES(999999); END')
            self.assertEqual(self.request(a, 'DELETE', {'id':folder})['code'], 'IO_ERROR')
            self.assertTrue(blob.exists())
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute('SELECT count(*) FROM resources WHERE id IN (?,?,?)',
                                            (folder,child,file_id)).fetchone()[0],3)
                self.assertEqual(db.execute('SELECT count(*) FROM deferred_failure').fetchone()[0],0)
                db.execute('DROP TRIGGER fail_commit')
                db.execute('DROP TABLE deferred_failure')
                db.execute("UPDATE resources SET visibility='SHARED' WHERE id=?", (child,))
                db.execute('INSERT INTO acl(resource_id,user_id,permissions) VALUES(?,?,5)',
                           (child,pb['id']))
            self.assertTrue(self.request(a, 'CWD', {'id':child})['ok'])
            self.assertTrue(self.request(a, 'DELETE', {'id':folder})['ok'])
            self.assertFalse(blob.exists())
            self.assertEqual(self.request(a, 'CWD', {'id':child})['code'], 'NOT_FOUND')
            self.assertTrue(self.request(a, 'MKDIR', {'name':'after'})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute('SELECT count(*) FROM acl WHERE resource_id=?',
                                            (child,)).fetchone()[0],0)
            bad_key = 'c' * 64
            bad_path = pathlib.Path(self.temp.name)/'storage/blobs'/f'{bad_key}.bin'
            bad_path.mkdir()  # unlink() trên thư mục sẽ thất bại sau COMMIT.
            good_key = 'b' * 64
            good_path = pathlib.Path(self.temp.name)/'storage/blobs'/f'{good_key}.bin'
            good_path.write_bytes(b'good')
            bad_folder = self.request(a, 'MKDIR', {'name':'unlink-errors'})['data']['id']
            self.assertTrue(self.request(a, 'CWD', {'id':bad_folder})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                bad_id = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                    "VALUES(?,?,'badblob','FILE',0,?,?)",
                    (pa['id'],bad_folder,bad_key,hashlib.sha256(b'').hexdigest())
                ).lastrowid
                db.execute("INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                           "VALUES(?,?,'goodblob','FILE',4,?,?)",
                           (pa['id'],bad_folder,good_key,hashlib.sha256(b'good').hexdigest()))
            deleted = self.request(a, 'DELETE', {'id':bad_folder})
            self.assertEqual(deleted['code'], 'OK')
            self.assertFalse(good_path.exists())
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertIsNone(db.execute('SELECT id FROM resources WHERE id=?',
                                             (bad_id,)).fetchone())
                self.assertIsNone(db.execute('SELECT id FROM resources WHERE id=?',
                                             (bad_folder,)).fetchone())
            self.assertTrue(self.request(a, 'MKDIR', {'name':'after-unlink-error'})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertIsNotNone(db.execute('SELECT id FROM resources WHERE '
                                                'parent_id=? AND name=?',
                                                (pa['root_id'],'after-unlink-error')).fetchone())

    def test_day5_search_shared_public_paging(self):
        """Tìm literal và paging qua các mục bị ACL loại mà không lộ tên."""
        with self.connect() as a, self.connect() as b:
            pa = self.request(a, 'REGISTER', {'username':'searcha','password':'password123'})['data']
            self.request(b, 'REGISTER', {'username':'searchb','password':'password123'})
            self.request(a, 'LOGIN', {'username':'searcha','password':'password123'})
            self.request(b, 'LOGIN', {'username':'searchb','password':'password123'})
            private = self.request(a, 'MKDIR', {'name':'match%private'})['data']['id']
            public = self.request(a, 'MKDIR', {'name':'match%public'})['data']['id']
            shared = self.request(a, 'MKDIR', {'name':'match%shared'})['data']['id']
            other = self.request(a, 'MKDIR', {'name':'match_other'})['data']['id']
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("UPDATE resources SET visibility='PUBLIC' WHERE id=?", (public,))
                db.execute("UPDATE resources SET visibility='SHARED' WHERE id=?", (shared,))
                db.execute("INSERT INTO acl(resource_id,user_id,permissions) VALUES(?,?,5)",
                           (shared, self.request(b, 'GET_PROFILE', {})['data']['id']))

            page1 = self.request(b, 'SEARCH', {'query':'match%', 'limit':1})['data']
            self.assertEqual(page1['items'], [])
            self.assertEqual(page1['next_after_id'], private)
            page2 = self.request(b, 'SEARCH', {'query':'match%', 'limit':1,
                                               'after_id':private})['data']
            self.assertEqual([item['id'] for item in page2['items']], [public])
            self.assertEqual(page2['items'][0]['logical_path'], '/match%public')
            self.assertEqual(page2['items'][0]['parent_id'], 0)
            self.assertEqual(page2['items'][0]['owner'], 'searcha')
            self.assertEqual(page2['items'][0]['permissions'], 5)
            page3 = self.request(b, 'SEARCH', {'query':'match%', 'limit':1,
                                               'after_id':public})['data']
            self.assertEqual([item['id'] for item in page3['items']], [shared])
            self.assertEqual(page3['next_after_id'], None)
            self.assertEqual([item['id'] for item in self.request(b, 'LIST_SHARED', {})['data']['items']],
                             [shared])
            self.assertEqual([item['id'] for item in self.request(b, 'LIST_PUBLIC', {})['data']['items']],
                             [public])
            self.assertEqual(self.request(b, 'SEARCH', {'query':'match_'})['data']['items'], [])
            self.assertEqual(self.request(b, 'SEARCH', {'query':''})['code'], 'BAD_REQUEST')
            self.assertEqual(self.request(b, 'SEARCH', {'query':'match', 'limit':51})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(b, 'SEARCH', {'query':'match', 'after_id':-1})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(b, 'LIST_PUBLIC', {'limit':0})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(b, 'LIST', {'parent_id':pa['root_id']})['code'],
                             'FORBIDDEN')
            self.assertEqual(self.request(a, 'SEARCH', {'query':'match_'})['data']['items'][0]['id'],
                             other)
            with closing(sqlite3.connect(self.db)) as db, db:
                db.executemany(
                    "INSERT INTO resources(owner_id,parent_id,name,kind,visibility) "
                    "VALUES(?, ?, ?, 'DIR', 'PUBLIC')",
                    [(pa['id'], pa['root_id'], 'x' + str(i).zfill(3) + 'n'*251)
                     for i in range(50)])
            self.assertEqual(self.request(b, 'SEARCH', {'query':'x','limit':50})['code'],
                             'TOO_LARGE')
            self.assertEqual(len(self.request(b, 'SEARCH', {'query':'x','limit':1})['data']['items']),
                             1)

    def test_day5_copy_folder_independent_and_cleanup(self):
        """COPY cây chỉ publish khi đủ blob, giữ file gốc và dọn khi sai hash."""
        with self.connect() as a, self.connect() as b:
            profile = self.request(a, 'REGISTER',
                                   {'username':'copyowner','password':'password123'})['data']
            foreign_owner = self.request(b, 'REGISTER',
                                         {'username':'copyforeign','password':'password123'})['data']
            self.request(a, 'LOGIN', {'username':'copyowner','password':'password123'})
            self.request(b, 'LOGIN', {'username':'copyowner','password':'password123'})
            root = profile['root_id']
            source = self.request(a, 'MKDIR', {'name':'src'})['data']['id']
            nested = self.request(a, 'MKDIR', {'parent_id':source,'name':'nested'})['data']['id']
            self.request(a, 'MKDIR', {'parent_id':source,'name':'emptydir'})
            target = self.request(a, 'MKDIR', {'name':'target'})['data']['id']
            payload = b'\0\r\n\xff' * 20000
            original_key = 'e' * 64
            empty_key = 'f' * 64
            blobdir = pathlib.Path(self.temp.name)/'storage/blobs'
            (blobdir/f'{original_key}.bin').write_bytes(payload)
            (blobdir/f'{empty_key}.bin').write_bytes(b'')
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                           "VALUES(?,?,'data','FILE',?,?,?)",
                           (profile['id'],nested,len(payload),original_key,
                            hashlib.sha256(payload).hexdigest()))
                db.execute("INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                           "VALUES(?,?,'zero','FILE',0,?,?)",
                           (profile['id'],source,empty_key,hashlib.sha256(b'').hexdigest()))
                foreign = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind) "
                    "VALUES(?,?,'foreign','DIR')", (foreign_owner['id'],nested)).lastrowid
            self.assertEqual(self.request(a, 'COPY',
                                          {'id':source,'dest_parent_id':target})['code'],
                             'FORBIDDEN')
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertIsNone(db.execute('SELECT id FROM resources WHERE parent_id=?',
                                             (target,)).fetchone())
                db.execute('DELETE FROM resources WHERE id=?', (foreign,))
                db.execute("UPDATE resources SET visibility='SHARED' WHERE id=?", (nested,))
                db.execute('INSERT INTO acl(resource_id,user_id,permissions) VALUES(?,?,5)',
                           (nested,foreign_owner['id']))
            self.assertEqual(self.request(a, 'COPY', {'id':source,'dest_parent_id':nested})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(a, 'COPY', {'id':source,'dest_parent_id':root})['code'],
                             'CONFLICT')
            a.sendall(frame(json.dumps({'cmd':'COPY','args':
                                        {'id':source,'dest_parent_id':target}}).encode()))
            self.assertTrue(self.request(b, 'PING', {})['ok'])
            copied = response(a)
            self.assertTrue(copied['ok'], copied)
            copy_id = copied['data']['id']
            with closing(sqlite3.connect(self.db)) as db, db:
                rows = db.execute("WITH RECURSIVE tree(id,parent_id,name,kind,storage_key) AS ("
                                  "SELECT id,parent_id,name,kind,storage_key FROM resources WHERE id=? "
                                  "UNION ALL SELECT r.id,r.parent_id,r.name,r.kind,r.storage_key "
                                  "FROM resources r JOIN tree t ON r.parent_id=t.id) "
                                  "SELECT id,parent_id,name,kind,storage_key FROM tree",
                                  (copy_id,)).fetchall()
            self.assertEqual({row[2] for row in rows}, {'src','nested','emptydir','data','zero'})
            self.assertEqual(next(row for row in rows if row[2]=='emptydir')[3], 'DIR')
            with closing(sqlite3.connect(self.db)) as db, db:
                copied_rows = db.execute(
                    'SELECT owner_id,visibility FROM resources WHERE id IN (' +
                    ','.join('?' for _ in rows) + ')', [row[0] for row in rows]).fetchall()
                self.assertTrue(all(owner == profile['id'] and visibility == 'PRIVATE'
                                    for owner,visibility in copied_rows))
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM acl WHERE resource_id IN (' +
                    ','.join('?' for _ in rows) + ')', [row[0] for row in rows]).fetchone()[0],0)
            copied_data_key = next(row for row in rows if row[2]=='data')[4]
            self.assertNotEqual(copied_data_key, original_key)
            self.assertEqual((blobdir/f'{copied_data_key}.bin').read_bytes(), payload)
            self.assertEqual((blobdir/f'{next(row for row in rows if row[2]=="zero")[4]}.bin')
                             .read_bytes(), b'')
            self.assertTrue((blobdir/f'{original_key}.bin').exists())
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("UPDATE resources SET size=1 WHERE storage_key=?", (empty_key,))
            target2 = self.request(a, 'MKDIR', {'name':'target2'})['data']['id']
            self.assertEqual(self.request(a, 'COPY', {'id':source,'dest_parent_id':target2})['code'],
                             'INTEGRITY_ERROR')
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertIsNone(db.execute('SELECT id FROM resources WHERE parent_id=? AND name=?',
                                             (target2,'src')).fetchone())

            self.assertEqual(len(list(blobdir.glob('*.bin'))), 4)
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("UPDATE resources SET size=0 WHERE storage_key=?", (empty_key,))
                db.execute("CREATE TRIGGER fail_copy BEFORE INSERT ON resources "
                           "WHEN NEW.parent_id=(SELECT id FROM resources WHERE name='target2') "
                           "AND NEW.name='src' BEGIN SELECT RAISE(ABORT,'test'); END")
            self.assertEqual(self.request(a, 'COPY', {'id':source,'dest_parent_id':target2})['code'],
                             'CONFLICT')
            self.assertEqual(len(list(blobdir.glob('*.bin'))), 4)
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertIsNone(db.execute('SELECT id FROM resources WHERE parent_id=? AND name=?',
                                             (target2,'src')).fetchone())

    def test_day6_acl_matrix_mount_and_revoke(self):
        """A owner, B shared rwx, C deny; quyền cha và direct mount nhất quán."""
        with self.connect() as a, self.connect() as b, self.connect() as c:
            pa = self.request(a, 'REGISTER', {'username':'acla','password':'password123'})['data']
            pb = self.request(b, 'REGISTER', {'username':'aclb','password':'password123'})['data']
            pc = self.request(c, 'REGISTER',
                              {'username':'aclc','password':'password123'})['data']
            self.request(a, 'LOGIN', {'username':'acla','password':'password123'})
            self.request(b, 'LOGIN', {'username':'aclb','password':'password123'})
            self.request(c, 'LOGIN', {'username':'aclc','password':'password123'})
            hidden = self.request(a, 'MKDIR', {'name':'hidden'})['data']['id']
            shared = self.request(a, 'MKDIR', {'parent_id':hidden,'name':'shared'})['data']['id']
            self.assertTrue(self.request(a, 'GRANT',
                                         {'id':shared,'username':'aclb','permissions':5})['ok'])
            self.assertEqual(self.request(b, 'CWD', {'id':hidden})['code'], 'FORBIDDEN')
            self.assertTrue(self.request(b, 'CWD', {'id':shared})['ok'])
            self.assertEqual(self.request(c, 'CWD', {'id':shared})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(c, 'LIST', {'parent_id':shared})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(c, 'COPY',
                                          {'id':shared,'dest_parent_id':pc['root_id']})['code'],
                             'FORBIDDEN')
            self.assertEqual(self.request(b, 'MKDIR',
                                          {'parent_id':shared,'name':'child'})['code'], 'FORBIDDEN')
            self.assertTrue(self.request(b, 'LIST', {'parent_id':shared})['ok'])
            self.assertEqual(self.request(b, 'DELETE', {'id':shared})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(b, 'MOVE',
                                          {'id':shared,'dest_parent_id':pb['root_id']})['code'],
                             'FORBIDDEN')
            self.assertTrue(self.request(b, 'COPY',
                                         {'id':shared,'dest_parent_id':pb['root_id']})['ok'])
            self.assertEqual(self.request(b, 'SEARCH', {'query':'shared'})['data']['items'][0]
                             ['logical_path'], '/shared')
            self.assertEqual(self.request(b, 'LIST_SHARED', {})['data']['items'][0]
                             ['permissions'], 5)
            self.assertTrue(self.request(a, 'GRANT',
                                         {'id':shared,'username':'aclb','permissions':7})['ok'])
            child = self.request(b, 'MKDIR', {'parent_id':shared,'name':'child'})['data']['id']
            self.assertEqual(self.request(b, 'RENAME',
                                          {'id':shared,'name':'nope'})['code'], 'FORBIDDEN')
            self.assertTrue(self.request(b, 'RENAME', {'id':child,'name':'renamed'})['ok'])
            self.assertTrue(self.request(b, 'LIST', {'parent_id':shared})['ok'])
            self.assertTrue(self.request(a, 'REVOKE', {'id':shared,'username':'aclb'})['ok'])
            self.assertEqual(self.request(b, 'CWD', {'id':child})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(b, 'LIST', {'parent_id':shared})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(b, 'LIST_SHARED', {})['data']['items'], [])
            self.assertEqual(self.request(b, 'COPY',
                                          {'id':shared,'dest_parent_id':pb['root_id']})['code'],
                             'FORBIDDEN')
            self.assertNotIn(shared, [item['id'] for item in self.request(
                b, 'SEARCH', {'query':'shared'})['data']['items']])
            self.assertEqual(self.request(c, 'SEARCH', {'query':'shared'})['data']['items'], [])
            self.assertTrue(self.request(a, 'SET_VISIBILITY',
                                         {'id':shared,'visibility':'PUBLIC'})['ok'])
            self.assertTrue(self.request(c, 'CWD', {'id':shared})['ok'])
            self.assertEqual(self.request(c, 'MKDIR',
                                          {'parent_id':shared,'name':'nope'})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(b, 'CWD', {'id':hidden})['code'], 'FORBIDDEN')
            self.assertEqual(self.request(b, 'CWD', {'id':child})['code'], 'OK')
            self.assertEqual(self.request(a, 'LIST', {'parent_id':pa['root_id']})['code'], 'OK')

    def test_transfer_errors_keep_socket(self):
        """Thiếu tham số hoặc gửi DATA/END khi chưa BEGIN đều báo lỗi, socket còn dùng được."""
        with self.connect() as c:
            self.assertEqual(self.request(c, 'UPLOAD_BEGIN',
                                          {'parent_id':1,'name':'x','size':0})['code'],
                             'UNAUTHENTICATED')
            self.request(c, 'REGISTER', {'username':'stubuser','password':'password123'})
            self.request(c, 'LOGIN', {'username':'stubuser','password':'password123'})
            c.sendall(frame(json.dumps({'cmd':'UPLOAD_BEGIN','args':{}}).encode()) +
                      frame(b'\0\r\n', 3) + frame(b'{}', 4))
            self.assertEqual([response(c)['code'] for _ in range(3)],
                             ['BAD_REQUEST', 'INVALID_STATE', 'INVALID_STATE'])
            self.assertTrue(self.request(c, 'PING', {})['ok'])
            self.assertTrue(self.request(c, 'LOGOUT', {})['ok'])
            self.assertEqual(self.request(c, 'GET_PROFILE', {})['code'], 'UNAUTHENTICATED')

    def test_copy_lock_race_and_other_client_rtt(self):
        """COPY lớn giữ khóa cây; socket khác vẫn nhận PING và các lỗi BUSY/CONFLICT."""
        with self.connect() as a, self.connect() as b, self.connect() as c:
            profile = self.request(a, 'REGISTER',
                                   {'username':'raceowner','password':'password123'})['data']
            for sock in (a, b, c):
                self.assertTrue(self.request(sock, 'LOGIN',
                                             {'username':'raceowner','password':'password123'})['ok'])
            root = profile['root_id']
            src = self.request(a, 'MKDIR', {'name':'src'})['data']['id']
            dest = self.request(a, 'MKDIR', {'name':'dest'})['data']['id']
            payload = b'\x00\r\n\xff' * (4 * 1024 * 1024)
            key = '9' * 64
            (pathlib.Path(self.temp.name)/'storage/blobs'/f'{key}.bin').write_bytes(payload)
            with closing(sqlite3.connect(self.db)) as db, db:
                file_id = db.execute(
                    "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                    "VALUES(?,?,'large','FILE',?,?,?)",
                    (profile['id'],src,len(payload),key,hashlib.sha256(payload).hexdigest())
                ).lastrowid
            peak_before = None
            if sys.platform.startswith('linux'):
                status = pathlib.Path(f'/proc/{self.process.pid}/status').read_text()
                peak_before = int(next(line.split()[1] for line in status.splitlines()
                                       if line.startswith('VmHWM:')))
            a.sendall(frame(json.dumps({'cmd':'COPY','args':
                                        {'id':src,'dest_parent_id':dest}}).encode()))
            commands = [('DELETE', {'id':file_id}),
                        ('RENAME', {'id':src,'name':'renamed'}),
                        ('MOVE', {'id':src,'dest_parent_id':dest}),
                        ('MKDIR', {'parent_id':src,'name':'new'}),
                        ('COPY', {'id':src,'dest_parent_id':dest})]
            b.sendall(b''.join(frame(json.dumps({'cmd':cmd,'args':args}).encode())
                               for cmd,args in commands))
            started = time.monotonic()
            self.assertTrue(self.request(c, 'PING', {})['ok'])
            ping_rtt = time.monotonic() - started
            started = time.monotonic()
            self.assertTrue(self.request(c, 'LIST', {'parent_id':root})['ok'])
            list_rtt = time.monotonic() - started
            print(f'copy_ping_rtt_ms={ping_rtt*1000:.2f} '
                  f'copy_list_rtt_ms={list_rtt*1000:.2f}', file=sys.stderr)
            self.assertLess(ping_rtt, 3)
            self.assertLess(list_rtt, 3)
            self.assertEqual([response(b)['code'] for _ in commands],
                             ['BUSY','BUSY','BUSY','BUSY','CONFLICT'])
            copied = response(a)
            self.assertTrue(copied['ok'], copied)
            if peak_before is not None:
                status = pathlib.Path(f'/proc/{self.process.pid}/status').read_text()
                peak_after = int(next(line.split()[1] for line in status.splitlines()
                                      if line.startswith('VmHWM:')))
                print(f'copy_16m_server_peak_rss_delta_kib={peak_after-peak_before}',
                      file=sys.stderr)
                self.assertLess(peak_after - peak_before, 4096)
            self.assertTrue(self.request(b, 'RENAME', {'id':src,'name':'renamed'})['ok'])
            with closing(sqlite3.connect(self.db)) as db, db:
                self.assertEqual(db.execute('SELECT name FROM resources WHERE id=?',
                                             (file_id,)).fetchone()[0], 'large')
                self.assertEqual(db.execute(
                    "SELECT count(*) FROM audit_logs WHERE action='COPY' AND result='OK'")
                    .fetchone()[0], 1)
                audit_text = str(db.execute(
                    'SELECT action,result,detail FROM audit_logs').fetchall())
                self.assertNotIn('password123', audit_text)
                self.assertNotIn(payload[:16].hex(), audit_text)

    def test_search_deep_path(self):
        """SEARCH không bị TOO_LARGE khi đường dẫn vượt 1024 byte; rút gọn bằng /..."""
        with self.connect() as c:
            profile = self.request(c, 'REGISTER',
                                   {'username':'deepuser','password':'password123'})['data']
            self.assertTrue(self.request(c, 'LOGIN',
                                         {'username':'deepuser','password':'password123'})['ok'])
            parent = profile['root_id']
            for i in range(5):
                name = f'd{i}_' + 'a' * 248
                res = self.request(c, 'MKDIR', {'parent_id':parent, 'name':name})
                self.assertTrue(res['ok'], res)
                parent = res['data']['id']
            target = self.request(c, 'MKDIR', {'parent_id':parent, 'name':'tim_thay_toi'})
            self.assertTrue(target['ok'], target)
            found = self.request(c, 'SEARCH', {'query':'tim_thay_toi'})
            self.assertEqual(found['code'], 'OK')
            items = found['data']['items']
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]['id'], target['data']['id'])
            self.assertTrue(items[0]['logical_path'].startswith('/...'))
            self.assertTrue(items[0]['logical_path'].endswith('/tim_thay_toi'))

    def test_tree_over_1024(self):
        """Cây 1500 mục (>1024, <=5000) chạy được RENAME, COPY, MOVE, DELETE qua TCP."""
        with self.connect() as c:
            profile = self.request(c, 'REGISTER',
                                   {'username':'bigtree','password':'password123'})['data']
            self.assertTrue(self.request(c, 'LOGIN',
                                         {'username':'bigtree','password':'password123'})['ok'])
            src = self.request(c, 'MKDIR', {'name':'src_big'})['data']['id']
            dest1 = self.request(c, 'MKDIR', {'name':'dest_copy'})['data']['id']
            dest2 = self.request(c, 'MKDIR', {'name':'dest_move'})['data']['id']
            with closing(sqlite3.connect(self.db)) as db, db:
                db.executemany(
                    "INSERT INTO resources(owner_id,parent_id,name,kind) VALUES(?,?,?,'DIR')",
                    [(profile['id'], src, f'child_{i}') for i in range(1500)])
            renamed = self.request(c, 'RENAME', {'id':src, 'name':'src_renamed'})
            self.assertEqual(renamed['code'], 'OK')
            copied = self.request(c, 'COPY', {'id':src, 'dest_parent_id':dest1})
            self.assertEqual(copied['code'], 'OK')
            moved = self.request(c, 'MOVE', {'id':src, 'dest_parent_id':dest2})
            self.assertEqual(moved['code'], 'OK')
            deleted_copy = self.request(c, 'DELETE', {'id':copied['data']['id']})
            self.assertEqual(deleted_copy['code'], 'OK')
            deleted_src = self.request(c, 'DELETE', {'id':src})
            self.assertEqual(deleted_src['code'], 'OK')

    def test_change_password_and_login_limit(self):
        """CHANGE_PASSWORD đổi mật khẩu bền vững và chặn login sau 5 lần sai trên mỗi socket."""
        with self.connect() as a, self.connect() as b:
            self.assertEqual(self.request(a, 'CHANGE_PASSWORD',
                                          {'old_password':'oldpass123','new_password':'newpass456'})['code'],
                             'UNAUTHENTICATED')
            self.assertTrue(self.request(a, 'REGISTER',
                                         {'username':'pwuser','password':'oldpass123'})['ok'])
            self.assertTrue(self.request(a, 'LOGIN',
                                         {'username':'pwuser','password':'oldpass123'})['ok'])
            self.assertTrue(self.request(b, 'LOGIN',
                                         {'username':'pwuser','password':'oldpass123'})['ok'])
            self.assertEqual(self.request(a, 'CHANGE_PASSWORD',
                                          {'old_password':'short','new_password':'newpass456'})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(a, 'CHANGE_PASSWORD',
                                          {'old_password':'oldpass123','new_password':'short'})['code'],
                             'BAD_REQUEST')
            self.assertEqual(self.request(a, 'CHANGE_PASSWORD',
                                          {'old_password':'wrongpass1','new_password':'newpass456'})['code'],
                             'FORBIDDEN')
            changed = self.request(a, 'CHANGE_PASSWORD',
                                   {'old_password':'oldpass123','new_password':'newpass456'})
            self.assertEqual(changed['code'], 'OK')
            self.assertEqual(changed['data'], {})
            # Phiên khác đang đăng nhập vẫn giữ nguyên.
            self.assertTrue(self.request(b, 'GET_PROFILE', {})['ok'])
            self.assertTrue(self.request(a, 'LOGOUT', {})['ok'])
            self.assertEqual(self.request(a, 'LOGIN',
                                          {'username':'pwuser','password':'oldpass123'})['code'],
                             'UNAUTHENTICATED')
            self.assertTrue(self.request(a, 'LOGIN',
                                         {'username':'pwuser','password':'newpass456'})['ok'])

        # Restart server để xác nhận mật khẩu mới lưu bền vững trong SQLite.
        self.stop()
        self.process = subprocess.Popen([str(ROOT/'server/file_server'), str(self.port), str(self.db)],
                                        stdout=subprocess.DEVNULL, stderr=self.stderr_file,
                                        cwd=self.temp.name)
        for _ in range(100):
            try:
                with self.connect() as ready:
                    ready.sendall(frame())
                    if response(ready)['ok']:
                        break
            except (OSError, EOFError):
                time.sleep(.02)

        with self.connect() as bad, self.connect() as other:
            for _ in range(5):
                self.assertEqual(self.request(bad, 'LOGIN',
                                              {'username':'pwuser','password':'wrongpass1'})['code'],
                                 'UNAUTHENTICATED')
            # Lần thứ 6 trả FORBIDDEN ngay cả khi mật khẩu đúng.
            self.assertEqual(self.request(bad, 'LOGIN',
                                          {'username':'pwuser','password':'newpass456'})['code'],
                             'FORBIDDEN')
            # Socket khác vẫn đăng nhập được bình thường.
            self.assertEqual(self.request(other, 'LOGIN',
                                          {'username':'pwuser','password':'oldpass123'})['code'],
                             'UNAUTHENTICATED')
            self.assertTrue(self.request(other, 'LOGIN',
                                         {'username':'pwuser','password':'newpass456'})['ok'])

        with closing(sqlite3.connect(self.db)) as db, db:
            rows = str(db.execute('SELECT action,result,detail FROM audit_logs').fetchall())
            self.assertIn('CHANGE_PASSWORD', rows)
            self.assertNotIn('oldpass123', rows)
            self.assertNotIn('newpass456', rows)
            self.assertNotIn('wrongpass1', rows)

    def test_audit_unknown_command_sanitized(self):
        """Lệnh lạ không được ghi nguyên văn vào audit_logs mà phải ghi UNKNOWN_COMMAND."""
        with self.connect() as c:
            res = self.request(c, 'matkhau123', {})
            self.assertEqual(res['code'], 'BAD_REQUEST')
        with closing(sqlite3.connect(self.db)) as db, db:
            rows = db.execute('SELECT action, result FROM audit_logs').fetchall()
        self.assertIn(('UNKNOWN_COMMAND', 'BAD_REQUEST'), rows)
        self.assertNotIn('matkhau123', str(rows))

    def test_list_limits_long_names_and_bad_port(self):
        """LIST chặn limit > 20 hoặc số thập phân, đi hết 50 tên dài 242B; port 80abc thoát mã 1."""
        bad_port = subprocess.run([str(ROOT/'server/file_server'), '80abc'],
                                  cwd=self.temp.name, capture_output=True, timeout=5, check=False)
        self.assertEqual(bad_port.returncode, 1)

        with self.connect() as c:
            profile = self.request(c, 'REGISTER',
                                   {'username':'listlong','password':'password123'})['data']
            self.assertTrue(self.request(c, 'LOGIN',
                                         {'username':'listlong','password':'password123'})['ok'])
            self.assertEqual(self.request(c, 'LIST', {'limit':21})['code'], 'BAD_REQUEST')
            self.assertEqual(self.request(c, 'LIST', {'limit':2.5})['code'], 'BAD_REQUEST')
            names = [f'd{i:02d}_' + 'x' * 238 for i in range(50)]
            with closing(sqlite3.connect(self.db)) as db, db:
                db.executemany(
                    "INSERT INTO resources(owner_id,parent_id,name,kind) VALUES(?,?,?,'DIR')",
                    [(profile['id'], profile['root_id'], name) for name in names])
            seen = []
            cursor = 0
            while True:
                if cursor == 0:
                    args = {}
                else:
                    args = {'after_id': cursor}
                res = self.request(c, 'LIST', args)
                self.assertEqual(res['code'], 'OK')
                seen.extend(item['name'] for item in res['data']['items'])
                cursor = res['data']['next_after_id']
                if cursor is None:
                    break
            self.assertEqual(seen, names)
