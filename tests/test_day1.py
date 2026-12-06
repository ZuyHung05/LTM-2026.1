import json
import pathlib
import signal
import socket
import struct
import subprocess
import tempfile
import sqlite3
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PING = b'{"cmd":"PING","args":{}}'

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
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0))
            self.port = probe.getsockname()[1]
        self.process = subprocess.Popen([str(ROOT/'server/file_server'),str(self.port),str(self.db)],stdout=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        for _ in range(100):
            try:
                with self.connect():
                    return
            except OSError:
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

    def test_full_slots_and_slow_reader(self):
        """Giữ 30 slot, kiểm từ chối slot dư và slow reader không chặn client khác."""
        time.sleep(.25)  # Đợi connection probe được loop dọn.
        sockets = [self.connect() for _ in range(30)]
        try:
            for c in sockets:
                c.sendall(frame())
                self.assertTrue(response(c)['ok'])
            with self.connect() as extra:
                self.assertEqual(extra.recv(1),b'')
            sockets[0].sendall(frame()*1000)
            sockets[1].sendall(frame())
            self.assertTrue(response(sockets[1])['ok'])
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
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM resources WHERE parent_id IS NULL').fetchone()[0],2)
            salt,digest=db.execute('SELECT salt,password_hash FROM users WHERE username=?',('hung',)).fetchone()
            self.assertEqual((len(salt),len(digest)),(16,32))
            salt2=db.execute('SELECT salt FROM users WHERE username=?',('hoang',)).fetchone()[0]
            self.assertNotEqual(salt,salt2)
        self.stop()
        self.process=subprocess.Popen([str(ROOT/'server/file_server'),str(self.port),str(self.db)],stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                with self.connect(): break
            except OSError: time.sleep(.02)
        with self.connect() as c:
            self.assertEqual(self.request(c,'GET_PROFILE',{})['code'],'UNAUTHENTICATED')
            self.assertTrue(self.request(c,'LOGIN',{'username':'hung','password':'password123'})['ok'])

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
