"""Client TCP của File Server: đóng gói frame Type-Length-Payload như docs/protocol.md."""
import hashlib
import json
import socket
import struct

REQUEST, RESPONSE, FILE_DATA, FILE_END = 1, 2, 3, 4
CHUNK = 65536
PAGE_BYTES = 14000


class ServerError(Exception):
    """Server trả ok=false; `code` là mã lỗi trong giao thức."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class FileClient:
    """Một kết nối TCP tới File Server; mỗi lúc chỉ một luồng được dùng."""

    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port))
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # Gửi ngay frame nhỏ.

    def close(self):
        self.sock.close()

    def send_frame(self, kind, payload):
        self.sock.sendall(struct.pack('!BI', kind, len(payload)) + payload)

    def recv_exact(self, size):
        """TCP là dòng byte nên phải nhận lặp tới khi đủ."""
        data = bytearray()
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise ConnectionError('Server đóng kết nối')
            data += part
        return bytes(data)

    def recv_frame(self):
        kind, length = struct.unpack('!BI', self.recv_exact(5))
        return kind, self.recv_exact(length)

    def read_response(self):
        """Đọc RESPONSE; trả `data` hoặc ném ServerError."""
        _, payload = self.recv_frame()
        reply = json.loads(payload)
        if not reply['ok']:
            raise ServerError(reply['code'])
        return reply['data']

    def request(self, cmd, **args):
        body = json.dumps({'cmd': cmd, 'args': args}, ensure_ascii=False)
        self.send_frame(REQUEST, body.encode())
        return self.read_response()

    def upload(self, parent_id, name, size, stream):
        """Gửi file theo từng khúc 64 KiB; trả ID file mới."""
        self.request('UPLOAD_BEGIN', parent_id=parent_id, name=name, size=size)
        sha256 = hashlib.sha256()
        sent = 0
        try:
            while chunk := stream.read(CHUNK):
                self.send_frame(FILE_DATA, chunk)
                sha256.update(chunk)
                sent += len(chunk)
        except Exception:
            self.request('CANCEL')  # Nguồn dữ liệu bị ngắt: bỏ file tạm, giữ kết nối.
            raise
        end = {'size': sent, 'sha256': sha256.hexdigest()}
        self.send_frame(FILE_END, json.dumps(end).encode())
        return self.read_response()['id']

    def download_begin(self, file_id):
        """Trả {name, size, sha256}; sau đó phải đọc hết download_chunks()."""
        return self.request('DOWNLOAD_BEGIN', id=file_id)

    def download_chunks(self):
        """Sinh từng khúc dữ liệu; giữ lại khúc cuối tới khi kích thước và SHA-256 đã khớp."""
        sha256 = hashlib.sha256()
        size = 0
        last = b''
        kind = FILE_DATA
        try:
            while True:
                kind, payload = self.recv_frame()
                if kind != FILE_DATA:
                    break
                if last:
                    yield last
                last = payload
                sha256.update(payload)
                size += len(payload)
        finally:
            if kind == FILE_DATA:
                self.cancel_download()  # Người nhận dừng giữa chừng.
        end = json.loads(payload)
        if kind == RESPONSE:
            raise ServerError(end['code'])
        if end['size'] != size or end['sha256'] != sha256.hexdigest():
            raise ServerError('INTEGRITY_ERROR')
        if last:
            yield last

    def cancel_download(self):
        """Gửi CANCEL rồi bỏ các khúc còn trên đường tới khi gặp RESPONSE."""
        self.send_frame(REQUEST, b'{"cmd":"CANCEL","args":{}}')
        while self.recv_frame()[0] != RESPONSE:
            pass

    def send_manifest(self, parent_id, entries):
        """Gửi [{path, kind}] (cha trước con) theo từng trang; trả danh sách folder_id."""
        folder_ids, page, used = [], [], 0
        for entry in entries:
            cost = 2 * len(entry['path'].encode()) + 100
            if page and used + cost > PAGE_BYTES:
                folder_ids += self.request('MANIFEST_PAGE', parent_id=parent_id,
                                           entries=page)['folder_ids']
                page, used = [], 0
            page.append({'path': entry['path'], 'kind': entry['kind']})
            used += cost
        if page:
            folder_ids += self.request('MANIFEST_PAGE', parent_id=parent_id,
                                       entries=page)['folder_ids']
        return folder_ids

    def get_manifest(self, folder_id):
        """Đọc hết các trang manifest; trả [{id, path, kind, size}]."""
        entries, args, total = [], {}, None
        while True:
            data = self.request('GET_MANIFEST', id=folder_id, **args)
            if total is not None and data['total'] != total:
                raise ServerError('CONFLICT')  # Cây vừa bị sửa giữa hai trang.
            total = data['total']
            entries += data['entries']
            if data['next_cursor'] is None:
                return entries
            args = {'cursor': data['next_cursor']}
