"""Client TCP của File Server: đóng gói/giải mã frame Type-Length-Payload theo docs/protocol.md."""
import hashlib
import json
import socket
import struct

REQUEST, RESPONSE, FILE_DATA, FILE_END = 1, 2, 3, 4
CHUNK = 65536       # Khớp DATA_MAX (64 KiB) của server C.
PAGE_BYTES = 14000  # Nhỏ hơn CONTROL_MAX (16 KiB) để mỗi trang manifest luôn vừa 1 frame.


class ServerError(Exception):
    """Ngoại lệ biểu diễn phản hồi `ok=false` từ server C; `code` là mã lỗi giao thức."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class FileClient:
    """Một kết nối TCP tới C File Server; tại một thời điểm chỉ một luồng được sử dụng."""

    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port))
        # Tắt thuật toán Nagle để các frame lệnh nhỏ gửi đi ngay lập tức, không bị gom trễ ~40 ms.
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def close(self):
        self.sock.close()

    def send_frame(self, kind, payload):
        """Đóng gói header 5 byte ('!BI' = 1B uint8 + 4B uint32 big-endian) kèm payload."""
        self.sock.sendall(struct.pack('!BI', kind, len(payload)) + payload)  # sendall gửi đủ 100%.

    def recv_exact(self, size):
        """TCP là dòng byte (có thể cắt gói), nên phải lặp recv() cho tới khi gom đủ `size` byte."""
        data = bytearray()
        while len(data) < size:
            part = self.sock.recv(size - len(data))  # Chỉ đọc đúng phần còn thiếu của frame hiện tại.
            if not part:                             # b'' (EOF) nghĩa là server C đã đóng kết nối.
                raise ConnectionError('Server đóng kết nối')
            data += part
        return bytes(data)

    def recv_frame(self):
        """Đọc 5 byte header trước để biết độ dài `length`, sau đó đọc đúng `length` byte payload."""
        kind, length = struct.unpack('!BI', self.recv_exact(5))  # Giải mã 1B type + 4B length.
        return kind, self.recv_exact(length)                     # Đọc tiếp đúng `length` byte thân.

    def read_response(self):
        """Đọc frame RESPONSE JSON; trả `data` nếu `ok=true`, ngược lại ném ServerError(code)."""
        _, payload = self.recv_frame()
        reply = json.loads(payload)
        if not reply['ok']:
            raise ServerError(reply['code'])
        return reply['data']

    def request(self, cmd, **args):
        """Gửi một lệnh điều khiển REQUEST `{cmd, args}` và chờ nhận lại RESPONSE."""
        body = json.dumps({'cmd': cmd, 'args': args}, ensure_ascii=False)
        self.send_frame(REQUEST, body.encode())
        return self.read_response()

    def upload(self, parent_id, name, size, stream):
        """Stream file lên server theo từng khúc 64 KiB kèm SHA-256; trả ID tài nguyên mới."""
        # Bước 1: Gửi UPLOAD_BEGIN và chờ server báo READY (đã kiểm quyền và đặt chỗ tên).
        self.request('UPLOAD_BEGIN', parent_id=parent_id, name=name, size=size)
        sha256 = hashlib.sha256()
        sent = 0
        try:
            # Bước 2: Đọc lần lượt từng khúc 64 KiB từ stream, gửi FILE_DATA và băm SHA-256 cuốn chiếu.
            while chunk := stream.read(CHUNK):  # Đọc tối đa 64 KiB mỗi vòng tới khi hết luồng HTTP.
                self.send_frame(FILE_DATA, chunk)
                sha256.update(chunk)            # Cộng dồn SHA-256 ngay trên khúc vừa gửi.
                sent += len(chunk)
        except Exception:
            # Bước 2b: Nếu trình duyệt ngắt giữa chừng -> gửi CANCEL để server xóa .part, giữ socket.
            self.request('CANCEL')
            raise
        # Bước 3: Gửi FILE_END {size, sha256} và đọc RESPONSE cuối chứa ID file vừa lưu.
        end = {'size': sent, 'sha256': sha256.hexdigest()}
        self.send_frame(FILE_END, json.dumps(end).encode())
        return self.read_response()['id']

    def download_begin(self, file_id):
        """Khởi động tải file `{name, size, sha256}`; sau bước này bắt buộc đọc hết download_chunks."""
        return self.request('DOWNLOAD_BEGIN', id=file_id)

    def download_chunks(self):
        """Sinh từng khúc dữ liệu; giữ lại khúc cuối tới khi đối chiếu khớp kích thước và SHA-256.

        Vì HTTP đã gửi mã 200 OK ngay đầu luồng, việc giữ lại khúc `last` giúp nếu phát hiện lệch
        SHA-256 ở FILE_END thì generator ném lỗi làm đứt luồng trước khi trình duyệt nhận đủ Content-Length,
        nhờ vậy trình duyệt tự hủy file hỏng thay vì lưu nhầm thành công.
        """
        sha256 = hashlib.sha256()
        size = 0
        last = b''
        kind = FILE_DATA
        try:
            # Bước 1: Nhận từng frame FILE_DATA; nhả khúc trước đó và găm lại khúc mới nhất vào `last`.
            while True:
                kind, payload = self.recv_frame()
                if kind != FILE_DATA:  # Gặp FILE_END (hoặc RESPONSE báo lỗi) -> thoát vòng nhận.
                    break
                if last:
                    yield last         # Nhả khúc cũ cho trình duyệt, giữ khúc mới lại làm chốt chặn.
                last = payload
                sha256.update(payload)
                size += len(payload)
        finally:
            if kind == FILE_DATA:
                # Bước 1b: Người dùng đóng tab/hủy tải giữa chừng -> gọi cancel_download() xả ống TCP.
                self.cancel_download()
        # Bước 2: Kiểm tra frame kết thúc (RESPONSE lỗi hoặc FILE_END khớp size & SHA-256).
        end = json.loads(payload)
        if kind == RESPONSE:
            raise ServerError(end['code'])
        if end['size'] != size or end['sha256'] != sha256.hexdigest():
            raise ServerError('INTEGRITY_ERROR')  # Cắt đứt stream HTTP để trình duyệt xóa file lỗi.
        # Bước 3: Chỉ khi toàn vẹn 100% mới nhả khúc cuối `last` cho trình duyệt hoàn tất lưu file.
        if last:
            yield last

    def cancel_download(self):
        """Gửi CANCEL và đọc bỏ các frame FILE_DATA còn đang bay trên đường ống tới khi gặp RESPONSE."""
        self.send_frame(REQUEST, b'{"cmd":"CANCEL","args":{}}')
        while self.recv_frame()[0] != RESPONSE:  # Đọc xả sạch đường ống trước khi trả socket về pool.
            pass

    def send_manifest(self, parent_id, entries):
        """Chia danh sách `[{path, kind}]` (cha trước con) thành nhiều trang <= 14 KB gửi lên server."""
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
        """Tải lần lượt từng trang manifest của thư mục; trả danh sách `[{id, path, kind, size}]`."""
        entries, args, total = [], {}, None
        while True:
            data = self.request('GET_MANIFEST', id=folder_id, **args)
            if total is not None and data['total'] != total:
                # Cây thư mục vừa bị người khác thêm/xóa mục ở giữa hai lần xin trang.
                raise ServerError('CONFLICT')
            total = data['total']
            entries += data['entries']
            if data['next_cursor'] is None:
                return entries
            args = {'cursor': data['next_cursor']}
