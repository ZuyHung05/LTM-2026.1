"""Cầu nối HTTP <-> TCP: trình duyệt không mở được raw TCP socket nên Flask chuyển tiếp hộ.

Toàn bộ xác thực, phân quyền ACL, khóa tranh chấp và lưu trữ nằm ở C File Server.
Chạy: python3 app.py <server_host> <server_port> [web_port]
"""
import queue
import secrets
import sys
import threading
import time
from urllib.parse import quote

from flask import Flask, Response, jsonify, request

from tcp_client import FileClient, ServerError

IDLE_SECONDS = 30 * 60  # Tự thu hồi phiên không hoạt động sau 30 phút để trả slot cho server C.
DATA_CONNECTIONS = 2    # Số kết nối TCP truyền dữ liệu song song của mỗi phiên Web.
HTTP_STATUS = {
    'BAD_REQUEST': 400,
    'UNAUTHENTICATED': 401,
    'FORBIDDEN': 403,
    'NOT_FOUND': 404,
    'CONFLICT': 409,
    'BUSY': 409,
    'TOO_LARGE': 413,
}
# Các lệnh điều khiển vòng đời phiên hoặc luồng truyền file nhiều bước phải đi qua route riêng,
# tuyệt đối không cho gọi trực tiếp qua /api/command để tránh làm lệch trạng thái socket.
RESERVED = {
    'LOGIN', 'LOGOUT', 'UPLOAD_BEGIN', 'DOWNLOAD_BEGIN', 'CANCEL',
    'MANIFEST_PAGE', 'GET_MANIFEST',
}

app = Flask(__name__, static_folder='static', static_url_path='')
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0  # Không cache JS/CSS cũ khi cập nhật giao diện.
sessions = {}  # mã phiên trong cookie sid -> đối tượng Session


class Session:
    """Một phiên Web giữ 3 kết nối TCP đã LOGIN: 1 cho lệnh điều khiển, 2 cho truyền file."""

    def __init__(self, username, password):
        self.last_used = time.monotonic()  # Đồng hồ đơn điệu tính thời gian nhàn rỗi 30 phút.
        self.lock = threading.Lock()       # Khóa tuần tự hóa các lệnh JSON trên socket control.
        self.data = queue.Queue()          # Hàng đợi thread-safe chứa 2 socket data truyền file.
        self.connections = []
        try:
            # Mở sẵn 1 kết nối control + 2 kết nối data và đăng nhập cùng tài khoản ngay từ đầu,
            # nhờ vậy cầu nối không bao giờ phải lưu giữ mật khẩu của người dùng trong RAM.
            for _ in range(1 + DATA_CONNECTIONS):
                client = FileClient(*app.config['SERVER'])
                self.connections.append(client)
                self.profile = client.request('LOGIN', username=username, password=password)
        except Exception:
            self.close()  # Lỗi giữa chừng (vd đầy 30 slot) -> đóng ngay các socket vừa mở dở.
            raise
        self.control = self.connections[0]  # Socket đầu tiên chuyên chạy lệnh điều khiển JSON.
        for client in self.connections[1:]:
            self.data.put(client)           # 2 socket còn lại đưa vào pool truyền file song song.

    def is_busy(self):
        """Trả True nếu phiên đang thực hiện lệnh control hoặc đang truyền ít nhất 1 file."""
        return self.lock.locked() or self.data.qsize() < DATA_CONNECTIONS  # < 2 là đang có luồng mượn.

    def command(self, cmd, args):
        """Gửi một lệnh JSON trên kết nối control; dùng Lock vì mỗi socket chỉ chạy 1 request/lần."""
        with self.lock:
            return self.control.request(cmd, **args)

    def close(self):
        """Đóng cả 3 kết nối TCP để server C dọn dẹp phiên và giải phóng 3 slot trong clients[30]."""
        for client in self.connections:
            client.close()


def json_body():
    """Đọc thân HTTP dạng JSON object; nếu rỗng hoặc sai kiểu thì trả lỗi 400 BAD_REQUEST."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ServerError('BAD_REQUEST')
    return body


def close_unused_sessions():
    """Đóng phiên cũ của chính trình duyệt này và quét dọn các phiên nhàn rỗi quá 30 phút."""
    old_sid = request.cookies.get('sid')
    now = time.monotonic()
    for sid, session in list(sessions.items()):
        if sid == old_sid or (now - session.last_used > IDLE_SECONDS and not session.is_busy()):
            sessions.pop(sid, None)
            session.close()


def current_session():
    """Lấy phiên hiện tại từ cookie sid và kiểm tra ngay thời hạn nhàn rỗi 30 phút."""
    sid = request.cookies.get('sid')
    session = sessions.get(sid)
    if session is None:
        raise ServerError('UNAUTHENTICATED')
    now = time.monotonic()
    if now - session.last_used > IDLE_SECONDS and not session.is_busy():
        sessions.pop(sid, None)
        session.close()
        raise ServerError('UNAUTHENTICATED')
    session.last_used = now
    return session


@app.errorhandler(ServerError)
def server_error(error):
    return jsonify(ok=False, code=error.code), HTTP_STATUS.get(error.code, 500)


@app.errorhandler(OSError)
def connection_error(_error):
    """Mất kết nối TCP tới server C: xóa phiên hỏng để người dùng đăng nhập lại."""
    session = sessions.pop(request.cookies.get('sid'), None)
    if session is not None:
        session.close()
    return jsonify(ok=False, code='SERVER_DISCONNECTED'), 502


@app.get('/')
def index():
    return app.send_static_file('index.html')


@app.post('/api/register')
def register():
    """Mở 1 kết nối TCP ngắn hạn để đăng ký tài khoản rồi đóng ngay, không giữ slot."""
    body = json_body()
    username = body.get('username')
    password = body.get('password')
    if not isinstance(username, str) or not isinstance(password, str):
        raise ServerError('BAD_REQUEST')
    client = FileClient(*app.config['SERVER'])
    try:
        return jsonify(ok=True, data=client.request('REGISTER', username=username,
                                                    password=password))
    finally:
        client.close()


@app.post('/api/login')
def login():
    # Bước 1: Đọc và kiểm tra username/password là chuỗi hợp lệ.
    body = json_body()
    username = body.get('username')
    password = body.get('password')
    if not isinstance(username, str) or not isinstance(password, str):
        raise ServerError('BAD_REQUEST')
    # Bước 2: Đóng phiên cũ của trình duyệt này và các phiên nhàn rỗi quá 30 phút để trả slot.
    close_unused_sessions()
    # Bước 3: Mở Session gồm 3 socket TCP (1 control + 2 data) đã LOGIN sẵn.
    session = Session(username, password)
    # Bước 4: Sinh mã phiên sid ngẫu nhiên 32 byte, lưu vào bảng sessions và gắn cookie bảo mật.
    sid = secrets.token_urlsafe(32)
    sessions[sid] = session
    reply = jsonify(ok=True, data=session.profile)
    # HttpOnly ngăn JS đọc trộm cookie; SameSite=Strict chặn giả mạo request chéo trang (CSRF).
    reply.set_cookie('sid', sid, httponly=True, samesite='Strict')
    return reply


@app.post('/api/logout')
def logout():
    session = sessions.pop(request.cookies.get('sid'), None)
    if session is not None:
        session.close()
    return jsonify(ok=True)


@app.post('/api/command')
def command():
    body = json_body()
    cmd = body.get('cmd')
    args = body.get('args')
    if not isinstance(cmd, str) or cmd in RESERVED or not isinstance(args, dict):
        raise ServerError('BAD_REQUEST')
    return jsonify(ok=True, data=current_session().command(cmd, args))


@app.post('/api/manifest')
def send_manifest():
    body = json_body()
    parent_id = body.get('parent_id')
    entries = body.get('entries')
    if type(parent_id) is not int or not isinstance(entries, list):  # type is int để loại kiểu bool.
        raise ServerError('BAD_REQUEST')
    for entry in entries:
        if (not isinstance(entry, dict) or not isinstance(entry.get('path'), str)
                or not isinstance(entry.get('kind'), str)):
            raise ServerError('BAD_REQUEST')
    session = current_session()
    with session.lock:
        ids = session.control.send_manifest(parent_id, entries)
    return jsonify(ok=True, data={'folder_ids': ids})


@app.get('/api/manifest/<int:folder_id>')
def get_manifest(folder_id):
    session = current_session()
    with session.lock:
        return jsonify(ok=True, data={'entries': session.control.get_manifest(folder_id)})


@app.put('/api/upload')
def upload():
    """Stream thẳng thân HTTP sang kết nối TCP data theo từng khúc 64 KiB, không nạp vào RAM."""
    # Bước 1: Đọc và kiểm tra query params (name, parent_id) cùng Content-Length.
    name = request.args.get('name')
    try:
        parent_id = int(request.args['parent_id'])
    except (KeyError, ValueError):
        raise ServerError('BAD_REQUEST')
    size = request.content_length or 0
    if not name or size < 0:
        raise ServerError('BAD_REQUEST')

    # Bước 2: Lấy phiên hiện tại và mượn 1 trong 2 kết nối TCP data từ hàng đợi Queue.
    session = current_session()
    client = session.data.get()  # Đầy thì chờ tới khi có luồng truyền khác xong.
    try:
        # Bước 3: Bơm thẳng luồng request.stream sang TCP TLP và nhận lại ID file mới.
        file_id = client.upload(parent_id, name, size, request.stream)
        return jsonify(ok=True, data={'id': file_id})
    finally:
        # Bước 4: Luôn trả kết nối data về pool kể cả khi upload lỗi hoặc bị hủy ngang.
        session.data.put(client)


def stream_file(session, client):
    """Generator trả từng khúc dữ liệu download và đảm bảo trả kết nối về pool khi kết thúc."""
    try:
        yield from client.download_chunks()
    finally:
        session.data.put(client)


@app.get('/api/download/<int:file_id>')
def download(file_id):
    # Bước 1: Chặn HEAD (trả 405) vì Werkzeug không duyệt generator, tránh làm rò rỉ socket pool.
    if request.method == 'HEAD':
        return Response(status=405)
    # Bước 2: Lấy phiên hiện tại, mượn 1 socket data và gọi DOWNLOAD_BEGIN lấy metadata file.
    session = current_session()
    client = session.data.get()
    try:
        info = client.download_begin(file_id)
    except Exception:
        session.data.put(client)
        raise

    # Bước 3: Trả HTTP Response streaming từng khúc 64 KiB kèm Content-Length và tên file UTF-8.
    reply = Response(stream_file(session, client), mimetype='application/octet-stream')
    reply.headers['Content-Length'] = info['size']
    # filename*=UTF-8'' theo chuẩn RFC 5987 giúp tên file tiếng Việt có dấu không bị lỗi hiển thị.
    reply.headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(info['name'])
    return reply


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit('Usage: python3 app.py <server_host> <server_port> [web_port]')
    app.config['SERVER'] = (sys.argv[1], int(sys.argv[2]))
    web_port = 8080
    if len(sys.argv) > 3:
        web_port = int(sys.argv[3])
    app.run(host='127.0.0.1', port=web_port, threaded=True)
