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
sessions = {}  # mã phiên trong cookie sid -> đối tượng Session


class Session:
    """Một phiên Web giữ 3 kết nối TCP đã LOGIN: 1 cho lệnh điều khiển, 2 cho truyền file."""

    def __init__(self, username, password):
        self.last_used = time.monotonic()
        self.lock = threading.Lock()
        self.data = queue.Queue()
        self.connections = []
        try:
            # Mở sẵn 1 kết nối control + 2 kết nối data và đăng nhập cùng tài khoản ngay từ đầu,
            # nhờ vậy cầu nối không bao giờ phải lưu giữ mật khẩu của người dùng trong RAM.
            for _ in range(1 + DATA_CONNECTIONS):
                client = FileClient(*app.config['SERVER'])
                self.connections.append(client)
                self.profile = client.request('LOGIN', username=username, password=password)
        except Exception:
            self.close()
            raise
        self.control = self.connections[0]
        for client in self.connections[1:]:
            self.data.put(client)

    def is_busy(self):
        """Trả True nếu phiên đang thực hiện lệnh control hoặc đang truyền ít nhất 1 file."""
        return self.lock.locked() or self.data.qsize() < DATA_CONNECTIONS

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
    body = json_body()
    username = body.get('username')
    password = body.get('password')
    if not isinstance(username, str) or not isinstance(password, str):
        raise ServerError('BAD_REQUEST')
    close_unused_sessions()
    session = Session(username, password)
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
    if type(parent_id) is not int or not isinstance(entries, list):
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
    name = request.args.get('name')
    try:
        parent_id = int(request.args['parent_id'])
    except (KeyError, ValueError):
        raise ServerError('BAD_REQUEST')
    size = request.content_length or 0
    if not name or size < 0:
        raise ServerError('BAD_REQUEST')

    session = current_session()
    client = session.data.get()  # Mượn 1 trong 2 kết nối data; đầy thì chờ tới khi có luồng xong.
    try:
        file_id = client.upload(parent_id, name, size, request.stream)
        return jsonify(ok=True, data={'id': file_id})
    finally:
        session.data.put(client)  # Luôn trả kết nối về hàng đợi kể cả khi bị ngắt giữa chừng.


def stream_file(session, client):
    """Generator trả từng khúc dữ liệu download và đảm bảo trả kết nối về pool khi kết thúc."""
    try:
        yield from client.download_chunks()
    finally:
        session.data.put(client)


@app.get('/api/download/<int:file_id>')
def download(file_id):
    # Flask tự ánh xạ HEAD vào route GET nhưng không chạy thân generator stream_file(),
    # nếu không chặn sẽ làm kẹt kết nối client đã lấy ra khỏi hàng đợi session.data.
    if request.method == 'HEAD':
        return Response(status=405)
    session = current_session()
    client = session.data.get()
    try:
        info = client.download_begin(file_id)
    except Exception:
        session.data.put(client)
        raise

    reply = Response(stream_file(session, client), mimetype='application/octet-stream')
    reply.headers['Content-Length'] = info['size']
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
