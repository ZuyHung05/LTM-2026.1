"""Cầu nối HTTP và TCP: trình duyệt không mở được socket TCP nên app này chuyển tiếp hộ.

Không có luật nghiệp vụ ở đây; mọi kiểm tra quyền nằm ở server C.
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

IDLE_SECONDS = 30 * 60  # Đóng phiên bỏ quên để trả kết nối cho server C (tối đa 30).
DATA_CONNECTIONS = 2  # Truyền song song tối đa 2 file cho mỗi phiên web.
HTTP_STATUS = {'BAD_REQUEST': 400, 'UNAUTHENTICATED': 401, 'FORBIDDEN': 403, 'NOT_FOUND': 404,
               'CONFLICT': 409, 'BUSY': 409, 'TOO_LARGE': 413}
# Các lệnh có đường dẫn HTTP riêng, không cho gọi qua /api/command.
RESERVED = {'LOGIN', 'LOGOUT', 'UPLOAD_BEGIN', 'DOWNLOAD_BEGIN', 'CANCEL',
            'MANIFEST_PAGE', 'GET_MANIFEST'}

app = Flask(__name__, static_folder='static', static_url_path='')
sessions = {}  # mã phiên trong cookie -> Session


class Session:
    """Một phiên web: 1 kết nối cho lệnh và 2 kết nối cho truyền file."""

    def __init__(self, username, password):
        self.last_used = time.monotonic()
        self.lock = threading.Lock()
        self.data = queue.Queue()
        self.connections = []
        try:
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

    def command(self, cmd, args):
        with self.lock:  # Mỗi lúc chỉ một request trên kết nối lệnh.
            return self.control.request(cmd, **args)

    def close(self):
        for client in self.connections:
            client.close()


def close_unused_sessions():
    """Đóng phiên cũ của trình duyệt này và các phiên quá lâu không dùng, trừ khi đang truyền file."""
    old_sid = request.cookies.get('sid')
    now = time.monotonic()
    for sid, session in list(sessions.items()):
        busy = session.lock.locked() or session.data.qsize() < DATA_CONNECTIONS
        if sid == old_sid or (now - session.last_used > IDLE_SECONDS and not busy):
            sessions.pop(sid, None)
            session.close()


def current_session():
    session = sessions.get(request.cookies.get('sid'))
    if session is None:
        raise ServerError('UNAUTHENTICATED')
    session.last_used = time.monotonic()
    return session


@app.errorhandler(ServerError)
def server_error(error):
    return jsonify(ok=False, code=error.code), HTTP_STATUS.get(error.code, 500)


@app.errorhandler(OSError)
def connection_error(_error):
    """Mất kết nối tới server C: bỏ phiên, người dùng đăng nhập lại."""
    session = sessions.pop(request.cookies.get('sid'), None)
    if session is not None:
        session.close()
    return jsonify(ok=False, code='SERVER_DISCONNECTED'), 502


@app.get('/')
def index():
    return app.send_static_file('index.html')


@app.post('/api/register')
def register():
    client = FileClient(*app.config['SERVER'])
    try:
        return jsonify(ok=True, data=client.request('REGISTER', **request.get_json()))
    finally:
        client.close()


@app.post('/api/login')
def login():
    body = request.get_json()
    close_unused_sessions()
    session = Session(body.get('username'), body.get('password'))
    sid = secrets.token_urlsafe(32)
    sessions[sid] = session
    reply = jsonify(ok=True, data=session.profile)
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
    body = request.get_json()
    if body['cmd'] in RESERVED:
        raise ServerError('BAD_REQUEST')
    return jsonify(ok=True, data=current_session().command(body['cmd'], body['args']))


@app.post('/api/manifest')
def send_manifest():
    body = request.get_json()
    session = current_session()
    with session.lock:
        ids = session.control.send_manifest(body['parent_id'], body['entries'])
    return jsonify(ok=True, data={'folder_ids': ids})


@app.get('/api/manifest/<int:folder_id>')
def get_manifest(folder_id):
    session = current_session()
    with session.lock:
        return jsonify(ok=True, data={'entries': session.control.get_manifest(folder_id)})


@app.put('/api/upload')
def upload():
    """Thân request là nội dung file; đọc tới đâu gửi sang server C tới đó."""
    session = current_session()
    client = session.data.get()  # Chờ tới khi có một kết nối truyền file rảnh.
    try:
        file_id = client.upload(int(request.args['parent_id']), request.args['name'],
                                request.content_length or 0, request.stream)
        return jsonify(ok=True, data={'id': file_id})
    finally:
        session.data.put(client)


def stream_file(session, client):
    """Trả từng khúc; xong, lỗi hay bị ngắt đều đưa kết nối về hàng đợi."""
    try:
        yield from client.download_chunks()
    finally:
        session.data.put(client)


@app.get('/api/download/<int:file_id>')
def download(file_id):
    if request.method == 'HEAD':  # Flask tự nhận HEAD cho route GET nhưng không chạy generator.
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
