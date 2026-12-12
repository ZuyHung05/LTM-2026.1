"""Test thủ công COPY blob thật >2 GiB trên Linux; không chạy trong make test."""
import argparse
import hashlib
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing

from test_day1 import ROOT, frame, response


def request(sock, command, args):
    """Gửi một lệnh TLP và đọc đủ response."""
    sock.sendall(frame(json.dumps({'cmd':command,'args':args}).encode()))
    return response(sock)


def peak_rss_kib(pid):
    """Đọc VmHWM của process Linux, tính bằng KiB."""
    status = pathlib.Path(f'/proc/{pid}/status').read_text()
    return int(next(line.split()[1] for line in status.splitlines()
                    if line.startswith('VmHWM:')))


def hash_file(path):
    """Đếm byte và SHA-256 bằng buffer 1 MiB."""
    digest = hashlib.sha256()
    total = 0
    with path.open('rb') as handle:
        while True:
            block = handle.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
            total += len(block)
    return total, digest.hexdigest()


def main():
    """Tạo blob thật, seed metadata rồi COPY qua TCP và đối chiếu blob đích."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--size', type=int, default=2 * 1024**3 + 1)
    parser.add_argument('--temp-dir', default=None,
                        help='Filesystem đủ chỗ cho hai blob; tránh /tmp dạng tmpfs')
    args = parser.parse_args()
    if args.size < 1:
        raise SystemExit('size phải >= 1')
    with tempfile.TemporaryDirectory(prefix='it4062-large-copy-', dir=args.temp_dir) as temp:
        work = pathlib.Path(temp)
        db_path = work / 'metadata.db'
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        server = subprocess.Popen([str(ROOT/'server/file_server'), str(port), str(db_path)],
                                  cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=1) as probe:
                        if request(probe, 'PING', {})['ok']:
                            break
                except (OSError, EOFError):
                    time.sleep(.05)
            else:
                raise RuntimeError('server không khởi động')
            with socket.create_connection(('127.0.0.1', port), timeout=300) as a, \
                 socket.create_connection(('127.0.0.1', port), timeout=300) as b:
                profile = request(a, 'REGISTER',
                                  {'username':'largecopy','password':'password123'})['data']
                for sock in (a, b):
                    assert request(sock, 'LOGIN',
                                   {'username':'largecopy','password':'password123'})['ok']
                target = request(a, 'MKDIR', {'name':'target'})['data']['id']
                key = 'a' * 64
                source_path = work / 'storage' / 'blobs' / f'{key}.bin'
                block = bytes(range(256)) * 4096
                digest = hashlib.sha256()
                remaining = args.size
                with source_path.open('wb') as handle:
                    while remaining:
                        part = block[:min(remaining, len(block))]
                        handle.write(part)
                        digest.update(part)
                        remaining -= len(part)
                    handle.flush()
                    os.fsync(handle.fileno())
                assert source_path.stat().st_blocks * 512 >= args.size
                with closing(sqlite3.connect(db_path)) as db, db:
                    source_id = db.execute(
                        "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
                        "VALUES(?,?,'large.bin','FILE',?,?,?)",
                        (profile['id'],profile['root_id'],args.size,key,digest.hexdigest())
                    ).lastrowid
                before = peak_rss_kib(server.pid)
                started = time.monotonic()
                a.sendall(frame(json.dumps({'cmd':'COPY','args':
                                            {'id':source_id,'dest_parent_id':target}}).encode()))
                ping_started = time.monotonic()
                assert request(b, 'PING', {})['ok']
                ping_ms = (time.monotonic() - ping_started) * 1000
                copied = response(a)
                assert copied['ok'], copied
                seconds = time.monotonic() - started
                after = peak_rss_kib(server.pid)
                with closing(sqlite3.connect(db_path)) as db, db:
                    row = db.execute('SELECT size,storage_key,sha256 FROM resources WHERE id=?',
                                     (copied['data']['id'],)).fetchone()
                assert row and row[0] == args.size and row[1] != key
                dest_path = work / 'storage' / 'blobs' / f'{row[1]}.bin'
                assert dest_path.stat().st_blocks * 512 >= args.size
                size, sha = hash_file(dest_path)
                assert size == args.size and sha == digest.hexdigest() == row[2]
                print(json.dumps({'size':size, 'sha256':sha, 'seconds':round(seconds, 3),
                                  'throughput_mib_s':round(size / 1024**2 / seconds, 2),
                                  'ping_rtt_ms':round(ping_ms, 2),
                                  'server_peak_rss_delta_kib':after-before,
                                  'source_allocated_bytes':source_path.stat().st_blocks*512,
                                  'dest_allocated_bytes':dest_path.stat().st_blocks*512}))
        finally:
            server.terminate()
            server.wait(timeout=5)


if __name__ == '__main__':
    main()
