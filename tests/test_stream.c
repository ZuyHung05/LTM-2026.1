#include "../server/net/stream.h"
#include "../server/protocol/frame.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
/* Ép queue gặp EAGAIN, rồi đọc lại toàn bộ; trả 0 khi offset/data đúng. */
int main(void) {
    int fd[2], small = 1024;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
    assert(fcntl(fd[1], F_SETFL, O_NONBLOCK) == 0);
    assert(setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    Client c = {0};
    c.fd = fd[0];
    uint8_t payload[DATA_MAX], received[DATA_MAX + 5];
    memset(payload, 0xA5, sizeof(payload));
    assert(frame_enqueue(&c, FILE_DATA, payload, sizeof(payload)) == 0);
    assert(stream_flush(&c) == 0 && c.send_offset > 0 && c.send_offset < c.send_len);
    assert(stream_flush(&c) == 0);
    size_t total = 0;
    while (c.send_len || total < sizeof(received)) {
        ssize_t n = recv(fd[1], received + total, sizeof(received) - total, 0);
        if (n > 0) {
            total += (size_t)n;
        } else {
            assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        }
        assert(stream_flush(&c) == 0);
    }
    Frame f;
    size_t consumed;
    assert(frame_peek(received, total, &f, &consumed) == FRAME_READY);
    assert(memcmp(f.payload, payload, DATA_MAX) == 0);
    /* Compact chỉ giữ phần chưa gửi; enqueue thất bại không làm mất queue. */
    c.send_len = 100;
    c.send_offset = 50;
    memset(c.send_buf + 50, 7, 50);
    assert(stream_capacity(&c) == BUFFER_CAP - 50 && c.send_buf[0] == 7);
    assert(frame_enqueue(&c, FILE_DATA, payload, DATA_MAX) == 0);
    size_t saved = c.send_len;
    assert(frame_enqueue(&c, FILE_DATA, payload, DATA_MAX) == -1 && c.send_len == saved);
    close(fd[0]);
    close(fd[1]);
    return 0;
}
