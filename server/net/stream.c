#include "stream.h"
#include "../protocol/frame.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

/* Kéo phần chưa gửi trong send_buf về đầu mảng và trả về số byte còn trống. */
size_t stream_capacity(Client *c) {
    if (c->send_offset > 0) {
        size_t remain = c->send_len - c->send_offset;
        memmove(c->send_buf, c->send_buf + c->send_offset, remain);
        c->send_len = remain;
        c->send_offset = 0;
    }
    return BUFFER_CAP - c->send_len;
}

/* Xếp 1 frame TLP (5 byte header + payload) vào cuối hàng đợi gửi c->send_buf. */
int frame_enqueue(Client *c, uint8_t type, const void *payload, uint32_t len) {
    uint32_t max_len = (type == FILE_DATA) ? DATA_MAX : CONTROL_MAX;
    if (type < REQUEST || type > FILE_END || len > max_len) {
        return -1;
    }
    if (stream_capacity(c) < HEADER_SIZE + len) {
        return -1;
    }

    frame_header(c->send_buf + c->send_len, type, len);
    if (len > 0) {
        memcpy(c->send_buf + c->send_len + HEADER_SIZE, payload, len);
    }
    c->send_len += HEADER_SIZE + len;
    return 0;
}

/* Gửi tiếp dữ liệu trong send_buf ra socket non-blocking (xử lý partial send và EAGAIN). */
int stream_flush(Client *c) {
    size_t budget = DATA_MAX; /* Gửi tối đa 64 KiB/lượt để chia đều cho các client khác. */

    while (c->send_offset < c->send_len && budget > 0) {
        size_t chunk = c->send_len - c->send_offset;
        if (chunk > budget) {
            chunk = budget;
        }

        ssize_t n = send(c->fd, c->send_buf + c->send_offset, chunk, 0);
        if (n > 0) {
            c->send_offset += (size_t)n;
            budget -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0; /* Kernel tạm đầy -> đợi lượt select() sau. */
        } else {
            return -1; /* Lỗi kết nối thật -> đóng client. */
        }
    }

    if (c->send_offset == c->send_len) {
        c->send_offset = 0;
        c->send_len = 0;
    }
    return 0;
}
