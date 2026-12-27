#include "client.h"
#include "../copy/copy.h"
#include "../protocol/command.h"
#include "../protocol/frame.h"
#include "../resources/locks.h"
#include "../transfer/transfer.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Mảng quản lý tối đa 30 client kết nối đồng thời (slot trống có fd == -1). */
Client clients[MAX_CLIENTS];

/**
 * @brief Đặt toàn bộ `MAX_CLIENTS` slot về trạng thái trống (`fd = -1`, các trường về 0).
 */
void clients_init(void) {
    memset(clients, 0, sizeof(clients));
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        clients[i].fd = -1;
    }
}

/**
 * @brief Tìm slot trống đầu tiên và tiếp nhận quyền sở hữu socket `fd` mới.
 *
 * @param[in] fd  Socket client vừa `accept()` và đã đặt non-blocking.
 * @return Chỉ số slot `0..MAX_CLIENTS-1` nếu thêm thành công; -1 nếu bảng đã đầy (caller tự `close`).
 */
int client_add(int fd) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i].fd == -1) {
            memset(&clients[i], 0, sizeof(Client));
            clients[i].fd = fd;
            fprintf(stderr, "Connected slot=%d fd=%d\n", i, fd);
            return i;
        }
    }
    return -1;
}

/**
 * @brief Dọn dẹp `copy_job`, `transfer`, khóa/đặt chỗ, đóng socket và xóa trắng slot `index`.
 *
 * Nếu kết nối bị ngắt giữa `COPY` sẽ ghi audit `IO_ERROR` với detail `DISCONNECTED`.
 *
 * @param[in] index  Chỉ số slot hợp lệ trong mảng `clients` (`0..MAX_CLIENTS-1`).
 */
void client_remove(int index) {
    Client *c = &clients[index];

    /* 1. Bỏ việc đang làm dở (COPY, upload, download) và ghi audit là bị ngắt. */
    if (c->copy_job != NULL) {
        audit_log(c->user_id, "COPY", c->copy_source_id, IO_ERROR, "DISCONNECTED"); /* Ghi nhật ký COPY bị đứt kết nối. */
        copy_cleanup(c); /* Đóng file, xóa blob dở, nhả khóa đọc và free copy_job. */
    }
    transfer_abort(c); /* Ghi audit lỗi và dọn sạch phiên upload/download dở (nếu có). */

    /* 2. Nhả mọi khóa và tên đang giữ, nếu không người khác sẽ bị BUSY mãi. */
    lock_release_client(index); /* Gỡ toàn bộ khóa đọc/ghi và tên đặt chỗ thuộc slot này. */

    /* 3. Đóng socket rồi trả ô này về trạng thái trống. */
    if (c->fd >= 0) {
        fprintf(stderr, "Disconnected slot=%d fd=%d\n", index, c->fd);
        close(c->fd);
    }
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

/**
 * @brief Dồn phần dữ liệu chưa gửi trong `c->send_buf` về đầu mảng và trả số byte còn trống.
 *
 * @param[in,out] c  Kết nối client có bộ đệm gửi cần compact.
 * @return Số byte trống khả dụng ở cuối `c->send_buf`.
 */
size_t stream_capacity(Client *c) {
    /* send_buf: [ đã gửi | chưa gửi | trống ]. Kéo phần chưa gửi về đầu để dồn chỗ trống ra cuối. */
    if (c->send_offset > 0) {
        size_t remain = c->send_len - c->send_offset;
        memmove(c->send_buf, c->send_buf + c->send_offset, remain);
        c->send_len = remain;
        c->send_offset = 0;
    }
    return BUFFER_CAP - c->send_len;
}

/**
 * @brief Đóng gói và xếp nguyên vẹn 1 frame TLP (5 byte header + payload) vào `c->send_buf`.
 *
 * Không bao giờ enqueue một phần: nếu `type`/`len` không hợp lệ hoặc không đủ chỗ sẽ giữ nguyên queue.
 *
 * @param[in,out] c        Kết nối client nhận frame gửi.
 * @param[in]     type     Loại frame TLP (`REQUEST..FILE_END`).
 * @param[in]     payload  Vùng dữ liệu cần sao chép (có thể NULL nếu `len == 0`).
 * @param[in]     len      Số byte payload (<= `DATA_MAX` hoặc `CONTROL_MAX`).
 * @return 0 nếu xếp thành công; -1 nếu tham số không hợp lệ hoặc thiếu bộ đệm.
 */
int frame_enqueue(Client *c, uint8_t type, const void *payload, uint32_t len) {
    /* 1. Khúc dữ liệu file tối đa 64 KiB, các loại frame khác (JSON) tối đa 16 KiB. */
    uint32_t max_len = CONTROL_MAX;
    if (type == FILE_DATA) {
        max_len = DATA_MAX;
    }
    if (type < REQUEST || type > FILE_END || len > max_len) {
        return -1;
    }

    /* 2. Phải đủ chỗ cho cả frame; không bao giờ xếp nửa frame. */
    if (stream_capacity(c) < HEADER_SIZE + len) { /* Dồn send_buf về đầu và kiểm tra đủ byte trống chưa. */
        return -1;
    }

    /* 3. Ghi 5 byte header rồi tới nội dung. Việc gửi thật do stream_flush() làm sau. */
    frame_header(c->send_buf + c->send_len, type, len); /* Mã hóa 1B type + 4B len big-endian vào cuối send_buf. */
    if (len > 0) {
        memcpy(c->send_buf + c->send_len + HEADER_SIZE, payload, len);
    }
    c->send_len += HEADER_SIZE + len;
    return 0;
}

/**
 * @brief Gửi tiếp dữ liệu trong `c->send_buf` ra socket non-blocking (tối đa `DATA_MAX`/lượt).
 *
 * Xử lý partial send qua `c->send_offset`, thử lại khi `EINTR`, và dừng an toàn khi `EAGAIN`/`EWOULDBLOCK`.
 *
 * @param[in,out] c  Kết nối client cần xả hàng đợi gửi.
 * @return 0 nếu đã gửi xong hoặc chờ lượt writable kế tiếp; -1 nếu lỗi socket thật cần đóng kết nối.
 */
int stream_flush(Client *c) {
    size_t budget = DATA_MAX; /* Gửi tối đa 64 KiB/lượt để chia đều cho các client khác. */

    while (c->send_offset < c->send_len && budget > 0) {
        size_t chunk = c->send_len - c->send_offset;
        if (chunk > budget) {
            chunk = budget;
        }

        /* Socket non-blocking: send() có thể chỉ nhận một phần. n là số byte kernel đã nhận,
         * nên phải cộng vào send_offset và lần sau gửi tiếp từ đó. */
        ssize_t n = send(c->fd, c->send_buf + c->send_offset, chunk, 0);
        if (n > 0) {
            c->send_offset += (size_t)n;
            budget -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue; /* Bị tín hiệu ngắt ngang -> thử lại ngay. */
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0; /* Kernel tạm đầy -> đợi lượt select() sau. */
        } else {
            return -1; /* Lỗi kết nối thật -> đóng client. */
        }
    }

    /* Đã gửi hết thì quay về đầu bộ đệm. */
    if (c->send_offset == c->send_len) {
        c->send_offset = 0;
        c->send_len = 0;
    }
    return 0;
}
