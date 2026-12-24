#include "io_multiplexing.h"
#include "../copy/copy.h"
#include "../net/client.h"
#include "../net/stream.h"
#include "../protocol/command.h"
#include "../transfer/transfer.h"
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t stopped = 0;

/**
 * @brief Bộ xử lý tín hiệu SIGINT/SIGTERM đặt cờ dừng vòng lặp sự kiện an toàn.
 *
 * @param[in] sig  Số hiệu tín hiệu hệ điều hành gửi tới.
 */
static void handle_stop(int sig) {
    (void)sig;
    stopped = 1;
}

/**
 * @brief Bật cờ `O_NONBLOCK` trên socket `fd` bằng `fcntl()`.
 *
 * @param[in] fd  Socket descriptor hợp lệ cần chuyển sang chế độ non-blocking.
 * @return 0 nếu thành công; -1 nếu `fcntl(F_GETFL/F_SETFL)` thất bại.
 */
int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/**
 * @brief Tách và điều phối các frame TLP đã nhận đủ trong `c->recv_buf` (tối đa 16 frame/lượt).
 *
 * Dừng khi còn `copy_job` chưa xong hoặc `send_buf` không đủ chỗ cho một RESPONSE tối đa
 * (backpressure). Gọi `command_dispatch()` trước `memmove()` vì `f.payload` mượn `c->recv_buf`.
 *
 * @param[in,out] c  Kết nối client cần xử lý buffer nhận.
 * @return 0 nếu xử lý an toàn và giữ kết nối; -1 nếu gặp frame sai định dạng hoặc lỗi phải đóng.
 */
static int dispatch_buffer(Client *c) {
    for (int i = 0; i < 16 && stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX; ++i) {
        if (c->copy_job != NULL) {
            break; /* Đang chạy COPY thì đợi xong mới đọc lệnh tiếp theo. */
        }

        Frame f;
        size_t consumed = 0;
        FrameParseResult st = frame_peek(c->recv_buf, c->recv_len, &f, &consumed);
        if (st == FRAME_INVALID) {
            return -1;
        }
        if (st == FRAME_INCOMPLETE) {
            break;
        }

        /* Gọi command_dispatch TRƯỚC khi memmove vì f.payload đang trỏ vào c->recv_buf. */
        if (command_dispatch(c, &f) < 0) {
            return -1;
        }

        c->recv_len -= consumed;
        memmove(c->recv_buf, c->recv_buf + consumed, c->recv_len);
    }
    return 0;
}

static int run_copy(Client *c) {
    int done = 0;
    int64_t created_id = 0;
    Result r = copy_step(c, &done, &created_id);
    if (r == RESULT_OK && !done) return 0;
    copy_cleanup(c);
    return command_copy_finished(c, r, created_id);
}

/* Còn việc làm được ngay mà không cần chờ socket? */
static int has_pending_work(Client *c) {
    Frame f;
    size_t n;
    if (c->copy_job != NULL) return 1;
    return stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX &&
           frame_peek(c->recv_buf, c->recv_len, &f, &n) == FRAME_READY;
}

static void accept_client(int listener) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return;
    int on = 1; /* Gửi ngay frame nhỏ, không chờ gom (Nagle); nếu không mỗi file nhỏ trễ ~40 ms. */
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    if (set_nonblocking(fd) < 0 || client_add(fd) < 0) close(fd);
}

static int receive_data(Client *c) {
    ssize_t n = recv(c->fd, c->recv_buf + c->recv_len, BUFFER_CAP - c->recv_len, 0);
    if (n > 0) {
        c->recv_len += (size_t)n;
        return 0;
    }
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return -1; /* n == 0: client đóng kết nối; còn lại: lỗi thật. */
}

static int send_data(Client *c) {
    if (stream_flush(c) < 0) return -1;
    if (transfer_wants_writable(c) && stream_capacity(c) >= HEADER_SIZE + DATA_MAX)
        return transfer_on_writable(c);
    return 0;
}

/**
 * @brief Chạy vòng lặp `select()` phục vụ đồng thời tối đa `MAX_CLIENTS` kết nối non-blocking.
 *
 * Mỗi lượt xử lý 1 khúc 64 KiB cho các `copy_job`, dispatch frame có sẵn trong RAM,
 * dựng `readfds`/`writefds` (dùng timeout 0 nếu còn việc nội bộ, ngược lại 200ms để kiểm signal),
 * chấp nhận kết nối mới và thực hiện `stream_flush()`/`recv()`. Thoát ra sẽ đóng sạch toàn bộ client.
 *
 * @param[in] listener  Socket lắng nghe TCP non-blocking đã `bind()` và `listen()`.
 * @return 0 khi dừng gọn bởi SIGINT/SIGTERM; -1 nếu `select()` gặp lỗi khác `EINTR`.
 */
int run_server_loop(int listener) {
    signal(SIGINT, handle_stop);
    signal(SIGTERM, handle_stop);
    signal(SIGPIPE, SIG_IGN);
    stopped = 0;

    while (!stopped) {
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);
        FD_SET(listener, &reads);
        int maxfd = listener;
        int has_work = 0;

        /* 1. Làm việc đang có trong RAM, rồi đăng ký socket cần theo dõi. */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) continue;
            if ((c->copy_job != NULL && run_copy(c) < 0) || dispatch_buffer(c) < 0) {
                client_remove(i);
                continue;
            }
            if (has_pending_work(c)) has_work = 1;
            if (c->recv_len < BUFFER_CAP && stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX)
                FD_SET(c->fd, &reads);
            if (c->send_len > 0 || transfer_wants_writable(c)) FD_SET(c->fd, &writes);
            if (c->fd > maxfd) maxfd = c->fd;
        }

        /* 2. Chờ sự kiện: còn việc thì không ngủ, hết việc thì ngủ tối đa 200 ms. */
        struct timeval tv = {0, has_work ? 0 : 200000};
        if (select(maxfd + 1, &reads, &writes, NULL, &tv) < 0) {
            if (errno == EINTR) continue;
            perror("select");
            break;
        }

        /* 3. Phục vụ client cũ trước, nhận client mới sau. */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) continue;
            if ((FD_ISSET(c->fd, &writes) && send_data(c) < 0) ||
                (FD_ISSET(c->fd, &reads) && receive_data(c) < 0))
                client_remove(i);
        }
        if (FD_ISSET(listener, &reads)) accept_client(listener);
    }

    for (int i = 0; i < MAX_CLIENTS; ++i) client_remove(i);
    return stopped ? 0 : -1;
}
