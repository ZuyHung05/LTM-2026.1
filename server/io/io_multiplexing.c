/*
 * Vòng lặp chính của server: một luồng duy nhất phục vụ nhiều client bằng select().
 *
 * Mỗi client có hai bộ đệm trong RAM. Mỗi lượt lặp:
 *   1. Tách frame đã đủ trong recv_buf và chạy lệnh (câu trả lời được xếp vào send_buf).
 *   2. Hỏi select(): socket nào đọc được, socket nào ghi được?
 *   3. Ghi được thì gửi send_buf, đọc được thì nhận thêm vào recv_buf.
 *
 * Socket đều là non-blocking nên không lời gọi nào làm cả server phải đứng chờ một client.
 */
#include "io_multiplexing.h"
#include "../copy/copy.h"
#include "../net/client.h"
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
    /* Đọc các cờ hiện có rồi thêm O_NONBLOCK, để không làm mất các cờ khác. */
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
    /* Lặp tối đa 16 frame/lượt khi send_buf còn đủ chỗ cho 1 RESPONSE (stream_capacity dồn send_buf). */
    for (int i = 0; i < 16 && stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX; ++i) {
        if (c->copy_job != NULL) {
            break; /* Đang chạy COPY thì đợi xong mới đọc lệnh tiếp theo. */
        }

        Frame f;
        size_t consumed = 0;
        FrameParseResult st = frame_peek(c->recv_buf, c->recv_len, &f, &consumed); /* Kiểm tra 5B header + payload đủ 1 frame chưa. */
        if (st == FRAME_INVALID) {
            return -1;
        }
        if (st == FRAME_INCOMPLETE) {
            break; /* Mới nhận được một phần frame -> chờ recv() thêm. */
        }

        /* Gọi command_dispatch TRƯỚC khi memmove vì f.payload đang trỏ vào c->recv_buf. */
        if (command_dispatch(c, &f) < 0) { /* Phân loại REQUEST/FILE_DATA/FILE_END và chạy lệnh tương ứng. */
            return -1;
        }

        /* Bỏ frame vừa xử lý, kéo các byte phía sau (thuộc frame kế tiếp) về đầu bộ đệm. */
        c->recv_len -= consumed;
        memmove(c->recv_buf, c->recv_buf + consumed, c->recv_len);
    }
    return 0;
}

/**
 * @brief Chạy thêm một bước của `c->copy_job`; khi xong hoặc lỗi thì dọn job và gửi RESPONSE cuối.
 *
 * @param[in,out] c  Kết nối client đang có `c->copy_job != NULL`.
 * @return 0 nếu tiếp tục hoặc đã xếp RESPONSE thành công; -1 nếu lỗi gửi cần đóng kết nối.
 */
static int run_copy(Client *c) {
    int done = 0;
    int64_t created_id = 0;
    Result r = copy_step(c, &done, &created_id); /* Copy thêm 1 khúc 64 KiB, 1 thư mục hoặc publish DB cuối. */
    if (r == RESULT_OK && !done) {
        return 0; /* Còn dữ liệu, lượt sau làm tiếp. */
    }

    /* Xong hoặc lỗi: thành công thì ghi audit ID bản mới, lỗi thì ghi ID nguồn. */
    int64_t audit_id = c->copy_source_id;
    if (r == RESULT_OK) {
        audit_id = created_id;
    }
    copy_cleanup(c); /* Đóng file, xóa blob dở nếu lỗi, nhả LOCK_READ và free copy_job. */
    c->copy_source_id = 0;
    return command_finish(c, "COPY", r, audit_id); /* Ghi audit "COPY" và xếp 1 RESPONSE cuối vào send_buf. */
}

/**
 * @brief Kiểm tra client còn công việc làm được ngay trong RAM mà không cần chờ `select()`.
 *
 * @param[in,out] c  Kết nối client cần kiểm tra (`stream_capacity` có thể compact `send_buf`).
 * @return 1 nếu còn `copy_job` hoặc có sẵn frame hoàn chỉnh đủ chỗ phản hồi; 0 nếu không.
 */
static int has_pending_work(Client *c) {
    Frame f;
    size_t n;
    if (c->copy_job != NULL) return 1;
    return stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX && /* Dồn send_buf và kiểm đủ chỗ chứa RESPONSE. */
           frame_peek(c->recv_buf, c->recv_len, &f, &n) == FRAME_READY; /* Kiểm trong recv_buf còn frame đủ chưa. */
}

/**
 * @brief Chấp nhận một kết nối TCP mới, bật `TCP_NODELAY` và `O_NONBLOCK`, rồi thêm vào bảng client.
 *
 * Nếu không đặt được non-blocking hoặc bảng `clients` đã đầy thì đóng ngay socket vừa nhận.
 *
 * @param[in] listener  Socket lắng nghe TCP non-blocking.
 */
static void accept_client(int listener) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return;
    int on = 1; /* Gửi ngay frame nhỏ, không chờ gom (Nagle); nếu không mỗi file nhỏ trễ ~40 ms. */
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    if (set_nonblocking(fd) < 0 || /* Đặt socket client mới sang O_NONBLOCK. */
        client_add(fd) < 0) {      /* Cấp 1 slot trống trong mảng clients[30] (trả -1 nếu đầy). */
        close(fd);
    }
}

/**
 * @brief Đọc thêm dữ liệu non-blocking từ socket vào cuối `c->recv_buf`.
 *
 * @param[in,out] c  Kết nối client sẵn sàng đọc (`FD_ISSET` trong `reads`).
 * @return 0 nếu đọc được dữ liệu hoặc tạm `EINTR`/`EAGAIN`; -1 nếu EOF (`n == 0`) hoặc lỗi socket.
 */
static int receive_data(Client *c) {
    /* recv() trả số byte nhận được, có thể ít hơn một frame hoặc chứa nhiều frame. */
    ssize_t n = recv(c->fd, c->recv_buf + c->recv_len, BUFFER_CAP - c->recv_len, 0);
    if (n > 0) {
        c->recv_len += (size_t)n;
        return 0;
    }
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return -1; /* n == 0: client đóng kết nối; còn lại: lỗi thật. */
}

/**
 * @brief Xả dữ liệu đang chờ trong `c->send_buf` và sinh thêm 1 khúc download nếu cần.
 *
 * @param[in,out] c  Kết nối client sẵn sàng ghi (`FD_ISSET` trong `writes`).
 * @return 0 nếu ghi bình thường hoặc chờ lượt writable sau; -1 nếu lỗi socket/transfer cần đóng.
 */
static int send_data(Client *c) {
    if (stream_flush(c) < 0) return -1; /* Xả tiếp byte trong send_buf ra socket (xử lý partial send). */
    /* Đang download và còn đủ chỗ cho một khúc nữa thì đọc tiếp từ đĩa. */
    if (transfer_wants_writable(c) &&                 /* Kiểm client có đang download file không. */
        stream_capacity(c) >= HEADER_SIZE + DATA_MAX) /* Dồn send_buf và kiểm đủ 5B + 64 KiB trống. */
        return transfer_on_writable(c);               /* Đọc thêm 1 khúc 64 KiB (hoặc FILE_END) xếp vào send_buf. */
    return 0;
}

/**
 * @brief Chạy vòng lặp `select()` phục vụ đồng thời tối đa `MAX_CLIENTS` kết nối non-blocking.
 *
 * Mỗi lượt xử lý 1 bước `copy_job` và dispatch frame sẵn trong RAM, dựng `readfds`/`writefds`
 * (timeout 0 khi còn việc nội bộ, ngược lại 200ms để kiểm signal), sau `select()` phục vụ
 * các client đang kết nối trước rồi mới gọi `accept_client()` nhận kết nối mới. Khi dừng sẽ đóng sạch.
 *
 * @param[in] listener  Socket lắng nghe TCP non-blocking đã `bind()` và `listen()`.
 * @return 0 khi dừng gọn bởi SIGINT/SIGTERM; -1 nếu `select()` gặp lỗi khác `EINTR`.
 */
int run_server_loop(int listener) {
    signal(SIGINT, handle_stop);
    signal(SIGTERM, handle_stop);
    signal(SIGPIPE, SIG_IGN); /* Gửi vào socket đã đóng thì chỉ nhận lỗi, không chết cả server. */
    stopped = 0;

    while (!stopped) {
        /* select() sửa hai tập này, nên mỗi lượt phải dựng lại từ đầu. */
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);
        FD_SET(listener, &reads);
        int maxfd = listener;
        int has_work = 0;

        /* 1. Xử lý công việc đang có trong RAM và đăng ký từng client vào tập select(). */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue;
            }

            /* 1a. Nếu client đang chạy COPY lớn, copy thêm 1 bước nhỏ rồi nhường CPU. */
            if (c->copy_job != NULL) {
                if (run_copy(c) < 0) { /* Chạy 1 bước copy 64 KiB; xong thì dọn và xếp RESPONSE. */
                    client_remove(i);  /* Dọn copy/transfer/lock, đóng socket và giải phóng slot. */
                    continue;
                }
            }

            /* 1b. Tách và xử lý các frame TLP đã nhận đủ trong recv_buf. */
            if (dispatch_buffer(c) < 0) { /* Bóc tối đa 16 frame đủ trong recv_buf và chạy lệnh. */
                client_remove(i);         /* Lỗi frame/gửi -> dọn tài nguyên và đóng socket. */
                continue;
            }

            /* 1c. Nếu vẫn còn việc trong RAM (copy chưa xong hoặc còn frame chờ) thì select() không ngủ. */
            if (has_pending_work(c)) { /* Kiểm còn copy_job hoặc frame đủ sẵn trong recv_buf không. */
                has_work = 1;
            }

            /* 1d. Chỉ đăng ký đọc khi recv_buf còn chỗ VÀ send_buf đủ chỗ cho 1 RESPONSE (backpressure). */
            int recv_has_space = (c->recv_len < BUFFER_CAP);
            int send_has_space = (stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX); /* Dồn send_buf và trả số byte trống. */
            if (recv_has_space && send_has_space) {
                FD_SET(c->fd, &reads);
            }

            /* 1e. Chỉ đăng ký ghi khi có dữ liệu chờ gửi hoặc đang download (tránh CPU 100%). */
            int need_send = (c->send_len > 0 || transfer_wants_writable(c)); /* Còn byte gửi hoặc đang download. */
            if (need_send) {
                FD_SET(c->fd, &writes);
            }

            if (c->fd > maxfd) {
                maxfd = c->fd;
            }
        }

        /* 2. Chờ sự kiện: còn việc thì không ngủ, hết việc thì ngủ tối đa 200 ms. */
        struct timeval tv = {0, 200000};
        if (has_work) {
            tv.tv_usec = 0;
        }
        if (select(maxfd + 1, &reads, &writes, NULL, &tv) < 0) {
            if (errno == EINTR) continue;
            perror("select");
            break;
        }

        /* 3. Phục vụ client đang kết nối trước, nhận kết nối mới sau. */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue;
            }

            /* 3a. Ưu tiên xả send_buf (và nạp tiếp khúc download) trước. */
            if (FD_ISSET(c->fd, &writes)) {
                if (send_data(c) < 0) { /* Xả send_buf và đọc thêm khúc download nếu cần. */
                    client_remove(i);   /* Gửi lỗi -> dọn slot và đóng socket. */
                    continue;
                }
            }

            /* 3b. Đọc thêm byte mới từ socket vào cuối recv_buf (sẽ tách frame ở đầu lượt sau). */
            if (FD_ISSET(c->fd, &reads)) {
                if (receive_data(c) < 0) { /* Đọc non-blocking vào cuối c->recv_buf. */
                    client_remove(i);      /* EOF hoặc lỗi socket -> dọn slot và đóng socket. */
                    continue;
                }
            }
        }
        if (FD_ISSET(listener, &reads)) accept_client(listener); /* Nhận kết nối TCP mới và gắn vào bảng clients. */
    }

    for (int i = 0; i < MAX_CLIENTS; ++i) client_remove(i); /* Dọn sạch toàn bộ client trước khi tắt server. */
    if (stopped) {
        return 0;
    }
    return -1;
}
