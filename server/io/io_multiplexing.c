#include "io_multiplexing.h"
#include "../copy/copy.h"
#include "../net/client.h"
#include "../net/stream.h"
#include "../protocol/command.h"
#include "../resources/resource.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

/* Cờ báo dừng vòng lặp chính. Dùng sig_atomic_t để signal handler ghi an toàn. */
static volatile sig_atomic_t stopped = 0;

/**
 * @brief Hàm xử lý tín hiệu SIGINT (Ctrl+C) và SIGTERM.
 *
 * [Caller]: Hệ điều hành tự gọi khi người dùng nhấn Ctrl+C hoặc gửi lệnh kill/SIGTERM.
 *           Chỉ đặt cờ `stopped = 1` để vòng lặp `while (!stopped)` thoát ra dọn dẹp sạch sẽ.
 */
static void stop_loop(int sig) {
    (void)sig;
    stopped = 1;
}

/**
 * @brief Bật chế độ non-blocking (O_NONBLOCK) cho socket `fd` mà vẫn giữ nguyên các cờ cũ.
 *
 * [Caller]:
 * - main() trong server/main.c gọi cho socket lắng nghe (`listener`).
 * - run_server_loop() bên dưới gọi cho từng socket client mới vừa accept().
 *   Nhờ non-blocking, các hàm accept()/recv()/send() không bao giờ làm treo toàn bộ server.
 *
 * @return 0 nếu thành công, -1 nếu fcntl lỗi.
 */
int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/**
 * @brief Tách và xử lý lần lượt các frame TLP đã nhận đủ trong `c->recv_buf` (tối đa 16 frame/lượt).
 *
 * [Caller]: Hàm run_server_loop() bên dưới gọi ở đầu mỗi vòng lặp `while` (trước khi gọi select())
 *           để xử lý toàn bộ dữ liệu mà lần recv() trước đã nạp vào `c->recv_buf`.
 *           Nếu hàm trả về -1 (frame sai header hoặc client gửi sai chiều), caller gọi client_remove().
 *
 * @param[in,out] c Client cần xử lý bộ đệm nhận.
 * @return 0 nếu bình thường, -1 nếu phải đóng kết nối client.
 */
static int dispatch_buffer(Client *c) {
    /* Chỉ xử lý tối đa 16 frame mỗi lượt để 1 client gửi nhiều không làm chờ 29 client khác.
     * Đồng thời kiểm tra `stream_capacity(c)` còn đủ chứa ít nhất 1 RESPONSE tối đa (tránh mất gói trả lời). */
    for (int i = 0; i < 16 && stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX; ++i) {
        /* (Ngày 4) Nếu client đang có lệnh COPY chạy dở thì tạm dừng đọc lệnh kế tiếp. */
        if (c->copy_job) {
            break;
        }

        Frame f;
        size_t consumed = 0;

        /* Bước 1: Gọi frame_peek() xem trước frame đầu tiên ở đầu c->recv_buf (chưa xóa buffer).
         * - FRAME_READY     : đã đủ 1 frame -> điền f.type, f.len, f.payload (trỏ vào recv_buf+5), consumed.
         * - FRAME_INCOMPLETE: chưa đủ byte (TCP cắt nhỏ gói) -> thoát vòng lặp chờ lần recv() sau.
         * - FRAME_INVALID   : sai type hoặc len quá lớn -> trả -1 báo run_server_loop đóng socket. */
        FrameParseResult result = frame_peek(c->recv_buf, c->recv_len, &f, &consumed);
        if (result == FRAME_INVALID) {
            return -1;
        }
        if (result == FRAME_INCOMPLETE) {
            break;
        }

        /* Bước 2: Giao `&f` cho command_dispatch() xử lý JSON, gọi auth/resource và xếp RESPONSE vào send_buf.
         * Bắt buộc chạy xong bước này TRƯỚC khi memmove vì f.payload đang trỏ thẳng vào c->recv_buf! */
        if (command_dispatch(c, &f) < 0) {
            return -1;
        }

        /* Bước 3: Trừ đi số byte của frame vừa xử lý (`consumed`) và dùng memmove kéo phần dữ liệu
         * còn dư (ví dụ đầu của frame thứ 2 dính liền) về sát đầu mảng c->recv_buf. */
        c->recv_len -= consumed;
        memmove(c->recv_buf, c->recv_buf + consumed, c->recv_len);

        /* (Ngày 4) Nếu lệnh vừa xử lý là COPY khởi tạo copy_job thì dừng đọc thêm lệnh mới của client này. */
        if (c->copy_job) {
            break;
        }
    }
    return 0;
}

/**
 * @brief Vòng lặp sự kiện (event loop) dùng select() phục vụ tối đa 30 client đồng thời trong 1 thread.
 *
 * [Caller]: Hàm main() trong server/main.c gọi sau khi mở socket lắng nghe, khởi tạo 30 slot client
 *           và mở SQLite thành công. Khi hàm này trả về, main() đóng socket lắng nghe và đóng DB.
 *
 * @param[in] listener Socket lắng nghe (đã bind/listen và đặt non-blocking).
 * @return 0 nếu dừng bình thường do SIGINT/SIGTERM, -1 nếu select() hoặc storage lỗi nghiêm trọng.
 */
int run_server_loop(int listener) {
    /* Bước 1: Đăng ký bắt Ctrl+C/SIGTERM để thoát vòng lặp an toàn.
     * Bỏ qua SIGPIPE để khi gửi vào socket đã đóng, send() trả -1 thay vì làm crash cả tiến trình server. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_loop;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    stopped = 0;
    int status = 0;

    while (!stopped) {
        /* Bước 2: Mỗi vòng lặp phải dựng lại tập `reads` và `writes` từ đầu vì select() ghi đè chúng. */
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);
        FD_SET(listener, &reads);
        int maxfd = listener;
        int pending = 0; /* = 1 nếu vẫn còn frame hoặc copy_job trong RAM -> không ngủ chờ ở select(). */

        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue; /* Bỏ qua slot trống. */
            }

            /* (Ngày 4) Nếu client đang copy file lớn theo từng chặng -> chạy tiếp 1 chặng nhỏ. */
            if (c->copy_job) {
                int done = 0;
                int64_t created_id = 0;
                Result result = copy_step(c, &done, &created_id);
                if (result != RESULT_OK || done) {
                    copy_cleanup(c);
                    if (command_copy_finished(c, result, created_id) < 0) {
                        client_remove(i);
                        continue;
                    }
                } else {
                    pending = 1;
                }
            }

            /* Xử lý các frame đã nằm sẵn trong c->recv_buf trước khi chờ dữ liệu mạng mới. */
            if (dispatch_buffer(c) < 0) {
                client_remove(i);
                continue;
            }
            if (resource_has_fatal_storage_error()) {
                status = -1;
                stopped = 1;
                break;
            }

            /* Backpressure: chỉ theo dõi đọc (reads) khi send_buf còn đủ chỗ cho câu trả lời
             * và recv_buf chưa đầy (chống client gửi ngập RAM). */
            if (stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX) {
                Frame f;
                size_t n;
                if (frame_peek(c->recv_buf, c->recv_len, &f, &n) != FRAME_INCOMPLETE) {
                    /* Vẫn còn frame hoàn chỉnh chưa kịp xử lý (vì vượt 16 frame/lượt) -> chạy tiếp ngay. */
                    pending = 1;
                }
                if (c->recv_len < BUFFER_CAP) {
                    FD_SET(c->fd, &reads);
                }
            }

            /* Chỉ đưa socket vào tập `writes` khi thực sự có dữ liệu chờ gửi trong c->send_buf. */
            if (c->send_len > c->send_offset) {
                FD_SET(c->fd, &writes);
            }
            if (c->fd > maxfd) {
                maxfd = c->fd;
            }
        }

        if (stopped) {
            break;
        }

        /* Gọi select() chờ socket sẵn sàng:
         * - Nếu pending == 1 (còn việc trong RAM): timeout = 0 để không ngủ.
         * - Nếu rảnh: ngủ tối đa 200ms rồi quay lại kiểm tra cờ `stopped`. */
        struct timeval timeout = {0, pending ? 0 : 200000};
        int ready = select(maxfd + 1, &reads, &writes, NULL, &timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue; /* Bị tín hiệu đánh thức -> quay lên kiểm tra `while (!stopped)`. */
            }
            status = -1;
            break;
        }

        /* Bước 3: Nếu socket lắng nghe có kết nối mới -> gọi accept() nhận tối đa 30 kết nối/lượt. */
        if (FD_ISSET(listener, &reads)) {
            for (int n = 0; n < MAX_CLIENTS; ++n) {
                int fd = accept(listener, NULL, NULL);
                if (fd < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break; /* EAGAIN/EWOULDBLOCK: đã lấy hết kết nối đang chờ trong hàng đợi kernel. */
                }
                /* Kiểm tra giới hạn FD_SETSIZE, bật non-blocking và xếp vào 1 slot trống. */
                if (fd >= FD_SETSIZE || set_nonblocking(fd) < 0 || client_add(fd) < 0) {
                    close(fd); /* Đầy 30 slot hoặc không hợp lệ -> đóng từ chối ngay. */
                }
            }
        }

        /* Bước 4: Duyệt các client đang mở để gửi dữ liệu (writes) và nhận thêm byte (reads). */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue;
            }

            /* Nếu socket sẵn sàng ghi -> đẩy tiếp dữ liệu trong c->send_buf ra mạng. */
            if (FD_ISSET(c->fd, &writes) && stream_flush(c) < 0) {
                client_remove(i);
                continue;
            }

            /* Nếu socket có dữ liệu đến -> gọi recv() nối thêm vào cuối c->recv_buf (chưa xử lý ngay,
             * đầu vòng lặp kế tiếp dispatch_buffer() sẽ tách frame và xử lý). */
            if (FD_ISSET(c->fd, &reads)) {
                size_t capacity = BUFFER_CAP - c->recv_len;
                if (capacity > DATA_MAX) {
                    capacity = DATA_MAX;
                }
                ssize_t n = recv(c->fd, c->recv_buf + c->recv_len, capacity, 0);
                if (n > 0) {
                    c->recv_len += (size_t)n;
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    /* n == 0 là client chủ động đóng kết nối (EOF); lỗi thật cũng gọi client_remove(). */
                    client_remove(i);
                }
            }
        }
    }

    /* Bước 5: Khi thoát server, đóng sạch tất cả socket client và dọn session/lock. */
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        client_remove(i);
    }
    return status;
}
