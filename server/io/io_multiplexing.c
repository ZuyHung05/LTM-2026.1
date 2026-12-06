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
static volatile sig_atomic_t stopped;
/**
 * @brief yêu cầu loop dừng khi SIGINT/SIGTERM đến.
 * Đầu vào: sig là mã signal (không cần phân biệt ở ngày 1).
 * Đầu ra: không trả giá trị; chỉ đặt cờ sig_atomic_t, không printf/close trong
 * handler.
 * @param[in] sig mã signal nhận được.
 */
static void stop_loop(int sig) {
    (void)sig;
    stopped = 1;
}
/**
 * @brief bật O_NONBLOCK mà vẫn giữ các flag hiện có của descriptor.
 * Đầu vào: fd đang mở và thuộc caller.
 * Đầu ra: 0 thành công, -1 nếu F_GETFL/F_SETFL lỗi; errno do fcntl đặt.
 * Không nhận ownership và không tự close khi lỗi.
 * @param[in] fd descriptor socket đang mở.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0) {
        return -1;
    }

    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
/**
 * @brief lấy các frame đầy đủ từ recv buffer, dispatch và giữ phần dư.
 * Đầu vào: c có recv_len byte hợp lệ; response queue có thể đang có dữ liệu.
 * Đầu ra: 0 nếu hết budget/thiếu frame/thiếu chỗ queue; -1 nếu
 * protocol/dispatch lỗi. Tối đa 16 frame/lượt, chỉ dispatch khi đủ chỗ cho
 * response control tối đa. Không tiêu thụ frame nếu phải chờ queue: tránh làm
 * mất request hoặc response.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
static int dispatch_buffer(Client *c) {
    for (int i = 0; i < 16 && stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX; ++i) {
        if (c->copy_job) {
            break;
        }
        Frame f;
        size_t consumed;
        // nhận dữ liệu đang có trong buffer và kiểm tra xem có đủ một bản tin TLP
        // hoàn chỉnh hay chưa.
        FrameParseResult result = frame_peek(c->recv_buf, c->recv_len, &f, &consumed);
        if (result == FRAME_INVALID) {
            return -1;
        }
        if (result == FRAME_INCOMPLETE) {
            break;
        }
        /* Dispatch xong mới dịch buffer vì f.payload đang trỏ vào vùng này. */
        if (command_dispatch(c, &f) < 0) {
            return -1;
        }
        c->recv_len -= consumed;
        memmove(c->recv_buf, c->recv_buf + consumed, c->recv_len);
        if (c->copy_job) {
            break;
        }
    }
    return 0;
}
/**
 * @brief phục vụ nhiều socket bằng select trong một thread/event loop.
 * Đầu vào: listener non-blocking, fd < FD_SETSIZE; bảng client đã init.
 * Đầu ra: 0 khi nhận yêu cầu dừng, -1 nếu select lỗi không phải EINTR.
 * Loop sở hữu/đóng các client đã accept; listener vẫn do main đóng.
 * SQLite và COPY theo từng lượt đã tích hợp. Socket non-blocking
 * không tự làm disk I/O non-blocking.
 * @param[in] listener socket lắng nghe đã bật non-blocking.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int run_server_loop(int listener) {
    /* Bước 1: signal chỉ đặt cờ; bỏ SIGPIPE để send lỗi trả errno thay vì giết
    process. chỉ chạy một lần khi server khởi động */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_loop;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE,
           SIG_IGN); // server có 30 client đang hoạt động. Một client đột ngột
                     // đóng kết nối trong lúc server đang gửi response.
    stopped = 0;
    int status = 0;

    while (!stopped) {
        /* Bước 2: dựng lại fd_set mỗi vòng vì select sửa chúng thành tập fd sẵn
         * sàng. */
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);
        FD_SET(listener, &reads);
        int maxfd = listener, pending = 0;

        /* Xử lý buffer trước select: không chờ packet mới cho frame đã đủ. */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue;
            }

            if (c->copy_job) {
                int done = 0;
                int64_t created_id = 0;
                Result result = copy_step(c, &done, &created_id);
                if (result != RESULT_OK || done) {
                    /* Kết quả cuối đã biết: dọn lock/temp trước khi xếp một
                     * RESPONSE. Nếu queue lỗi, client_remove không ghi thêm
                     * một audit COPY ngắt kết nối sai với kết quả đã commit. */
                    copy_cleanup(c);
                    if (command_copy_finished(c, result, created_id) < 0) {
                        client_remove(i);
                        continue;
                    }
                } else {
                    pending = 1;
                }
            }

            if (dispatch_buffer(c) < 0) {
                client_remove(i);
                continue;
            }
            if (resource_has_fatal_storage_error()) {
                status = -1;
                stopped = 1;
                break;
            }
            /* Backpressure: queue chưa có chỗ trả lời thì không nhận thêm request. */
            if (stream_capacity(c) >= HEADER_SIZE + CONTROL_MAX) {
                Frame f;
                size_t n;
                if (frame_peek(c->recv_buf, c->recv_len, &f, &n) != FRAME_INCOMPLETE) {
                    pending = 1;
                }
                if (c->recv_len < BUFFER_CAP) {
                    FD_SET(c->fd, &reads);
                }
            }
            /* Không theo dõi writable khi queue rỗng: socket thường writable liên
             * tục. */
            if (c->send_len > c->send_offset) {
                FD_SET(c->fd, &writes);
            }
            if (c->fd > maxfd) {
                maxfd = c->fd;
            }
        }
        /* Còn frame trong RAM thì timeout=0; nếu không, chờ tối đa 200ms để kiểm cờ
         * dừng. */
        if (stopped) {
            break;
        }
        struct timeval timeout = {0, pending ? 0 : 200000};
        int ready = select(maxfd + 1, &reads, &writes, NULL, &timeout);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            status = -1;
            break;
        }
        /* Bước 3: accept chỉ sau khi listener ready; kiểm fd trước fcntl/FD_SET. */
        if (FD_ISSET(listener, &reads)) {
            /* Giới hạn accept mỗi lượt để không bỏ đói client đang hoạt động. */
            for (int n = 0; n < MAX_CLIENTS; ++n) {
                int fd = accept(listener, NULL, NULL);
                if (fd < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (fd >= FD_SETSIZE || set_nonblocking(fd) < 0 || client_add(fd) < 0) {
                    close(fd);
                }
            }
        }
        /* Bước 4: flush queue rồi recv vào phần trống, chưa dispatch ngay tại đây.
         */
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            Client *c = &clients[i];
            if (c->fd < 0) {
                continue;
            }
            if (FD_ISSET(c->fd, &writes) && stream_flush(c) < 0) {
                client_remove(i);
                continue;
            }
            if (FD_ISSET(c->fd, &reads)) {
                size_t capacity = BUFFER_CAP - c->recv_len;
                if (capacity > DATA_MAX) {
                    capacity = DATA_MAX;
                }
                ssize_t n = recv(c->fd, c->recv_buf + c->recv_len, capacity, 0);
                /* recv=0 là EOF; EINTR/EAGAIN giữ slot để thử ở lượt kế tiếp. */
                if (n > 0) {
                    c->recv_len += (size_t)n;
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    client_remove(i);
                }
            }
        }
    }
    /* Bước 5: đóng cả slot đang hoạt động khi dừng hoặc select lỗi. */
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        client_remove(i);
    }
    return status;
}
