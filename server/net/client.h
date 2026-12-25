#ifndef CLIENT_H
#define CLIENT_H
#include <stddef.h>
#include <stdint.h>
#define MAX_CLIENTS 30
#define BUFFER_CAP 131072u
#define MAX_LOGIN_FAILURES 5

/* Toàn bộ trạng thái của một kết nối. Server có mảng clients[30], mỗi client chiếm một ô. */
typedef struct Client {
    int fd; /* Socket của client; -1 nghĩa là ô trống. */

    /* Phiên đăng nhập. */
    int authenticated;  /* 1 nếu đã LOGIN. */
    int login_failures; /* Số lần nhập sai liên tiếp trên kết nối này. */
    int64_t user_id;    /* Người đang đăng nhập. */
    int64_t cwd_id;     /* Thư mục đang đứng, đổi bằng lệnh CWD. */
    int64_t root_id;    /* Thư mục gốc của người đó. */

    /* TCP là dòng byte, một lần recv() có thể được nửa frame hoặc nhiều frame,
     * nên phải giữ byte đã nhận tới khi đủ một frame. Chiều gửi cũng tương tự. */
    uint8_t recv_buf[BUFFER_CAP];
    size_t recv_len; /* Số byte đang có trong recv_buf. */
    uint8_t send_buf[BUFFER_CAP];
    size_t send_len;    /* Số byte đã xếp vào send_buf. */
    size_t send_offset; /* Số byte đầu send_buf đã gửi đi rồi. */

    /* Việc chạy lâu, mỗi lượt select() chỉ làm một khúc. NULL nghĩa là không có việc. */
    struct Transfer *transfer; /* Upload hoặc download đang chạy. */
    struct CopyJob *copy_job;  /* COPY đang chạy. */
    int64_t copy_source_id;    /* ID nguồn của COPY, dùng khi ghi audit. */
} Client;
extern Client clients[MAX_CLIENTS];
/* Khởi tạo tất cả slot trống; không có đầu vào/đầu ra. */
void clients_init(void);
/* Nhận ownership fd khi thành công; trả index hoặc -1 khi đầy. */
int client_add(int fd);
/* Đóng fd và reset slot index; không có đầu ra. */
void client_remove(int index);

/* --- Hàng đợi gửi: mọi dữ liệu gửi đi đều xếp vào send_buf, select() báo ghi được thì gửi dần --- */

/* Dồn phần chưa gửi về đầu send_buf; trả số byte còn trống. */
size_t stream_capacity(Client *c);
/* Xếp một frame vào send_buf; trả 0 hoặc -1 nếu thiếu chỗ. */
int frame_enqueue(Client *c, uint8_t type, const void *payload, uint32_t len);
/* Gửi tối đa 64 KiB; trả 0 nếu bình thường hoặc phải chờ, -1 khi socket lỗi thật. */
int stream_flush(Client *c);
#endif
