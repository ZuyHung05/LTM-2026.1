#ifndef CLIENT_H
#define CLIENT_H
#include <stddef.h>
#include <stdint.h>
#define MAX_CLIENTS 30
#define BUFFER_CAP 131072u
#define MAX_LOGIN_FAILURES 5
typedef struct Client {
    // Quản lý kết nối
    int fd; //
    // Quản lý Session
    int authenticated;
    int login_failures;
    int64_t user_id, cwd_id, root_id;
    // Quản lý truyền nhận dữ liệu
    uint8_t recv_buf[BUFFER_CAP], send_buf[BUFFER_CAP];
    size_t recv_len, send_len, send_offset;

    // Quản lý file
    struct Transfer *transfer;
    struct CopyJob *copy_job;
    int64_t copy_source_id;
} Client;
extern Client clients[MAX_CLIENTS];
/* Khởi tạo tất cả slot trống; không có đầu vào/đầu ra. */
void clients_init(void);
/* Nhận ownership fd khi thành công; trả index hoặc -1 khi đầy. */
int client_add(int fd);
/* Đóng fd và reset slot index; không có đầu ra. */
void client_remove(int index);
#endif
