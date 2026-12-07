#include "client.h"
#include "../copy/copy.h"
#include "../resources/locks.h"
#include "../utils/audit.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/*
 * Bảng quản lý tối đa MAX_CLIENTS (30) kết nối TCP đồng thời.
 * Mỗi phần tử `clients[i]` lưu toàn bộ trạng thái của 1 kết nối:
 *   - fd: file descriptor của socket (-1 nghĩa là slot đang trống).
 *   - authenticated, user_id, cwd_id, root_id: trạng thái phiên đăng nhập gắn với socket đó.
 *   - recv_buf / send_buf: vùng đệm nhận và hàng đợi gửi riêng của từng client.
 */
Client clients[MAX_CLIENTS];

/**
 * @brief Đưa toàn bộ 30 slot trong mảng `clients` về trạng thái trống trước khi server nhận kết nối.
 *
 * [Caller]: Hàm main() trong server/main.c gọi 1 lần lúc khởi động (trước khi vào run_server_loop).
 */
void clients_init(void) {
    /* Xóa toàn bộ trường về 0 (authenticated=0, recv_len=0, send_len=0...). */
    memset(clients, 0, sizeof(clients));
    /* Đánh dấu từng slot là trống bằng fd = -1 (vì fd = 0 là stdin hợp lệ, không dùng làm mốc trống). */
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        clients[i].fd = -1;
    }
}

/**
 * @brief Tìm một slot trống trong mảng `clients` để gắn kết nối TCP mới vừa accept().
 *
 * [Caller]: Hàm run_server_loop() trong server/io/io_multiplexing.c gọi sau khi accept() thành công
 *           và đã bật non-blocking cho socket `fd`.
 *           Nếu hàm trả về -1 (đã đủ 30 client), caller sẽ gọi close(fd) để từ chối kết nối thứ 31.
 *
 * @param[in] fd File descriptor của socket client mới.
 * @return Chỉ số slot (0..29) nếu thêm thành công, hoặc -1 nếu hết chỗ.
 */
int client_add(int fd) {
    /* Quét toàn bộ 30 slot để tìm ô đầu tiên còn trống (fd == -1). */
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i].fd == -1) {
            /* Xóa sạch ô nhớ và lưu socket fd mới vào slot này. */
            memset(&clients[i], 0, sizeof(Client));
            clients[i].fd = fd;
            fprintf(stderr, "Connected slot=%d fd=%d\n", i, fd);
            return i;
        }
    }
    /* Duyệt hết cả 30 ô mà không có ô trống -> trả -1 báo đầy. */
    return -1;
}

/**
 * @brief Đóng socket, dọn tài nguyên và xóa trắng session của client tại vị trí `index`.
 *
 * [Caller]: Hàm run_server_loop() trong server/io/io_multiplexing.c gọi khi:
 *           - Client tự ngắt kết nối (recv trả 0) hoặc lỗi socket (send/recv lỗi).
 *           - Client gửi frame sai giao thức (dispatch_buffer trả -1).
 *           - Server sắp tắt (Bước 5 đóng sạch toàn bộ 30 slot).
 *
 * @param[in] index Chỉ số slot trong mảng `clients` (0..29).
 */
void client_remove(int index) {
    /* Bước 1: Dọn tiến trình COPY dở dang (nếu có) và nhả mọi khóa tài nguyên của client này (Ngày 3-4). */
    if (clients[index].copy_job) {
        if (audit_log(clients[index].user_id, "COPY", clients[index].copy_source_id, "IO_ERROR",
                      "DISCONNECTED") != RESULT_OK) {
            fprintf(stderr, "Audit failed for disconnected COPY\n");
        }
        copy_cleanup(&clients[index]);
    }
    lock_release_client(index);

    /* Bước 2: Đóng socket trước khi xóa bộ nhớ (nếu memset trước sẽ mất giá trị fd và không close được). */
    if (clients[index].fd >= 0) {
        fprintf(stderr, "Disconnected slot=%d fd=%d\n", index, clients[index].fd);
        close(clients[index].fd);
    }

    /* Bước 3: Xóa sạch toàn bộ thông tin phiên (authenticated, user_id, cwd_id, buffer...)
     * rồi đặt fd = -1 để người dùng sau tái sử dụng slot này hoàn toàn sạch sẽ. */
    memset(&clients[index], 0, sizeof(Client));
    clients[index].fd = -1;
}
