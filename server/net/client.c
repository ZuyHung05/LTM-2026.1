#include "client.h"
#include "../copy/copy.h"
#include "../resources/locks.h"
#include "../utils/audit.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

Client clients[MAX_CLIENTS];

/**
 * @brief khởi tạo bảng client trước lần accept đầu tiên.
 * Đầu vào/đầu ra: không có; mọi slot có fd=-1, session/buffer rỗng.
 * Chỉ gọi khi chưa có socket đang mở, vì memset không đóng socket cũ.
 */
void clients_init(void) {
    memset(clients, 0, sizeof(clients));
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        clients[i].fd = -1;
    }
}

/**
 * @brief tìm slot trống và nhận ownership socket mới.
 * Đầu vào: fd đã được caller kiểm giới hạn và đặt non-blocking.
 * Đầu ra: index 0..MAX_CLIENTS-1 khi thành công; -1 nếu đủ 30 slot.
 * Khi thất bại caller vẫn sở hữu fd và phải close; hàm không close hộ.
 * @param[in] fd descriptor socket đang mở.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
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
 * @brief đóng socket và xóa session/buffer trước khi tái dùng slot.
 * Đầu vào: index hợp lệ; slot có thể đang trống.
 * Đầu ra: không có; fd=-1, các trường khác bằng 0.
 * Hàm dọn lock/reservation; khi transfer được tích hợp, caller phải dọn
 * FILE và file tạm trước khi reset slot.
 * @param[in] index chỉ số slot trong mảng client.
 */
void client_remove(int index) {
    if (clients[index].copy_job) {
        if (audit_log(clients[index].user_id, "COPY", clients[index].copy_source_id, "IO_ERROR",
                      "DISCONNECTED") != RESULT_OK) {
            fprintf(stderr, "Audit failed for disconnected COPY\n");
        }
        copy_cleanup(&clients[index]);
    }
    lock_release_client(index);
    if (clients[index].fd >= 0) {
        fprintf(stderr, "Disconnected slot=%d fd=%d\n", index, clients[index].fd);
        close(clients[index].fd);
    }
    memset(&clients[index], 0, sizeof(Client));
    clients[index].fd = -1;
}
