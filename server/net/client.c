#include "client.h"
#include "../copy/copy.h"
#include "../protocol/command.h"
#include "../resources/locks.h"
#include "../transfer/transfer.h"
#include "../utils/audit.h"
#include <stdio.h>
#include <string.h>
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
    if (clients[index].copy_job != NULL) {
        if (audit_log(clients[index].user_id, "COPY", clients[index].copy_source_id, "IO_ERROR",
                      "DISCONNECTED") != RESULT_OK)
            fprintf(stderr, "Audit failed: action=COPY code=IO_ERROR\n");
        copy_cleanup(&clients[index]);
    }
    if (clients[index].transfer != NULL) {
        command_audit(&clients[index], "TRANSFER", 0, IO_ERROR); /* Mất kết nối giữa chừng. */
        transfer_cleanup(&clients[index]);
    }
    lock_release_client(index);

    if (clients[index].fd >= 0) {
        fprintf(stderr, "Disconnected slot=%d fd=%d\n", index, clients[index].fd);
        close(clients[index].fd);
    }
    memset(&clients[index], 0, sizeof(Client));
    clients[index].fd = -1;
}
