#include "client.h"
#include "../copy/copy.h"
#include "../resources/locks.h"
#include "../transfer/transfer.h"
#include "../utils/audit.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Mảng quản lý tối đa 30 client kết nối đồng thời (slot trống có fd == -1). */
Client clients[MAX_CLIENTS];

/* Đặt toàn bộ 30 slot về trạng thái trống. */
void clients_init(void) {
    memset(clients, 0, sizeof(clients));
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        clients[i].fd = -1;
    }
}

/* Tìm slot trống đầu tiên và gán socket fd mới; trả index (0..29) hoặc -1 nếu đầy. */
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

/* Đóng socket, dọn copy_job + lock và xóa trắng session của slot `index`. */
void client_remove(int index) {
    if (clients[index].copy_job != NULL) {
        if (audit_log(clients[index].user_id, "COPY", clients[index].copy_source_id, "IO_ERROR",
                      "DISCONNECTED") != RESULT_OK)
            fprintf(stderr, "Audit failed: action=COPY code=IO_ERROR\n");
        copy_cleanup(&clients[index]);
    }
    transfer_cleanup(&clients[index]);
    lock_release_client(index);

    if (clients[index].fd >= 0) {
        fprintf(stderr, "Disconnected slot=%d fd=%d\n", index, clients[index].fd);
        close(clients[index].fd);
    }
    memset(&clients[index], 0, sizeof(Client));
    clients[index].fd = -1;
}
