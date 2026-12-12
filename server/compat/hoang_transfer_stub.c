#include "../transfer/transfer.h"
#include "../net/stream.h"
#include "../utils/audit.h"
#include <stdio.h>

// TODO(Hoang): temporary stub
/* Thay file này bằng transfer/transfer.c thật trong Makefile khi Hoàng bàn giao. */

/* Chưa có transfer: trả lỗi rõ, không tạo READY/DONE hoặc file giả. */
void transfer_on_frame(Client *client, const Frame *frame) {
    (void)frame;
    static const char response[] =
        "{\"ok\":false,\"code\":\"INVALID_STATE\",\"message\":\"Transfer unavailable\"}";
    if (frame_enqueue(client, RESPONSE, response, sizeof(response) - 1) < 0)
        fprintf(stderr, "Transfer stub: response queue full\n");
    if (audit_log(client->user_id, "TRANSFER", 0, "INVALID_STATE", NULL) != RESULT_OK)
        fprintf(stderr, "Audit failed: action=TRANSFER code=INVALID_STATE\n");
}

/* Stub không có download để sinh chunk. */
void transfer_on_writable(Client *client) { (void)client; }

/* Stub không sở hữu FILE/temp/lock. */
void transfer_cleanup(Client *client) { (void)client; }

/* Stub không cần theo dõi socket writable. */
int transfer_wants_writable(const Client *client) { (void)client; return 0; }
