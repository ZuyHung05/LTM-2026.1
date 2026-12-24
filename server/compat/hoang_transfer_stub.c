#include "../transfer/transfer.h"
#include "../net/stream.h"
#include "../utils/audit.h"
#include <stdio.h>

// TODO(Hoang): temporary stub
/* Thay file này bằng transfer/transfer.c thật trong Makefile khi Hoàng bàn giao. */

/**
 * @brief Stub tạm cho phần transfer của Hoàng: trả lỗi `INVALID_STATE` và ghi audit.
 *
 * @param[in,out] client  Kết nối client gửi frame transfer.
 * @param[in]     frame   Frame TLP mượn từ buffer nhận (không dùng trong stub).
 */
void transfer_on_frame(Client *client, const Frame *frame) {
    (void)frame;
    static const char response[] =
        "{\"ok\":false,\"code\":\"INVALID_STATE\",\"message\":\"Transfer unavailable\"}";
    if (frame_enqueue(client, RESPONSE, response, sizeof(response) - 1) < 0)
        fprintf(stderr, "Transfer stub: response queue full\n");
    if (audit_log(client->user_id, "TRANSFER", 0, "INVALID_STATE", NULL) != RESULT_OK)
        fprintf(stderr, "Audit failed: action=TRANSFER code=INVALID_STATE\n");
}

/**
 * @brief Stub tạm cho sự kiện socket writable khi download (không làm gì).
 *
 * @param[in,out] client  Kết nối client.
 */
void transfer_on_writable(Client *client) { (void)client; }

/**
 * @brief Stub tạm dọn tài nguyên transfer khi LOGOUT hoặc ngắt kết nối (không làm gì).
 *
 * @param[in,out] client  Kết nối client.
 */
void transfer_cleanup(Client *client) { (void)client; }

/**
 * @brief Stub tạm cho biết có cần theo dõi sự kiện writable trên socket không.
 *
 * @param[in] client  Kết nối client.
 * @return Luôn trả 0 trong stub.
 */
int transfer_wants_writable(const Client *client) { (void)client; return 0; }
