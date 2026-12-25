#include "frame.h"
#include <arpa/inet.h>
#include <string.h>

/**
 * @brief Mã hóa 5 byte header TLP: 1 byte `type` + 4 byte `len` big-endian (`htonl`).
 *
 * @param[out] out   Mảng 5 byte nhận header wire (thuộc caller).
 * @param[in]  type  Loại frame (`1..4`).
 * @param[in]  len   Độ dài payload tính theo byte (không gồm 5 byte header).
 */
void frame_header(uint8_t out[5], uint8_t type, uint32_t len) {
    uint32_t net_len = htonl(len);
    out[0] = type;
    memcpy(out + 1, &net_len, 4);
}

/**
 * @brief Xem trước frame TLP đầu tiên trong bộ đệm nhận mà không làm thay đổi bộ đệm.
 *
 * Khi trả `FRAME_READY`, `out->payload` trỏ trực tiếp vào `buf + HEADER_SIZE` (mượn vùng nhớ
 * đến khi caller dịch/ghi đè `buf`).
 *
 * @param[in]  buf       Bộ đệm chứa các byte đã nhận từ TCP stream.
 * @param[in]  len       Số byte hợp lệ hiện có trong `buf`.
 * @param[out] out       Struct nhận `type`, `len`, `payload` khi đủ 1 frame (thuộc caller).
 * @param[out] consumed  Nhận tổng số byte của frame (`HEADER_SIZE + payload_len`) khi `FRAME_READY`,
 *                       bằng 0 trong các trường hợp còn lại.
 * @return FRAME_READY khi đủ frame; FRAME_INCOMPLETE khi chưa đủ byte; FRAME_INVALID khi header sai.
 */
FrameParseResult frame_peek(const uint8_t *buf, size_t len, Frame *out, size_t *consumed) {
    *consumed = 0;
    if (len < HEADER_SIZE) {
        return FRAME_INCOMPLETE;
    }

    uint8_t type = buf[0];
    uint32_t net_len = 0;
    memcpy(&net_len, buf + 1, 4);
    uint32_t payload_len = ntohl(net_len);

    if (type < REQUEST || type > FILE_END) {
        return FRAME_INVALID;
    }
    uint32_t max_len = CONTROL_MAX;
    if (type == FILE_DATA) {
        max_len = DATA_MAX;
    }
    if (payload_len > max_len) {
        return FRAME_INVALID;
    }
    if (len < HEADER_SIZE + payload_len) {
        return FRAME_INCOMPLETE;
    }

    out->type = type;
    out->len = payload_len;
    out->payload = buf + HEADER_SIZE;
    *consumed = HEADER_SIZE + payload_len;
    return FRAME_READY;
}
