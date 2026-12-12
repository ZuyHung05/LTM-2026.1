#include "frame.h"
#include <arpa/inet.h>
#include <string.h>

/* Đóng gói 5 byte header TLP: [1 byte type][4 byte len dạng big-endian]. */
void frame_header(uint8_t out[5], uint8_t type, uint32_t len) {
    uint32_t net_len = htonl(len);
    out[0] = type;
    memcpy(out + 1, &net_len, 4);
}

/*
 * Xem trước frame đầu tiên trong buffer nhận (KHÔNG xóa dữ liệu khỏi buf).
 * - FRAME_INCOMPLETE: TCP chưa giao đủ 5 byte header hoặc chưa đủ payload.
 * - FRAME_INVALID   : type sai (ngoài 1..4) hoặc độ dài vượt ngưỡng cho phép.
 * - FRAME_READY     : đủ 1 frame -> ghi type/len/payload (trỏ buf + 5) vào `out`, tổng byte vào `consumed`.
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
    uint32_t max_len = (type == FILE_DATA) ? DATA_MAX : CONTROL_MAX;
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
