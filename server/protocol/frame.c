#include "frame.h"
#include <arpa/inet.h>
#include <string.h>

/**
 * @brief tạo header TLP gồm 1 byte type và 4 byte payload length.
 * Đầu vào: out có ít nhất HEADER_SIZE byte; type/len đã được caller kiểm tra.
 * Đầu ra: không trả giá trị; ghi đúng 5 byte vào out.
 * Dùng htonl và memcpy vì thứ tự byte trên mạng cố định là big-endian,
 * còn C struct có thể có padding nên không dùng để gửi trực tiếp.
 * @param[in] out vùng ghi kết quả do caller cấp.
 * @param[in] type loại frame TLP.
 * @param[in] len số byte hợp lệ trong buffer.
 */
void frame_header(uint8_t out[5], uint8_t type, uint32_t len) {
    /* Bước 1: đổi length từ byte order của máy sang byte order mạng. */
    uint32_t wire_length = htonl(len);

    /* Bước 2: ghi type và bốn byte length vào đúng vị trí trong header. */
    out[0] = type;
    memcpy(out + 1, &wire_length, 4);
}

/**
 * @brief xem frame đầu tiên trong buffer nhận mà không xóa dữ liệu.
 * Đầu vào: buf chứa len byte đã nhận; out/consumed là con trỏ hợp lệ.
 * Đầu ra: FRAME_INCOMPLETE nếu chưa đủ header hoặc payload;
 * FRAME_INVALID nếu type/length sai; FRAME_READY nếu đủ frame.
 * Chỉ khi READY mới ghi out và số byte đã đọc vào consumed.
 * out->payload chỉ mượn vùng buf, không free và không dùng sau khi buf đổi.
 * @param[in] buf buffer chứa byte nhận được.
 * @param[in] len số byte hợp lệ trong buffer.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @param[out] consumed nơi nhận số byte của frame đã hoàn tất.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
FrameParseResult frame_peek(const uint8_t *buf, size_t len, Frame *out, size_t *consumed) {
    *consumed = 0;

    /* Bước 1: TCP có thể mới giao một phần header, cần giữ lại để chờ thêm. */
    if (len < HEADER_SIZE) {
        return FRAME_INCOMPLETE;
    }

    /* Bước 2: đọc length qua memcpy để không phụ thuộc alignment của buf. */
    uint32_t wire_length;
    memcpy(&wire_length, buf + 1, 4);
    uint32_t payload_length = ntohl(wire_length);

    /* Bước 3: từ chối header sai trước khi chờ hoặc cấp chỗ cho payload. */
    if (buf[0] < REQUEST || buf[0] > FILE_END) {
        return FRAME_INVALID;
    }
    uint32_t max_length;
    if (buf[0] == FILE_DATA) {
        max_length = DATA_MAX;
    } else {
        max_length = CONTROL_MAX;
    }
    if (payload_length > max_length) {
        return FRAME_INVALID;
    }

    /* Bước 4: header hợp lệ nhưng payload chưa đủ thì chưa dispatch frame. */
    if (len < HEADER_SIZE + payload_length) {
        return FRAME_INCOMPLETE;
    }

    /* Bước 5: trả view mượn buffer; caller xử lý rồi mới memmove phần dư. */
    out->type = buf[0];
    out->len = payload_length;
    out->payload = buf + HEADER_SIZE;
    *consumed = HEADER_SIZE + payload_length;
    return FRAME_READY;
}
