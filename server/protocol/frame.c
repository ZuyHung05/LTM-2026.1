#include "frame.h"
#include <arpa/inet.h>
#include <string.h>

/**
 * @brief Tạo header TLP dài 5 byte gồm: [1 byte type] + [4 byte payload length dạng big-endian].
 *
 * [Caller]: Hàm frame_enqueue() trong server/net/stream.c gọi mỗi khi cần đóng gói 1 frame RESPONSE
 *           (hoặc FILE_DATA/FILE_END) vào c->send_buf trước khi gửi qua TCP.
 *
 * @param[out] out  Vùng nhớ tối thiểu 5 byte để ghi header (ví dụ c->send_buf + c->send_len).
 * @param[in]  type Loại frame TLP (REQUEST=1, RESPONSE=2, FILE_DATA=3, FILE_END=4).
 * @param[in]  len  Độ dài phần payload tính theo byte (không tính 5 byte header).
 */
void frame_header(uint8_t out[5], uint8_t type, uint32_t len) {
    /* Bước 1: Đổi số 4 byte `len` sang thứ tự byte mạng (big-endian) bằng htonl(). */
    uint32_t net_len = htonl(len);

    /* Bước 2: Byte 0 lưu loại frame; byte 1..4 lưu độ dài payload (dùng memcpy cho an toàn alignment). */
    out[0] = type;
    memcpy(out + 1, &net_len, 4);
}

/**
 * @brief Xem trước frame TLP đầu tiên trong vùng đệm nhận (KHÔNG xóa dữ liệu khỏi buffer).
 *
 * [Caller]:
 * - dispatch_buffer() trong server/io/io_multiplexing.c gọi để tách từng frame hoàn chỉnh ra xử lý.
 *   Nếu trả FRAME_READY, caller truyền `&f` cho command_dispatch(), xử lý xong rồi mới dùng
 *   `*consumed` để memmove xóa frame vừa xử lý khỏi c->recv_buf.
 * - run_server_loop() cũng gọi để kiểm tra xem trong c->recv_buf còn frame nào chưa xử lý hết không.
 *
 * @param[in]  buf      Vùng đệm chứa các byte thô vừa recv() từ TCP (thường là c->recv_buf).
 * @param[in]  len      Số byte hợp lệ đang nằm trong `buf` (c->recv_len).
 * @param[out] out      Biến struct Frame do caller cấp: khi READY sẽ chứa type, len đã giải mã
 *                      và con trỏ out->payload trỏ thẳng vào `buf + 5` (mượn vùng nhớ, không copy).
 * @param[out] consumed Khi READY, ghi tổng kích thước frame = 5 + payload_len để caller trừ khỏi recv_len.
 * @return FRAME_READY (đủ 1 frame), FRAME_INCOMPLETE (chờ recv thêm), FRAME_INVALID (header sai).
 */
FrameParseResult frame_peek(const uint8_t *buf, size_t len, Frame *out, size_t *consumed) {
    *consumed = 0;

    /* Bước 1: Vì TCP là dòng byte có thể bị cắt nhỏ, nếu chưa nhận đủ 5 byte header thì chờ tiếp. */
    if (len < HEADER_SIZE) {
        return FRAME_INCOMPLETE;
    }

    /* Bước 2: Giải mã 5 byte header: byte 0 là type, byte 1..4 đổi từ big-endian về máy bằng ntohl(). */
    uint8_t type = buf[0];
    uint32_t net_len = 0;
    memcpy(&net_len, buf + 1, 4);
    uint32_t payload_len = ntohl(net_len);

    /* Bước 3: Kiểm tra tính hợp lệ của header (type phải là 1..4 và len không vượt mức cho phép).
     * Nếu sai -> trả FRAME_INVALID để caller ngắt kết nối client ngay. */
    if (type < REQUEST || type > FILE_END) {
        return FRAME_INVALID;
    }
    uint32_t max_len = (type == FILE_DATA) ? DATA_MAX : CONTROL_MAX;
    if (payload_len > max_len) {
        return FRAME_INVALID;
    }

    /* Bước 4: Header hợp lệ nhưng tổng byte hiện có vẫn ít hơn (5 + payload_len) -> chờ recv() thêm. */
    if (len < HEADER_SIZE + payload_len) {
        return FRAME_INCOMPLETE;
    }

    /* Bước 5: Đủ 1 frame hoàn chỉnh -> điền type/len vào `out`, cho out->payload trỏ vào vị trí
     * bắt đầu payload (buf + 5) và báo tổng số byte của frame qua `*consumed`. */
    out->type = type;
    out->len = payload_len;
    out->payload = buf + HEADER_SIZE;
    *consumed = HEADER_SIZE + payload_len;
    return FRAME_READY;
}
