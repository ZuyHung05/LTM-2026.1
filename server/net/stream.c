#include "stream.h"
#include "../protocol/frame.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

/**
 * @brief Dồn phần dữ liệu chưa gửi trong c->send_buf về đầu mảng và trả về số byte còn trống.
 *
 * [Caller]:
 * - frame_enqueue() bên dưới gọi để kiểm tra send_buf còn đủ chỗ nhét thêm 1 frame mới không.
 * - dispatch_buffer() và run_server_loop() trong io_multiplexing.c gọi để thực hiện backpressure:
 *   nếu send_buf sắp đầy (không còn đủ chỗ chứa 1 RESPONSE tối đa), server tạm ngừng đọc thêm lệnh mới.
 *
 * @param[in,out] c Client sở hữu mảng send_buf.
 * @return Số byte trống còn lại trong c->send_buf.
 */
size_t stream_capacity(Client *c) {
    /* Nếu trước đó stream_flush() đã gửi được một khúc ở đầu [0 .. send_offset),
     * ta kéo phần chưa gửi [send_offset .. send_len) về sát vị trí 0 để lấy lại khoảng trống ở cuối. */
    if (c->send_offset > 0) {
        size_t remaining = c->send_len - c->send_offset;
        memmove(c->send_buf, c->send_buf + c->send_offset, remaining);
        c->send_len = remaining;
        c->send_offset = 0;
    }
    return BUFFER_CAP - c->send_len;
}

/**
 * @brief Xếp 1 frame TLP hoàn chỉnh (5 byte header + payload) vào cuối hàng đợi gửi c->send_buf.
 *        Lưu ý: hàm này CHỈ copy dữ liệu vào RAM, không gọi send() trực tiếp ra mạng.
 *
 * [Caller]: Hàm respond() trong server/protocol/command.c gọi sau khi tạo xong chuỗi JSON trả lời.
 *           Sau khi frame_enqueue() trả 0, respond() có thể free() chuỗi JSON tạm ngay lập tức
 *           vì nội dung đã được copy sang c->send_buf.
 *
 * @param[in,out] c       Client nhận phản hồi.
 * @param[in]     type    Loại frame TLP (thường là RESPONSE = 2).
 * @param[in]     payload Con trỏ dữ liệu payload cần gửi.
 * @param[in]     len     Số byte của payload.
 * @return 0 nếu xếp vào hàng đợi thành công, -1 nếu header sai hoặc hàng đợi gửi không đủ chỗ.
 */
int frame_enqueue(Client *c, uint8_t type, const void *payload, uint32_t len) {
    /* Bước 1: Kiểm tra loại frame và độ dài payload không vượt ngưỡng tối đa. */
    uint32_t max_len = (type == FILE_DATA) ? DATA_MAX : CONTROL_MAX;
    if (type < REQUEST || type > FILE_END || len > max_len) {
        return -1;
    }

    /* Bước 2: Dồn buffer và kiểm tra phải đủ chỗ cho CẢ header (5 byte) lẫn payload (tránh ghi nửa frame). */
    if (stream_capacity(c) < HEADER_SIZE + len) {
        return -1;
    }

    /* Bước 3: Ghi 5 byte header TLP vào cuối phần đang dùng, rồi copy payload ngay sát sau đó. */
    frame_header(c->send_buf + c->send_len, type, len);
    if (len > 0) {
        memcpy(c->send_buf + c->send_len + HEADER_SIZE, payload, len);
    }
    c->send_len += HEADER_SIZE + len;
    return 0;
}

/**
 * @brief Gửi tiếp dữ liệu đang chờ trong c->send_buf ra socket TCP non-blocking.
 *
 * [Caller]: Hàm run_server_loop() trong server/io/io_multiplexing.c gọi ở Bước 4 khi select()
 *           báo socket c->fd đã sẵn sàng ghi (FD_ISSET(c->fd, &writes)).
 *           Nếu hàm trả về -1 (lỗi socket thật), caller gọi client_remove() để đóng kết nối.
 *
 * @param[in,out] c Client có dữ liệu chờ gửi (c->send_offset < c->send_len).
 * @return 0 nếu gửi hết hoặc tạm dừng do EAGAIN/hết định mức lượt này, -1 nếu lỗi socket thật.
 */
int stream_flush(Client *c) {
    /* Mỗi lượt chỉ gửi tối đa 64 KiB (DATA_MAX) để 1 client không chiếm trọn vòng lặp select(). */
    size_t budget = DATA_MAX;

    while (c->send_offset < c->send_len && budget > 0) {
        /* Tính số byte sẽ gọi send() ở nhịp này (không vượt quá định mức budget còn lại). */
        size_t chunk = c->send_len - c->send_offset;
        if (chunk > budget) {
            chunk = budget;
        }

        /* Gửi bắt đầu từ vị trí chưa gửi `c->send_buf + c->send_offset`. */
        ssize_t sent = send(c->fd, c->send_buf + c->send_offset, chunk, 0);
        if (sent > 0) {
            /* Kernel có thể chỉ nhận 1 phần (partial send) -> chỉ tăng offset đúng bằng `sent`. */
            c->send_offset += (size_t)sent;
            budget -= (size_t)sent;
        } else if (sent < 0 && errno == EINTR) {
            continue; /* Bị tín hiệu hệ thống ngắt ngang -> thử gửi lại ngay. */
        } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            /* Bộ đệm gửi của kernel đang đầy (client đọc chậm) -> trả 0 để chờ lượt select() sau. */
            return 0;
        } else {
            /* Lỗi kết nối thật (client đóng đột ngột, broken pipe...) -> trả -1 báo caller dọn slot. */
            return -1;
        }
    }

    /* Nếu đã gửi sạch toàn bộ dữ liệu trong hàng đợi -> đưa cả hai chỉ số về 0. */
    if (c->send_offset == c->send_len) {
        c->send_offset = 0;
        c->send_len = 0;
    }
    return 0;
}
