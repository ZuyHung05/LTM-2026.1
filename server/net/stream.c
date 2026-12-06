#include "stream.h"
#include "../protocol/frame.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
/**
 * @brief dồn phần queue chưa gửi về đầu và tính chỗ trống có thể enqueue.
 * Đầu vào: c hợp lệ, 0 <= send_offset <= send_len <= BUFFER_CAP.
 * Đầu ra: số byte trống; có thay đổi buffer, send_len và send_offset.
 * Không gửi dữ liệu. Hàm có tác dụng phụ dù tên là truy vấn capacity.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
size_t stream_capacity(Client *c) {
    if (c->send_offset) {
        /* [0,offset) đã gửi; giữ [offset,len). Dùng memmove vì hai vùng chồng lấn.
         */
        memmove(c->send_buf, c->send_buf + c->send_offset, c->send_len - c->send_offset);
        c->send_len -= c->send_offset;
        c->send_offset = 0;
    }
    return BUFFER_CAP - c->send_len;
}
/**
 * @brief xếp một frame đầy đủ vào queue để loop gửi khi socket writable.
 * Đầu vào: c hợp lệ; payload có ít nhất len byte (có thể NULL nếu len=0).
 * Đầu ra: 0 thành công; -1 nếu type/length sai hoặc queue không đủ chỗ.
 * Copy payload nên caller được giải phóng dữ liệu sau lời gọi. Không send trực
 * tiếp. Kiểm đủ chỗ header+payload trước khi ghi, tránh enqueue nửa frame.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @param[in] type loại frame TLP.
 * @param[in] payload dữ liệu frame thuộc caller.
 * @param[in] len số byte hợp lệ trong buffer.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int frame_enqueue(Client *c, uint8_t type, const void *payload, uint32_t len) {
    if (type < REQUEST || type > FILE_END || len > (type == FILE_DATA ? DATA_MAX : CONTROL_MAX)) {
        return -1;
    }
    if (stream_capacity(c) < HEADER_SIZE + len) {
        return -1;
    }
    frame_header(c->send_buf + c->send_len, type, len);
    if (len) {
        memcpy(c->send_buf + c->send_len + HEADER_SIZE, payload, len);
    }
    c->send_len += HEADER_SIZE + len;
    return 0;
}
/**
 * @brief gửi tiếp phần queue chưa gửi, tối đa DATA_MAX byte mỗi lời gọi.
 * Đầu vào: c có socket non-blocking, SIGPIPE đã được loop bỏ qua.
 * Đầu ra: 0 khi queue hết hoặc cần đợi writable/budget lượt sau; -1 khi lỗi
 * thật. 0 không có nghĩa đã gửi hết: caller phải kiểm send_offset < send_len.
 * Chỉ tăng offset theo số byte send thực sự nhận, không theo số byte yêu cầu
 * gửi.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int stream_flush(Client *c) {
    /* Budget giúp một client có queue dài không chiếm toàn bộ event loop. */
    size_t budget = DATA_MAX;
    while (c->send_offset < c->send_len && budget) {
        size_t nbytes = c->send_len - c->send_offset;
        if (nbytes > budget) {
            nbytes = budget;
        }
        ssize_t n = send(c->fd, c->send_buf + c->send_offset, nbytes, 0);
        if (n > 0) {
            c->send_offset += (size_t)n;
            budget -= (size_t)n;
        }
        /* EINTR chưa gửi được byte nào; EAGAIN là hết chỗ trong kernel, không phải
           disconnect. */
        else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        } else {
            return -1;
        }
    }
    /* Chỉ xóa queue khi mọi byte đã được kernel nhận; không khẳng định peer đã
     * đọc. */
    if (c->send_offset == c->send_len) {
        c->send_offset = c->send_len = 0;
    }
    return 0;
}
