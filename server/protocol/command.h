#ifndef COMMAND_H
#define COMMAND_H

#include "../net/client.h"
#include "frame.h"
#include "types.h"
#include <cjson/cJSON.h>

/**
 * @brief Đóng gói và xếp frame JSON RESPONSE chuẩn vào hàng đợi gửi của client.
 *
 * Hàm tiếp nhận quyền sở hữu con trỏ `data` (sẽ gắn vào JSON phản hồi hoặc tự `cJSON_Delete`
 * khi lỗi). Nếu phản hồi thành công vượt quá `CONTROL_MAX`, tự động gửi lỗi `TOO_LARGE`.
 *
 * @param[in,out] c     Kết nối client nhận phản hồi.
 * @param[in]     r     Mã kết quả xử lý (`RESULT_OK` hoặc mã lỗi).
 * @param[in]     data  Object JSON dữ liệu trả về (có thể NULL; hàm tiếp nhận ownership).
 * @return 0 nếu xếp frame thành công; -1 nếu hết bộ nhớ hoặc hàng đợi gửi đầy.
 */
int command_respond(Client *c, Result r, cJSON *data);

/**
 * @brief Điều phối một frame TLP đã nhận đủ từ client.
 *
 * `f->payload` chỉ được mượn trong thời gian lời gọi; không giữ lại con trỏ sau khi hàm thoát.
 *
 * @param[in,out] c  Kết nối client gửi frame.
 * @param[in]     f  Frame TLP hợp lệ đã parse từ `recv_buf`.
 * @return 0 nếu xử lý xong và giữ kết nối; -1 nếu sai chiều giao thức hoặc lỗi hàng đợi phải đóng socket.
 */
int command_dispatch(Client *c, const Frame *f);

/**
 * @brief Ghi nhật ký audit và gửi RESPONSE cuối cùng khi một `CopyJob` hoàn tất hoặc lỗi.
 *
 * @param[in,out] c           Kết nối client sở hữu lệnh COPY.
 * @param[in]     result      Mã kết quả cuối cùng của job COPY.
 * @param[in]     created_id  ID tài nguyên mới tạo (hợp lệ khi `result == RESULT_OK`).
 * @return 0 nếu xếp RESPONSE thành công; -1 nếu lỗi bộ nhớ hoặc hàng đợi gửi đầy.
 */
int command_copy_finished(Client *c, Result result, int64_t created_id);

/* Dùng cho thao tác kết thúc sau nhiều lượt select(): ghi audit / ghi audit và trả RESPONSE. */
void command_audit(Client *c, const char *action, int64_t resource_id, Result result);
int command_transfer_finished(Client *c, const char *action, Result result, int64_t id);

#endif
