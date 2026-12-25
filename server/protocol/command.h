#ifndef COMMAND_H
#define COMMAND_H

#include "../net/client.h"
#include "frame.h"
#include "types.h"
#include <cjson/cJSON.h>

/* --- Đọc tham số trong "args" của lệnh --- */

/* Đọc số nguyên dương (thường là ID); trả 1 nếu hợp lệ, 0 nếu thiếu hoặc sai. */
int json_id(const cJSON *args, const char *key, int64_t *out);
/* Giống json_id nhưng nếu client không gửi thì dùng fallback. */
int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out);
/* Đọc chuỗi; trả NULL nếu thiếu hoặc không phải chuỗi. */
const char *json_text(const cJSON *args, const char *key);
/* Đọc cặp phân trang limit (1..max_limit) và after_id (>= 0). */
int page_args(const cJSON *args, int max_limit, int *limit, int64_t *after_id);
/* Ghi next_after_id vào kết quả; next = 0 nghĩa là hết trang, ghi null. */
void add_next_cursor(cJSON *data, int64_t next);

/* --- Xử lý lệnh, trả lời và ghi nhật ký --- */

/* Xử lý một frame đã nhận đủ; trả -1 nếu phải đóng kết nối. */
int command_dispatch(Client *c, const Frame *f);
/* Xếp RESPONSE JSON vào hàng đợi gửi; hàm nhận luôn data và tự giải phóng. */
int command_respond(Client *c, Result r, cJSON *data);
/* Kết thúc việc chạy lâu (COPY, UPLOAD, DOWNLOAD lỗi): ghi audit rồi trả lời. */
int command_finish(Client *c, const char *action, Result r, int64_t id);
/* Ghi một dòng vào bảng audit_logs; ID <= 0 được lưu là NULL. */
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, Result result,
                 const char *detail);

#endif
