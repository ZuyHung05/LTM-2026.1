#ifndef JSON_ARGS_H
#define JSON_ARGS_H

#include <cjson/cJSON.h>
#include <stdint.h>

/**
 * @brief Đọc ID số nguyên dương (>= 1) từ một phần tử JSON.
 *
 * Chỉ chấp nhận kiểu số không có phần thập phân và >= 1.
 *
 * @param[in]  item  Phần tử cJSON cần kiểm tra (có thể NULL).
 * @param[out] out   Con trỏ nhận giá trị ID khi hợp lệ (thuộc caller).
 * @return 1 nếu hợp lệ và đã ghi `*out`; 0 nếu thiếu, sai kiểu hoặc < 1.
 */
int json_id(const cJSON *item, int64_t *out);

/**
 * @brief Đọc ID tùy chọn theo khóa trong object `args`.
 *
 * Nếu khóa không tồn tại trong `args` thì dùng giá trị mặc định `fallback`.
 * Nếu khóa có tồn tại nhưng sai kiểu hoặc < 1 thì trả 0.
 *
 * @param[in]  args      Object JSON tham số lệnh.
 * @param[in]  key       Tên khóa cần đọc (vd: "parent_id").
 * @param[in]  fallback  Giá trị mặc định khi khóa không có trong `args`.
 * @param[out] out       Con trỏ nhận kết quả ID (thuộc caller).
 * @return 1 nếu thành công; 0 nếu khóa tồn tại nhưng không hợp lệ.
 */
int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out);

int page_args(const cJSON *args, int default_limit, int max_limit, int *limit,
              int64_t *after_id);
void add_next_cursor(cJSON *data, int64_t next);

#endif
