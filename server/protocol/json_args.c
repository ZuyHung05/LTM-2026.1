#include "json_args.h"
#include <stddef.h>

/**
 * @brief Đọc ID số nguyên dương (>= 1) từ một phần tử JSON.
 *
 * Chỉ chấp nhận phần tử JSON kiểu số, không có phần thập phân và >= 1.
 *
 * @param[in]  item  Phần tử cJSON cần kiểm tra (có thể NULL).
 * @param[out] out   Con trỏ nhận giá trị ID khi hợp lệ (thuộc caller).
 * @return 1 nếu hợp lệ và đã ghi `*out`; 0 nếu thiếu, sai kiểu hoặc < 1.
 */
int json_id(const cJSON *item, int64_t *out) {
    if (!cJSON_IsNumber(item) || item->valuedouble < 1) {
        return 0;
    }
    int64_t v = (int64_t)item->valuedouble;
    if ((double)v != item->valuedouble) {
        return 0;
    }
    *out = v;
    return 1;
}

/**
 * @brief Đọc ID tùy chọn theo khóa trong object `args`.
 *
 * Nếu khóa `key` không có trong `args` thì gán `*out = fallback`.
 *
 * @param[in]  args      Object JSON tham số lệnh.
 * @param[in]  key       Tên khóa cần tra cứu.
 * @param[in]  fallback  Giá trị mặc định khi client không truyền khóa.
 * @param[out] out       Con trỏ nhận kết quả ID (thuộc caller).
 * @return 1 nếu hợp lệ; 0 nếu khóa tồn tại nhưng không phải số nguyên dương.
 */
int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, key);
    if (item == NULL) {
        *out = fallback;
        return 1;
    }
    return json_id(item, out);
}

/**
 * @brief Đọc và kiểm tra cặp tham số phân trang `limit` (1..`max_limit`) và `after_id` (>= 0).
 *
 * Nếu client không truyền `limit` sẽ dùng `default_limit`; không truyền `after_id` sẽ dùng 0.
 *
 * @param[in]  args           Object JSON tham số lệnh.
 * @param[in]  default_limit  Giá trị mặc định cho `limit`.
 * @param[in]  max_limit      Giới hạn trên hợp lệ của `limit`.
 * @param[out] limit          Con trỏ nhận giá trị `limit` đã xác thực (thuộc caller).
 * @param[out] after_id       Con trỏ nhận cursor `after_id` >= 0 (thuộc caller).
 * @return 1 nếu cả hai tham số hợp lệ; 0 nếu sai kiểu, là số thập phân hoặc vượt khoảng.
 */
int page_args(const cJSON *args, int default_limit, int max_limit, int *limit,
              int64_t *after_id) {
    int64_t n = default_limit;
    if (!optional_id(args, "limit", default_limit, &n) || n > max_limit) return 0;
    *limit = (int)n;

    const cJSON *after = cJSON_GetObjectItemCaseSensitive(args, "after_id");
    *after_id = 0;
    if (after == NULL || (cJSON_IsNumber(after) && after->valuedouble == 0)) return 1;
    return json_id(after, after_id);
}

/**
 * @brief Ghi trường `next_after_id` vào object `data` (số dương hoặc `null` khi hết trang).
 *
 * @param[in,out] data  Object JSON kết quả trang hiện tại.
 * @param[in]     next  ID cursor của trang kế tiếp (<= 0 nghĩa là không còn trang sau).
 */
void add_next_cursor(cJSON *data, int64_t next) {
    if (next > 0) cJSON_AddNumberToObject(data, "next_after_id", (double)next);
    else cJSON_AddNullToObject(data, "next_after_id");
}
