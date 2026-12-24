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
