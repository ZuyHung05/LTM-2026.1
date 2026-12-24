#ifndef RESOURCE_HANDLERS_H
#define RESOURCE_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Tính bitmask quyền hiệu lực r/w/x của user trên tài nguyên bằng acl_can(). */
Result resource_permissions(int64_t user_id, const Resource *item, int *permissions);
/* Đổi thư mục làm việc hiện tại (c->cwd_id) của kết nối. */
Result handle_cwd(Client *c, const cJSON *args, cJSON **data);
/* Liệt kê mục con có phân trang (mặc định và tối đa 20) và lọc theo ACL. */
Result handle_list(Client *c, const cJSON *args, cJSON **data);
/* Tạo thư mục con mới dưới parent_id (mặc định c->cwd_id). */
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data);
/* Đổi tên file hoặc thư mục trong metadata SQLite. */
Result handle_rename(Client *c, const cJSON *args, cJSON **data);
/* Xóa file hoặc xóa đệ quy cả cây thư mục sau khi kiểm quyền toàn cây. */
Result handle_delete(Client *c, const cJSON *args, cJSON **data);
/* Di chuyển file hoặc thư mục sang cha mới (cấm tạo chu trình). */
Result handle_move(Client *c, const cJSON *args, cJSON **data);
/* Khởi tạo CopyJob chạy từng khúc 64 KiB trong vòng lặp select(). */
Result handle_copy(Client *c, const cJSON *args, cJSON **data);
/* Đổi enum Visibility sang chuỗi "PRIVATE", "SHARED" hoặc "PUBLIC". */
const char *visibility_name(Visibility v);
/* Chuyển metadata Resource và bitmask quyền sang object JSON chuẩn. */
cJSON *resource_json(const Resource *item, int permissions);

#endif
