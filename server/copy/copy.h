#ifndef COPY_H
#define COPY_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Lệnh COPY: chỉ kiểm tra rồi tạo job; việc copy do vòng select() chạy dần. */
Result handle_copy(Client *c, const cJSON *args);
/* Kiểm quyền, khóa nguồn, giữ tên ở đích và gắn job vào c->copy_job. */
Result copy_start(Client *c, int64_t source_id, int64_t destination_id);
/* Làm thêm một bước nhỏ (tối đa 64 KiB); *done = 1 khi đã xong cả cây. */
Result copy_step(Client *c, int *done, int64_t *created_id);
/* Đóng file, xóa file dở, nhả khóa và giải phóng job. */
void copy_cleanup(Client *c);
#endif
