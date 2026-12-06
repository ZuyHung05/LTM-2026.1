#ifndef RESOURCE_H
#define RESOURCE_H
#include "../protocol/types.h"
#include <stddef.h>
/* Tra cứu id; ghi bản sao vào out, trả Result. ID 0 nghĩa chưa có/NULL. */
Result resource_get(int64_t id, Resource *out);
/* Reserve tên tại parent cho client_id; trả OK/CONFLICT hoặc lỗi. */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id);
/* Commit metadata từ input mượn; trả Result và ID mới vào resource_id khi OK.
 */
Result resource_commit_upload(const UploadCommit *input, int64_t *resource_id);
/* Tên logic hợp lệ 1..255 byte, không chứa separator/control; trả 1/0. */
int resource_valid_name(const char *name);
/* Đọc tối đa limit item sau after_id; callback nhận bản sao tạm, trả 0 để tiếp
 * tục. */
typedef int (*ResourceVisit)(const Resource *resource, void *context);
Result resource_list(int64_t parent_id, int64_t after_id, int limit, ResourceVisit visit,
                     void *context, int64_t *next_after_id);
/* Tạo DIR PRIVATE thuộc owner; trả id mới khi OK. */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id);
/* Chỉ đổi tên metadata; caller đã kiểm ACL. */
Result resource_rename(int64_t id, const char *name);
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside);
Result resource_move(int64_t id, int64_t destination_id);
Result resource_delete(int64_t id, int *cleanup_pending);
int resource_has_fatal_storage_error(void);
#endif
