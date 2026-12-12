#ifndef RESOURCE_H
#define RESOURCE_H
#include "../protocol/types.h"
#include <stddef.h>
#include "tree.h"

typedef int (*ResourceVisit)(const Resource *resource, void *context);

/* Kiểm tra tên logic hợp lệ (1..255 byte, không phải . / .., không chứa / hoặc \). */
int resource_valid_name(const char *name);

/* Tra cứu và liệt kê tài nguyên trong bảng `resources`. */
Result resource_get(int64_t id, Resource *out);
Result resource_list(int64_t parent_id, int64_t after_id, int limit, ResourceVisit visit,
                     void *context, int64_t *next_after_id);

/* Các thao tác CRUD cơ bản (Ngày 3-4). */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id);
Result resource_rename(int64_t id, const char *name);
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside);
Result resource_move(int64_t id, int64_t destination_id);
Result resource_delete(int64_t id);
/* Xóa metadata cả cây trong transaction rồi xóa blob sau commit. */
Result resource_delete_tree(const TreeSnapshot *tree);

/* Contract cho Upload/Copy: đặt chỗ tên trước khi ghi và lưu metadata khi xong. */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id);
Result resource_commit_upload(const UploadCommit *input, int64_t *resource_id);

#endif
