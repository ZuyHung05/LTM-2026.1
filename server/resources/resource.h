#ifndef RESOURCE_H
#define RESOURCE_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* --- Ảnh chụp cả cây thư mục vào RAM, dùng cho DELETE, COPY, phân quyền đệ quy và manifest --- */

#define TREE_MAX 5000     /* Số mục tối đa trong một cây. */
#define TREE_DEPTH_MAX 64 /* Số tầng tối đa. */

typedef struct {
    Resource resource;
    int parent_index; /* Vị trí của thư mục cha trong mảng entries; -1 ở gốc. */
} TreeEntry;

typedef struct {
    TreeEntry entries[TREE_MAX]; /* Cha luôn đứng trước con. Rất lớn nên phải malloc. */
    int count;
} TreeSnapshot;

Result tree_snapshot(int64_t root_id, TreeSnapshot *out);

/* --- Hàm dùng chung với các file khác --- */

/* Tên hợp lệ: 1..255 byte, khác "." và "..", không có / \ hay ký tự điều khiển. */
int resource_valid_name(const char *name);
/* Đọc một dòng của bảng resources theo ID. */
Result resource_get(int64_t id, Resource *out);
/* Kiểm node_id có phải là root_id hoặc nằm bên trong root_id không. */
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside);
/* Kiểm tên chưa ai dùng rồi giữ chỗ tên đó trong RAM cho client. */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id);
/* Thêm thư mục vào DB; người gọi đã kiểm quyền và giữ chỗ tên. */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id);
/* Đổi thư mục cha, chặn việc chuyển thư mục vào trong chính nó. */
Result resource_move(int64_t id, int64_t destination_id);
/* Xóa cả cây khỏi DB rồi xóa các file trên đĩa. */
Result resource_delete_tree(const TreeSnapshot *tree);

/* Đổi metadata sang JSON, dùng cho LIST và SEARCH. */
const char *visibility_name(Visibility v);
Result resource_permissions(int64_t user_id, const Resource *item, int *permissions);
cJSON *resource_json(const Resource *item, int permissions);

/* --- Mỗi hàm xử lý một lệnh cùng tên --- */
Result handle_cwd(Client *c, const cJSON *args, cJSON **data);
Result handle_list(Client *c, const cJSON *args, cJSON **data);
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data);
Result handle_rename(Client *c, const cJSON *args, cJSON **data);
Result handle_delete(Client *c, const cJSON *args, cJSON **data);
Result handle_move(Client *c, const cJSON *args, cJSON **data);
#endif
