#ifndef LOCKS_H
#define LOCKS_H
#include "../protocol/types.h"

/* Khóa đọc/ghi trên resource `id` cho slot `client_id`. */
Result lock_acquire(int64_t resource_id, LockMode mode, int client_id);
void lock_release(int64_t resource_id, int client_id);
int lock_busy_tree(int64_t resource_id);
Result lock_busy_tree_checked(int64_t resource_id, int *busy);

/* Đặt chỗ tên `(parent_id, name)` trong RAM trước khi upload/tạo mới. */
Result reservation_acquire(int64_t parent_id, const char *name, int client_id);
int reservation_owned(int64_t parent_id, const char *name, int client_id);
void reservation_release(int64_t parent_id, const char *name, int client_id);
int reservation_busy_tree(int64_t resource_id);
Result reservation_busy_tree_checked(int64_t resource_id, int *busy);

/* Nhả toàn bộ lock và reservation của 1 client khi LOGOUT hoặc ngắt kết nối. */
void lock_release_client(int client_id);

#endif
