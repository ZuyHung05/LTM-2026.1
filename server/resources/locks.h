#ifndef LOCKS_H
#define LOCKS_H
#include "../protocol/types.h"
/* Lấy lock resource cho client; trả OK/BUSY hoặc lỗi. */
Result lock_acquire(int64_t resource_id, LockMode mode, int client_id);
void lock_release(int64_t resource_id, int client_id);
int lock_busy_tree(int64_t resource_id);
Result reservation_acquire(int64_t parent_id, const char *name, int client_id);
int reservation_owned(int64_t parent_id, const char *name, int client_id);
void reservation_release(int64_t parent_id, const char *name, int client_id);
int reservation_busy_tree(int64_t resource_id);
Result lock_busy_tree_checked(int64_t resource_id, int *busy);
Result reservation_busy_tree_checked(int64_t resource_id, int *busy);
/* Giải phóng mọi lock/reservation của client; không có đầu ra. */
void lock_release_client(int client_id);
#endif
