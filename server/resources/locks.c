#include "locks.h"
#include "resource.h"
#include <stdio.h>
#include <string.h>

#define MAX_LOCKS 64
#define MAX_RESERVES 64

typedef struct {
    int used;
    int64_t id;
    int client;
    LockMode mode;
} LockItem;

typedef struct {
    int used;
    int64_t parent;
    int client;
    char name[256];
} ReserveItem;

/* Dùng 2 mảng tĩnh đơn giản kiểu HW (không malloc/free, không rò rỉ bộ nhớ). */
static LockItem locks[MAX_LOCKS];
static ReserveItem reserves[MAX_RESERVES];

/* Lấy khóa đọc (nhiều người cùng đọc OK) hoặc khóa ghi (độc quyền -> BUSY). */
Result lock_acquire(int64_t id, LockMode mode, int client) {
    /* 1. Kiểm tra xung đột với các khóa đang giữ trên cùng `id`. */
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used && locks[i].id == id) {
            if (mode == LOCK_WRITE || locks[i].mode == LOCK_WRITE) {
                return BUSY;
            }
        }
    }
    /* 2. Lưu vào ô trống đầu tiên. */
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (!locks[i].used) {
            locks[i].used = 1;
            locks[i].id = id;
            locks[i].client = client;
            locks[i].mode = mode;
            return RESULT_OK;
        }
    }
    return IO_ERROR;
}

/* Nhả 1 khóa của `client` trên `id`. */
void lock_release(int64_t id, int client) {
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used && locks[i].id == id && locks[i].client == client) {
            locks[i].used = 0;
            return;
        }
    }
}

/* Trả 1 nếu `root` hoặc bất kỳ con cháu nào của nó đang bị khóa. */
int lock_busy_tree(int64_t root) {
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used) {
            int inside = 0;
            if (resource_is_descendant(locks[i].id, root, &inside) == RESULT_OK && inside) {
                return 1;
            }
        }
    }
    return 0;
}

/* Đặt chỗ tên `(parent, name)` trong RAM; trùng trả CONFLICT. */
Result reservation_acquire(int64_t parent, const char *name, int client) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].parent == parent &&
            strcmp(reserves[i].name, name) == 0) {
            return CONFLICT;
        }
    }
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (!reserves[i].used) {
            reserves[i].used = 1;
            reserves[i].parent = parent;
            reserves[i].client = client;
            snprintf(reserves[i].name, sizeof(reserves[i].name), "%s", name);
            return RESULT_OK;
        }
    }
    return IO_ERROR;
}

/* Kiểm tra đúng `client` này đang giữ đặt chỗ `(parent, name)`. */
int reservation_owned(int64_t parent, const char *name, int client) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].parent == parent && reserves[i].client == client &&
            strcmp(reserves[i].name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Hủy đặt chỗ `(parent, name)` của `client`. */
void reservation_release(int64_t parent, const char *name, int client) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].parent == parent && reserves[i].client == client &&
            strcmp(reserves[i].name, name) == 0) {
            reserves[i].used = 0;
            return;
        }
    }
}

/* Trả 1 nếu bên trong cây `root` đang có tên nào được đặt chỗ. */
int reservation_busy_tree(int64_t root) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used) {
            int inside = 0;
            if (resource_is_descendant(reserves[i].parent, root, &inside) == RESULT_OK && inside) {
                return 1;
            }
        }
    }
    return 0;
}

/* Dọn toàn bộ lock và reservation của `client` khi LOGOUT hoặc ngắt kết nối. */
void lock_release_client(int client) {
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used && locks[i].client == client) {
            locks[i].used = 0;
        }
    }
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].client == client) {
            reserves[i].used = 0;
        }
    }
}
