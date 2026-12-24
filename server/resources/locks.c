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

/**
 * @brief Giữ khóa đọc (`LOCK_READ`, cho phép nhiều reader) hoặc khóa ghi (`LOCK_WRITE`, độc quyền).
 *
 * Kiểm tra xung đột trên cả cây tổ tiên và con cháu bằng `resource_is_descendant()`.
 *
 * @param[in] id      ID tài nguyên cần khóa.
 * @param[in] mode    Chế độ khóa (`LOCK_READ` hoặc `LOCK_WRITE`).
 * @param[in] client  Chỉ số slot client sở hữu khóa.
 * @return RESULT_OK nếu giữ khóa thành công; BUSY nếu xung đột; IO_ERROR nếu đầy bảng khóa hoặc lỗi DB.
 */
Result lock_acquire(int64_t id, LockMode mode, int client) {
    /* 1. Khóa trên cha bảo vệ cả cây; khóa ghi xung đột với khóa đọc ở con. */
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (!locks[i].used || (mode == LOCK_READ && locks[i].mode == LOCK_READ)) continue;
        int inside = 0;
        Result r = resource_is_descendant(id, locks[i].id, &inside);
        if (r != RESULT_OK) return r;
        if (inside) return BUSY;
        r = resource_is_descendant(locks[i].id, id, &inside);
        if (r != RESULT_OK) return r;
        if (inside) return BUSY;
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

/**
 * @brief Giải phóng một khóa của `client` đang giữ trên tài nguyên `id`.
 *
 * @param[in] id      ID tài nguyên cần nhả khóa.
 * @param[in] client  Chỉ số slot client sở hữu khóa.
 */
void lock_release(int64_t id, int client) {
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used && locks[i].id == id && locks[i].client == client) {
            locks[i].used = 0;
            return;
        }
    }
}

/**
 * @brief Kiểm tra `root`, con cháu hoặc tổ tiên của `root` có đang bị giữ khóa hay không.
 *
 * Phân biệt rõ lỗi SQLite với trạng thái rảnh qua giá trị trả về `Result`.
 *
 * @param[in]  root  ID gốc cây cần kiểm tra.
 * @param[out] busy  Nhận 1 nếu có khóa xung đột, 0 nếu rảnh (thuộc caller).
 * @return RESULT_OK khi kiểm tra xong; mã lỗi từ `resource_is_descendant()` nếu DB lỗi.
 */
Result lock_busy_tree_checked(int64_t root, int *busy) {
    *busy = 0;
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (locks[i].used) {
            int inside = 0;
            Result r = resource_is_descendant(locks[i].id, root, &inside);
            if (r != RESULT_OK) return r;
            if (inside) { *busy = 1; return RESULT_OK; }
            r = resource_is_descendant(root, locks[i].id, &inside);
            if (r != RESULT_OK) return r;
            if (inside) { *busy = 1; return RESULT_OK; }
        }
    }
    return RESULT_OK;
}

/**
 * @brief Wrapper đơn giản kiểm tra cây có đang bị khóa hay không (lỗi DB được xem là bận).
 *
 * @param[in] root  ID gốc cây cần kiểm tra.
 * @return 1 nếu bận hoặc lỗi DB; 0 nếu hoàn toàn rảnh.
 */
int lock_busy_tree(int64_t root) {
    int busy = 1;
    if (lock_busy_tree_checked(root, &busy) != RESULT_OK) return 1;
    return busy;
}

/**
 * @brief Đặt chỗ tên `(parent, name)` trong RAM để chống tạo trùng đồng thời.
 *
 * Từ chối (`BUSY`) nếu thư mục `parent` đang nằm trong cây bị giữ khóa; từ chối (`CONFLICT`)
 * nếu đã có đặt chỗ trùng `(parent, name)`.
 *
 * @param[in] parent  ID thư mục cha đích.
 * @param[in] name    Tên mục cần đặt chỗ.
 * @param[in] client  Chỉ số slot client giữ đặt chỗ.
 * @return RESULT_OK, BUSY, CONFLICT hoặc IO_ERROR (đầy bảng hoặc lỗi DB).
 */
Result reservation_acquire(int64_t parent, const char *name, int client) {
    /* Không tạo mục mới bên trong cây đang có khóa đọc/ghi. */
    for (int i = 0; i < MAX_LOCKS; ++i) {
        if (!locks[i].used) continue;
        int inside = 0;
        Result r = resource_is_descendant(parent, locks[i].id, &inside);
        if (r != RESULT_OK) return r;
        if (inside) return BUSY;
    }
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

/**
 * @brief Kiểm tra đúng `client` này đang giữ đặt chỗ tên `(parent, name)`.
 *
 * @param[in] parent  ID thư mục cha.
 * @param[in] name    Tên mục đã đặt chỗ.
 * @param[in] client  Chỉ số slot client cần xác minh.
 * @return 1 nếu đúng `client` đang giữ; 0 nếu không.
 */
int reservation_owned(int64_t parent, const char *name, int client) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].parent == parent && reserves[i].client == client &&
            strcmp(reserves[i].name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Hủy đặt chỗ `(parent, name)` thuộc về `client`.
 *
 * @param[in] parent  ID thư mục cha.
 * @param[in] name    Tên mục đã đặt chỗ.
 * @param[in] client  Chỉ số slot client sở hữu đặt chỗ.
 */
void reservation_release(int64_t parent, const char *name, int client) {
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used && reserves[i].parent == parent && reserves[i].client == client &&
            strcmp(reserves[i].name, name) == 0) {
            reserves[i].used = 0;
            return;
        }
    }
}

/**
 * @brief Kiểm tra bên trong cây `root` có tên nào đang được đặt chỗ trong RAM không.
 *
 * @param[in]  root  ID gốc cây cần kiểm tra.
 * @param[out] busy  Nhận 1 nếu có đặt chỗ trong cây, 0 nếu rảnh (thuộc caller).
 * @return RESULT_OK khi kiểm tra xong; mã lỗi từ `resource_is_descendant()` nếu DB lỗi.
 */
Result reservation_busy_tree_checked(int64_t root, int *busy) {
    *busy = 0;
    for (int i = 0; i < MAX_RESERVES; ++i) {
        if (reserves[i].used) {
            int inside = 0;
            Result r = resource_is_descendant(reserves[i].parent, root, &inside);
            if (r != RESULT_OK) return r;
            if (inside) { *busy = 1; return RESULT_OK; }
        }
    }
    return RESULT_OK;
}

/**
 * @brief Wrapper đơn giản kiểm tra đặt chỗ trong cây (lỗi DB được xem là bận).
 *
 * @param[in] root  ID gốc cây cần kiểm tra.
 * @return 1 nếu có đặt chỗ hoặc lỗi DB; 0 nếu rảnh.
 */
int reservation_busy_tree(int64_t root) {
    int busy = 1;
    if (reservation_busy_tree_checked(root, &busy) != RESULT_OK) return 1;
    return busy;
}

/**
 * @brief Giải phóng toàn bộ khóa và đặt chỗ tên thuộc về `client` khi LOGOUT hoặc ngắt kết nối.
 *
 * @param[in] client  Chỉ số slot client cần dọn.
 */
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
