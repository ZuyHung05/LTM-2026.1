#include "locks.h"
#include "resource.h"
#include <stdlib.h>
#include <string.h>

typedef struct Entry {
    int64_t id, parent;
    int client;
    LockMode mode;
    char *name;
    struct Entry *next;
} Entry;
static Entry *entries;

/**
 * @brief Lấy lock; nhiều reader được phép, writer độc quyền với client khác.
 * Trả OK/BUSY/IO_ERROR/BAD_REQUEST; client phải release khi xong.
 * @param[in] id ID tài nguyên.
 * @param[in] mode chế độ lock.
 * @param[in] client slot client.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result lock_acquire(int64_t id, LockMode mode, int client) {
    if (id <= 0 || client < 0) {
        return BAD_REQUEST;
    }
    Entry *e = entries;
    while (e) {
        if (!e->name && e->id == id && (mode == LOCK_WRITE || e->mode == LOCK_WRITE)) {
            return BUSY;
        }
        e = e->next;
    }
    e = calloc(1, sizeof(*e));
    if (!e) {
        return IO_ERROR;
    }
    e->id = id;
    e->client = client;
    e->mode = mode;
    e->next = entries;
    entries = e;
    return RESULT_OK;
}

/**
 * @brief Bỏ một lock của client; không ảnh hưởng reservation/lock khác.
 * @param[in] id ID tài nguyên.
 * @param[in] client slot client.
 */
void lock_release(int64_t id, int client) {
    Entry **p = &entries;
    while (*p) {
        Entry *e = *p;
        if (!e->name && e->id == id && e->client == client) {
            *p = e->next;
            free(e);
            return;
        }
        p = &e->next;
    }
}

/**
 * @brief Xét node có nằm trong subtree bằng cách đi lên parent chain.
 * Trả 1 nếu nằm trong cây; 0 nếu không hoặc resource đã biến mất.
 * @param[in] node ID cần xét.
 * @param[in] root ID gốc cây.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
static int inside(int64_t node, int64_t root) {
    int found = 0;
    if (resource_is_descendant(node, root, &found) != RESULT_OK) {
        return 1;
    }
    return found;
}

/**
 * @brief Kiểm lock của subtree trước rename; trả 1 khi có lock.
 * @param[in] root ID gốc cây.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
int lock_busy_tree(int64_t root) {
    Entry *e = entries;
    while (e) {
        if (!e->name && inside(e->id, root)) {
            return 1;
        }
        e = e->next;
    }
    return 0;
}

/**
 * @brief Reserve cặp parent/name, kể cả khi chính client đã reserve thì vẫn CONFLICT.
 * name được copy; trả OK/CONFLICT/IO_ERROR/BAD_REQUEST.
 * @param[in] parent ID thư mục cha.
 * @param[in] name tên logic mượn từ caller.
 * @param[in] client slot client.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result reservation_acquire(int64_t parent, const char *name, int client) {
    if (parent <= 0 || !name || client < 0) {
        return BAD_REQUEST;
    }
    Entry *e = entries;
    while (e) {
        if (e->name && e->parent == parent && !strcmp(e->name, name)) {
            return CONFLICT;
        }
        e = e->next;
    }
    e = calloc(1, sizeof(*e));
    if (!e) {
        return IO_ERROR;
    }
    e->name = strdup(name);
    if (!e->name) {
        free(e);
        return IO_ERROR;
    }
    e->parent = parent;
    e->client = client;
    e->next = entries;
    entries = e;
    return RESULT_OK;
}

/**
 * @brief Xác nhận reservation của client trước commit.
 * @param[in] parent ID thư mục cha.
 * @param[in] name tên logic mượn từ caller.
 * @param[in] client slot client.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
int reservation_owned(int64_t parent, const char *name, int client) {
    if (!name) {
        return 0;
    }
    Entry *e = entries;
    while (e) {
        if (e->name && e->parent == parent && e->client == client && !strcmp(e->name, name)) {
            return 1;
        }
        e = e->next;
    }
    return 0;
}

/**
 * @brief Bỏ đúng reservation; dùng sau commit hoặc lỗi transfer.
 * @param[in] parent ID thư mục cha.
 * @param[in] name tên logic mượn từ caller.
 * @param[in] client slot client.
 */
void reservation_release(int64_t parent, const char *name, int client) {
    if (!name) {
        return;
    }
    Entry **p = &entries;
    while (*p) {
        Entry *e = *p;
        if (e->name && e->parent == parent && e->client == client && !strcmp(e->name, name)) {
            *p = e->next;
            free(e->name);
            free(e);
            return;
        }
        p = &e->next;
    }
}

/**
 * @brief Kiểm reservation trong subtree trước rename folder.
 * @param[in] root ID gốc cây.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
int reservation_busy_tree(int64_t root) {
    Entry *e = entries;
    while (e) {
        if (e->name && inside(e->parent, root)) {
            return 1;
        }
        e = e->next;
    }
    return 0;
}

/**
 * @brief Dọn tất cả state của client khi logout/disconnect.
 * @param[in] client slot client.
 */
void lock_release_client(int client) {
    Entry **p = &entries;
    while (*p) {
        Entry *e = *p;
        if (e->client == client) {
            *p = e->next;
            free(e->name);
            free(e);
        } else {
            p = &e->next;
        }
    }
}

/**
 * @brief Kiểm lock trong subtree và giữ nguyên lỗi truy vấn DB.
 * @param[in] resource_id Gốc cây.
 * @param[out] busy 1 nếu có lock, 0 nếu không.
 * @return RESULT_OK hoặc lỗi từ resource_is_descendant.
 */
Result lock_busy_tree_checked(int64_t resource_id, int *busy) {
    if (resource_id <= 0 || busy == NULL) {
        return BAD_REQUEST;
    }
    *busy = 0;
    Entry *entry = entries;
    while (entry != NULL) {
        if (entry->name == NULL) {
            int found = 0;
            Result result = resource_is_descendant(entry->id, resource_id, &found);
            if (result != RESULT_OK) {
                return result;
            }
            if (found) {
                *busy = 1;
                return RESULT_OK;
            }
        }
        entry = entry->next;
    }
    return RESULT_OK;
}

/**
 * @brief Kiểm reservation trong subtree và giữ nguyên lỗi truy vấn DB.
 * @param[in] resource_id Gốc cây.
 * @param[out] busy 1 nếu có reservation, 0 nếu không.
 * @return RESULT_OK hoặc lỗi từ resource_is_descendant.
 */
Result reservation_busy_tree_checked(int64_t resource_id, int *busy) {
    if (resource_id <= 0 || busy == NULL) {
        return BAD_REQUEST;
    }
    *busy = 0;
    Entry *entry = entries;
    while (entry != NULL) {
        if (entry->name != NULL) {
            int found = 0;
            Result result = resource_is_descendant(entry->parent, resource_id, &found);
            if (result != RESULT_OK) {
                return result;
            }
            if (found) {
                *busy = 1;
                return RESULT_OK;
            }
        }
        entry = entry->next;
    }
    return RESULT_OK;
}
