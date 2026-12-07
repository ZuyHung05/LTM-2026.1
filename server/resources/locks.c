#include "locks.h"
#include "resource.h"
#include <stdlib.h>
#include <string.h>

/*
 * Danh sách liên kết lưu toàn bộ Lock và Reservation hiện đang hoạt động trong RAM.
 * Vì server chạy 1 thread duy nhất (event loop select), không cần dùng mutex.
 *
 * Phân biệt 2 loại phần tử trong cùng struct Entry:
 *   1. Lock        (`name == NULL`): khóa đọc/ghi trên một resource `id` đã có trong DB.
 *   2. Reservation (`name != NULL`): đặt chỗ trước cặp `(parent, name)` khi file/thư mục
 *      đang được upload/copy/tạo mới chưa lưu xong vào DB.
 */
typedef struct Entry {
    int64_t id;         /* ID tài nguyên bị khóa (dùng cho Lock). */
    int64_t parent;     /* ID thư mục cha (dùng cho Reservation). */
    int client;         /* Chỉ số slot client (0..29) đang giữ entry này. */
    LockMode mode;      /* LOCK_READ hoặc LOCK_WRITE (dùng cho Lock). */
    char *name;         /* NULL nếu là Lock; chuỗi tên file/thư mục nếu là Reservation. */
    struct Entry *next; /* Con trỏ tới phần tử kế tiếp trong danh sách. */
} Entry;

static Entry *entries = NULL;

/**
 * @brief Xin khóa đọc (LOCK_READ) hoặc khóa ghi (LOCK_WRITE) trên tài nguyên `id` cho `client`.
 *        Quy tắc:
 *        - Nhiều client được giữ LOCK_READ cùng lúc (ví dụ nhiều người cùng download 1 file).
 *        - LOCK_WRITE là độc quyền: hễ có bất kỳ ai đang đọc hoặc ghi trên `id` đều trả BUSY.
 *
 * [Caller]: Module download/copy (lấy LOCK_READ) hoặc upload/delete/move gọi trước khi thao tác.
 *           Khi làm xong, caller phải gọi lock_release() (hoặc lock_release_client() khi disconnect).
 *
 * @param[in] id     ID tài nguyên cần khóa.
 * @param[in] mode   LOCK_READ hoặc LOCK_WRITE.
 * @param[in] client Chỉ số slot client (0..29).
 * @return RESULT_OK nếu lấy được khóa, BUSY nếu đang bị khóa xung đột, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result lock_acquire(int64_t id, LockMode mode, int client) {
    if (id <= 0 || client < 0) {
        return BAD_REQUEST;
    }

    /* Bước 1: Duyệt danh sách kiểm tra xem `id` có đang bị xung đột khóa không. */
    for (Entry *cur = entries; cur != NULL; cur = cur->next) {
        if (cur->name == NULL && cur->id == id) {
            /* Chỉ cho phép khi cả khóa cũ lẫn khóa mới đều là LOCK_READ. */
            if (mode == LOCK_WRITE || cur->mode == LOCK_WRITE) {
                return BUSY;
            }
        }
    }

    /* Bước 2: Không xung đột -> tạo node Lock mới và chèn vào đầu danh sách `entries`. */
    Entry *node = calloc(1, sizeof(Entry));
    if (node == NULL) {
        return IO_ERROR;
    }
    node->id = id;
    node->client = client;
    node->mode = mode;
    node->name = NULL;
    node->next = entries;
    entries = node;
    return RESULT_OK;
}

/**
 * @brief Nhả 1 khóa của `client` trên tài nguyên `id`.
 *
 * [Caller]: Module download/copy gọi sau khi đọc xong file (hoặc khi hủy giữa chừng).
 */
void lock_release(int64_t id, int client) {
    Entry *prev = NULL;
    Entry *cur = entries;

    while (cur != NULL) {
        if (cur->name == NULL && cur->id == id && cur->client == client) {
            /* Gỡ node `cur` khỏi danh sách rồi giải phóng bộ nhớ. */
            if (prev == NULL) {
                entries = cur->next;
            } else {
                prev->next = cur->next;
            }
            free(cur);
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

/**
 * @brief Đặt chỗ tên `(parent, name)` trong RAM cho `client` để 2 client không tạo/upload trùng tên.
 *
 * [Caller]: resource_reserve_name() trong resource.c gọi sau khi đã kiểm tên chưa tồn tại trong SQLite.
 *           Caller phải gọi reservation_release() sau khi tạo xong (hoặc khi bị lỗi).
 *
 * @return RESULT_OK nếu đặt chỗ thành công, CONFLICT nếu đã có người đặt chỗ tên này rồi.
 */
Result reservation_acquire(int64_t parent, const char *name, int client) {
    if (parent <= 0 || name == NULL || client < 0) {
        return BAD_REQUEST;
    }

    /* Bước 1: Kiểm tra đã có ai đặt chỗ cặp (parent, name) này trong RAM chưa. */
    for (Entry *cur = entries; cur != NULL; cur = cur->next) {
        if (cur->name != NULL && cur->parent == parent && strcmp(cur->name, name) == 0) {
            return CONFLICT;
        }
    }

    /* Bước 2: Chưa ai đặt -> cấp phát node Reservation mới, copy chuỗi `name` và chèn vào đầu list. */
    Entry *node = calloc(1, sizeof(Entry));
    if (node == NULL) {
        return IO_ERROR;
    }
    node->name = strdup(name);
    if (node->name == NULL) {
        free(node);
        return IO_ERROR;
    }
    node->parent = parent;
    node->client = client;
    node->next = entries;
    entries = node;
    return RESULT_OK;
}

/**
 * @brief Kiểm tra xem cặp `(parent, name)` có đúng đang được `client` này đặt chỗ hay không.
 *
 * [Caller]: resource_commit_upload() trong resource.c gọi trước khi INSERT file mới vào SQLite
 *           để chắc chắn chỉ đúng client đã đặt chỗ mới được commit tên đó.
 *
 * @return 1 nếu đúng `client` đang giữ đặt chỗ, 0 nếu không.
 */
int reservation_owned(int64_t parent, const char *name, int client) {
    if (name == NULL) {
        return 0;
    }
    for (Entry *cur = entries; cur != NULL; cur = cur->next) {
        if (cur->name != NULL && cur->parent == parent && cur->client == client &&
            strcmp(cur->name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Hủy bỏ 1 đặt chỗ `(parent, name)` của `client`.
 *
 * [Caller]: dispatch_resource() (sau MKDIR/RENAME/MOVE), resource_commit_upload() (sau khi INSERT file),
 *           hoặc copy_cleanup() gọi để trả lại tên cho các thao tác khác.
 */
void reservation_release(int64_t parent, const char *name, int client) {
    if (name == NULL) {
        return;
    }
    Entry *prev = NULL;
    Entry *cur = entries;

    while (cur != NULL) {
        if (cur->name != NULL && cur->parent == parent && cur->client == client &&
            strcmp(cur->name, name) == 0) {
            if (prev == NULL) {
                entries = cur->next;
            } else {
                prev->next = cur->next;
            }
            free(cur->name);
            free(cur);
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

/**
 * @brief Kiểm tra xem bản thân `resource_id` hoặc bất kỳ file/thư mục con nào bên trong nó
 *        có đang bị giữ Lock hay không (bằng cách đi ngược từ các Lock đang hoạt động lên gốc cây).
 *
 * [Caller]:
 * - dispatch_resource() (Ngày 4: DELETE/MOVE) gọi để chặn sửa/xóa khi có người đang đọc/copy cây này.
 * - lock_busy_tree() bên dưới bọc lại hàm này cho ngắn gọn.
 *
 * @param[in]  resource_id ID gốc cây cần kiểm tra.
 * @param[out] busy        Ghi 1 nếu có lock bên trong cây, 0 nếu hoàn toàn rảnh.
 * @return RESULT_OK hoặc mã lỗi nếu truy vấn DB trong resource_is_descendant() bị lỗi.
 */
Result lock_busy_tree_checked(int64_t resource_id, int *busy) {
    if (resource_id <= 0 || busy == NULL) {
        return BAD_REQUEST;
    }
    *busy = 0;

    for (Entry *cur = entries; cur != NULL; cur = cur->next) {
        if (cur->name == NULL) { /* Chỉ xét các node là Lock. */
            int inside = 0;
            Result r = resource_is_descendant(cur->id, resource_id, &inside);
            if (r != RESULT_OK) {
                return r;
            }
            if (inside) {
                *busy = 1;
                return RESULT_OK;
            }
        }
    }
    return RESULT_OK;
}

/**
 * @brief Kiểm tra xem bên trong cây `resource_id` có ai đang đặt chỗ tên (Reservation) hay không.
 *
 * [Caller]: dispatch_resource() (DELETE/MOVE) và reservation_busy_tree() bên dưới gọi.
 */
Result reservation_busy_tree_checked(int64_t resource_id, int *busy) {
    if (resource_id <= 0 || busy == NULL) {
        return BAD_REQUEST;
    }
    *busy = 0;

    for (Entry *cur = entries; cur != NULL; cur = cur->next) {
        if (cur->name != NULL) { /* Chỉ xét các node là Reservation. */
            int inside = 0;
            Result r = resource_is_descendant(cur->parent, resource_id, &inside);
            if (r != RESULT_OK) {
                return r;
            }
            if (inside) {
                *busy = 1;
                return RESULT_OK;
            }
        }
    }
    return RESULT_OK;
}

/**
 * @brief Phiên bản gọn trả thẳng 1 (đang bận) hoặc 0 (rảnh) cho kiểm tra Lock toàn cây.
 *
 * [Caller]: dispatch_resource() gọi trước khi RENAME; test_day3 gọi kiểm thử.
 */
int lock_busy_tree(int64_t root) {
    int busy = 0;
    if (lock_busy_tree_checked(root, &busy) != RESULT_OK) {
        return 1; /* Gặp lỗi truy vấn thì coi như bận cho an toàn. */
    }
    return busy;
}

/**
 * @brief Phiên bản gọn trả thẳng 1 (đang bận) hoặc 0 (rảnh) cho kiểm tra Reservation toàn cây.
 *
 * [Caller]: dispatch_resource() gọi trước khi RENAME.
 */
int reservation_busy_tree(int64_t root) {
    int busy = 0;
    if (reservation_busy_tree_checked(root, &busy) != RESULT_OK) {
        return 1;
    }
    return busy;
}

/**
 * @brief Dọn sạch TẤT CẢ Lock và Reservation mà `client` đang nắm giữ.
 *
 * [Caller]:
 * - client_remove() trong server/net/client.c gọi khi client ngắt kết nối đột ngột.
 * - dispatch_auth() trong server/protocol/command.c gọi khi client thực hiện LOGOUT.
 *   Nhờ vậy một client rớt mạng sẽ không bao giờ làm kẹt khóa vĩnh viễn cho người khác.
 */
void lock_release_client(int client) {
    Entry *prev = NULL;
    Entry *cur = entries;

    while (cur != NULL) {
        Entry *next = cur->next;
        if (cur->client == client) {
            if (prev == NULL) {
                entries = next;
            } else {
                prev->next = next;
            }
            free(cur->name);
            free(cur);
        } else {
            prev = cur;
        }
        cur = next;
    }
}
