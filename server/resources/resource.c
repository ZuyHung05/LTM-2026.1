#include "resource.h"
#include "../database/db.h"
#include "locks.h"
#include "storage.h"
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fatal_storage_error = 0;

/** @brief (Ngày 4) Báo event loop dừng server khi không phục hồi được blob sau ROLLBACK. */
int resource_has_fatal_storage_error(void) { return fatal_storage_error; }

/**
 * @brief Kiểm tra tên file/thư mục có hợp lệ trước khi lưu vào bảng `resources` hay không.
 *        Quy tắc: dài 1..255 byte, không phải "." hay "..", không chứa '/', '\' hoặc ký tự điều khiển.
 *
 * [Caller]:
 * - dispatch_resource() trong command.c gọi cho tên mới của lệnh MKDIR và RENAME.
 * - resource_mkdir(), resource_rename(), resource_reserve_name(), resource_commit_upload() gọi lại để an toàn.
 *
 * @param[in] name Chuỗi tên file/thư mục.
 * @return 1 nếu hợp lệ, 0 nếu sai.
 */
int resource_valid_name(const char *name) {
    if (name == NULL) {
        return 0;
    }
    size_t len = strlen(name);
    if (len == 0 || len > 255 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        /* Ép sang unsigned char để các byte tiếng Việt UTF-8 (>= 128) không bị âm (< 32). */
        unsigned char ch = (unsigned char)name[i];
        if (ch < 32 || ch == 127 || ch == '/' || ch == '\\') {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Đọc 1 dòng kết quả (SQLITE_ROW) từ bảng `resources` chép vào struct `Resource`.
 *        Thứ tự 9 cột trong câu SELECT phải cố định:
 *          0:id, 1:owner_id, 2:parent_id, 3:name, 4:kind, 5:visibility, 6:size, 7:storage_key, 8:sha256.
 *
 * [Caller]: Hàm resource_get() và resource_list() bên dưới gọi mỗi khi sqlite3_step() trả SQLITE_ROW.
 *
 * @param[in]  stmt Prepared statement đang đứng ở 1 dòng SQLITE_ROW.
 * @param[out] out  Struct Resource nhận dữ liệu.
 * @return RESULT_OK nếu đọc xong, IO_ERROR nếu cột bắt buộc bị NULL hoặc giá trị lạ.
 */
static Result read_row(sqlite3_stmt *stmt, Resource *out) {
    const char *name = (const char *)sqlite3_column_text(stmt, 3);
    const char *kind = (const char *)sqlite3_column_text(stmt, 4);
    const char *visibility = (const char *)sqlite3_column_text(stmt, 5);
    const char *key = (const char *)sqlite3_column_text(stmt, 7);
    const char *hash = (const char *)sqlite3_column_text(stmt, 8);

    if (name == NULL || kind == NULL || visibility == NULL) {
        return IO_ERROR;
    }

    memset(out, 0, sizeof(*out));
    out->id = sqlite3_column_int64(stmt, 0);
    out->owner_id = sqlite3_column_int64(stmt, 1);
    out->parent_id = sqlite3_column_int64(stmt, 2); /* Trong SQLite, parent_id = NULL đọc ra số 0. */
    snprintf(out->name, sizeof(out->name), "%s", name);

    /* Chuyển chuỗi "DIR"/"FILE" trong DB sang enum ResourceKind. */
    if (strcmp(kind, "DIR") == 0) {
        out->kind = RESOURCE_DIR;
    } else if (strcmp(kind, "FILE") == 0) {
        out->kind = RESOURCE_FILE;
    } else {
        return IO_ERROR;
    }

    /* Chuyển chuỗi "PRIVATE"/"SHARED"/"PUBLIC" trong DB sang enum Visibility. */
    if (strcmp(visibility, "PRIVATE") == 0) {
        out->visibility = PRIVATE;
    } else if (strcmp(visibility, "SHARED") == 0) {
        out->visibility = SHARED;
    } else if (strcmp(visibility, "PUBLIC") == 0) {
        out->visibility = PUBLIC;
    } else {
        return IO_ERROR;
    }

    out->size = (uint64_t)sqlite3_column_int64(stmt, 6);
    if (key != NULL) {
        snprintf(out->storage_key, sizeof(out->storage_key), "%s", key);
    }
    if (hash != NULL) {
        snprintf(out->sha256, sizeof(out->sha256), "%s", hash);
    }
    return RESULT_OK;
}

/**
 * @brief Tra cứu 1 tài nguyên (file hoặc thư mục) theo `id` trong bảng `resources`.
 *
 * [Caller]:
 * - dispatch_resource() trong command.c gọi để lấy thông tin mục tiêu cho CWD, LIST, RENAME, DELETE, MOVE, COPY.
 * - acl_can() trong acl.c gọi để lấy owner_id, visibility, parent_id khi kiểm tra quyền.
 * - Các hàm resource_mkdir/rename/reserve/move/delete trong file này gọi để kiểm tra loại DIR/FILE và root.
 *
 * @param[in]  id  ID tài nguyên cần tìm (> 0).
 * @param[out] out Struct Resource nhận bản ghi nếu tìm thấy.
 * @return RESULT_OK nếu có, NOT_FOUND nếu không tồn tại, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result resource_get(int64_t id, Resource *out) {
    if (id <= 0 || out == NULL) {
        return BAD_REQUEST;
    }

    const char *sql =
        "SELECT id, owner_id, parent_id, name, kind, visibility, size, storage_key, sha256 "
        "FROM resources WHERE id = ?";
    sqlite3_stmt *stmt = NULL;

    /* 4 nhịp chuẩn SQLite: prepare -> bind -> step -> finalize. */
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);

    int step = sqlite3_step(stmt);
    Result result = IO_ERROR;
    if (step == SQLITE_ROW) {
        result = read_row(stmt, out);
    } else if (step == SQLITE_DONE) {
        result = NOT_FOUND;
    }
    sqlite3_finalize(stmt);
    return result;
}

/**
 * @brief Lấy danh sách con của thư mục `parent_id` theo từng trang (cursor pagination: `id > after_id`).
 *        Với mỗi dòng đọc được từ DB, hàm gọi callback `visit(&item, context)` để caller tự lọc ACL
 *        và thêm vào mảng JSON trả về.
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh LIST, truyền vào callback `list_visit`.
 *           Sau khi hàm trả về RESULT_OK, caller trả về `next_after_id` (hoặc `null` nếu bằng 0)
 *           để client biết còn trang tiếp theo hay đã hết.
 *
 * @param[in]  parent_id     ID thư mục cha cần liệt kê.
 * @param[in]  after_id      Con trỏ trang trước (0 nếu xem từ trang đầu).
 * @param[in]  limit         Số mục tối đa trong 1 trang (1..100).
 * @param[in]  visit         Hàm callback gọi cho từng mục con: trả 0 tiếp tục, >0 dừng sớm (đầy 16KiB), <0 lỗi.
 * @param[in]  context       Biến ngữ cảnh truyền kèm vào `visit` (ListContext trong command.c).
 * @param[out] next_after_id Nhận ID cuối cùng đã xét (để gửi trang sau), hoặc 0 nếu đã hết dữ liệu.
 * @return RESULT_OK nếu duyệt xong, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result resource_list(int64_t parent_id, int64_t after_id, int limit, ResourceVisit visit,
                     void *context, int64_t *next_after_id) {
    if (parent_id <= 0 || after_id < 0 || limit < 1 || limit > 100 || visit == NULL ||
        next_after_id == NULL) {
        return BAD_REQUEST;
    }
    *next_after_id = 0;

    /* Bước 1: Truy vấn tối đa `limit + 1` dòng (dòng dư thứ limit+1 chỉ để biết còn trang sau hay không). */
    const char *sql =
        "SELECT id, owner_id, parent_id, name, kind, visibility, size, storage_key, sha256 "
        "FROM resources WHERE parent_id = ? AND id > ? ORDER BY id LIMIT ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_int64(stmt, 2, after_id);
    sqlite3_bind_int(stmt, 3, limit + 1);

    /* Bước 2: Duyệt từng dòng SQLITE_ROW và giao cho callback `visit`. */
    int count = 0;
    int step = SQLITE_DONE;
    Result result = RESULT_OK;

    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == limit) {
            /* Đã lấy đủ `limit` dòng và vẫn còn dòng thứ `limit + 1` -> dừng lại, giữ nguyên *next_after_id. */
            break;
        }

        Resource item;
        result = read_row(stmt, &item);
        if (result != RESULT_OK) {
            break;
        }

        int visited = visit(&item, context);
        if (visited < 0) {
            result = IO_ERROR;
            break;
        }
        if (visited > 0) {
            /* Callback báo trang hiện tại sắp vượt 16 KiB -> dừng TRƯỚC khi cập nhật next_after_id
             * để mục này sẽ xuất hiện ở đầu trang kế tiếp. */
            break;
        }

        /* Cập nhật con trỏ sang `item.id` (kể cả nếu item bị ACL ẩn đi) để trang sau không quét lại. */
        *next_after_id = item.id;
        count++;
    }

    if (step != SQLITE_DONE && step != SQLITE_ROW) {
        result = IO_ERROR;
    }
    if (step == SQLITE_DONE) {
        /* Quét tới cuối bảng (hết dữ liệu) -> đặt next_after_id = 0 để báo hết trang. */
        *next_after_id = 0;
    }

    /* Bước 3: Giải phóng statement. */
    sqlite3_finalize(stmt);
    return result;
}

/**
 * @brief Tạo một thư mục con mới (loại 'DIR', chế độ mặc định 'PRIVATE') dưới `parent_id`.
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh MKDIR (sau khi đã kiểm quyền
 *           ACTION_CREATE bằng acl_can() và đã gọi resource_reserve_name()).
 *           Khi trả RESULT_OK, caller lấy `*id` vừa tạo để đóng gói JSON `{"id": ...}` trả client.
 *
 * @param[in]  owner_id  ID người tạo (lấy từ c->user_id).
 * @param[in]  parent_id ID thư mục cha.
 * @param[in]  name      Tên thư mục mới.
 * @param[out] id        Con trỏ nhận ID của thư mục vừa tạo.
 * @return RESULT_OK khi thành công, CONFLICT nếu trùng tên trong cùng thư mục cha,
 *         NOT_FOUND nếu cha không tồn tại, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id) {
    if (owner_id <= 0 || id == NULL || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }

    /* Bước 1: Kiểm tra thư mục cha có tồn tại và đúng là DIR hay không. */
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* Bước 2: Chèn dòng thư mục mới vào bảng `resources`. */
    const char *sql = "INSERT INTO resources(owner_id, parent_id, name, kind, visibility) "
                      "VALUES(?, ?, ?, 'DIR', 'PRIVATE')";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, owner_id);
    sqlite3_bind_int64(stmt, 2, parent_id);
    sqlite3_bind_text(stmt, 3, name, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        *id = sqlite3_last_insert_rowid(db_handle());
        r = RESULT_OK;
    } else if (step == SQLITE_CONSTRAINT) {
        /* Ràng buộc UNIQUE(parent_id, name) chặn 2 mục trùng tên trong cùng thư mục cha. */
        r = CONFLICT;
    } else {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Đổi tên logic của file hoặc thư mục trong SQLite (KHÔNG phải đụng vào file blob trên đĩa).
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh RENAME (sau khi đã kiểm quyền
 *           owner + quyền ghi ở cha + không bị lock + đã reserve tên mới).
 *
 * @param[in] id   ID tài nguyên cần đổi tên (cấm đổi tên thư mục gốc root).
 * @param[in] name Tên mới hợp lệ.
 * @return RESULT_OK khi thành công, FORBIDDEN nếu là root, CONFLICT nếu trùng tên, NOT_FOUND/IO_ERROR.
 */
Result resource_rename(int64_t id, const char *name) {
    if (id <= 0 || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }

    /* Bước 1: Đọc tài nguyên hiện tại; nếu parent_id == 0 (tức là root) thì cấm đổi tên. */
    Resource current;
    Result r = resource_get(id, &current);
    if (r != RESULT_OK) {
        return r;
    }
    if (current.parent_id == 0) {
        return FORBIDDEN;
    }

    /* Bước 2: Cập nhật duy nhất cột `name` trong bảng `resources`. */
    const char *sql = "UPDATE resources SET name = ? WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, id);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        r = RESULT_OK;
    } else if (step == SQLITE_CONSTRAINT) {
        r = CONFLICT;
    } else {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Kiểm tra tên `(parent_id, name)` chưa tồn tại trong DB rồi đặt chỗ (reserve) trong RAM.
 *
 * [Caller]:
 * - dispatch_resource() gọi trước MKDIR, RENAME, MOVE (và release ngay sau khi xong).
 * - Module upload (Hoàng) hoặc copy (Ngày 4) gọi lúc bắt đầu để giữ chỗ tên trong suốt quá trình truyền file.
 *
 * @return RESULT_OK nếu đặt chỗ thành công, CONFLICT nếu tên đã có trong DB hoặc đang bị client khác giữ.
 */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id) {
    if (parent_id <= 0 || client_id < 0 || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }

    /* Bước 1: Kiểm tra thư mục cha tồn tại và đúng là DIR. */
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* Bước 2: Kiểm tra trong SQLite xem đã có file/thư mục nào trùng `(parent_id, name)` chưa. */
    const char *sql = "SELECT 1 FROM resources WHERE parent_id = ? AND name = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) {
        return CONFLICT; /* Đã có sẵn trong DB. */
    }
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* Bước 3: Chưa có trong DB -> đăng ký giữ chỗ trong bảng RAM của locks.c. */
    return reservation_acquire(parent_id, name, client_id);
}

/**
 * @brief Lưu dòng metadata của 1 file mới vào bảng `resources` sau khi blob đã ghi xong trên đĩa.
 *
 * [Caller]: Module upload (Hoàng) hoặc copy (Ngày 4) gọi sau khi storage_commit_temp() thành công.
 *           Chỉ sau khi hàm này INSERT thành công thì lệnh LIST mới nhìn thấy file mới.
 *
 * @param[in]  input       Thông tin file mới (owner_id, parent_id, name, size, storage_key, sha256, client_id).
 * @param[out] resource_id Nhận ID của file vừa tạo trong bảng `resources`.
 * @return RESULT_OK nếu lưu xong (và tự nhả reservation), CONFLICT/BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result resource_commit_upload(const UploadCommit *input, int64_t *resource_id) {
    /* Bước 1: Kiểm tra đầu vào cơ bản và xác nhận đúng client này đang giữ reservation cho tên file. */
    if (input == NULL || resource_id == NULL || input->owner_id <= 0 || input->parent_id <= 0 ||
        !resource_valid_name(input->name) || input->storage_key == NULL || input->sha256 == NULL ||
        !reservation_owned(input->parent_id, input->name, input->client_id)) {
        return BAD_REQUEST;
    }

    /* Bước 2: Xác nhận thư mục cha vẫn còn tồn tại và là DIR. */
    Resource parent;
    Result r = resource_get(input->parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* Bước 3: Chèn dòng file mới (loại 'FILE', mặc định 'PRIVATE') vào SQLite. */
    const char *sql =
        "INSERT INTO resources(owner_id, parent_id, name, kind, visibility, size, storage_key, sha256) "
        "VALUES(?, ?, ?, 'FILE', 'PRIVATE', ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, input->owner_id);
    sqlite3_bind_int64(stmt, 2, input->parent_id);
    sqlite3_bind_text(stmt, 3, input->name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)input->size);
    sqlite3_bind_text(stmt, 5, input->storage_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, input->sha256, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        *resource_id = sqlite3_last_insert_rowid(db_handle());
        r = RESULT_OK;
    } else if (step == SQLITE_CONSTRAINT) {
        r = CONFLICT;
    } else {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);

    /* Bước 4: Chỉ khi DB đã lưu file xong mới nhả đặt chỗ tên trong RAM. */
    if (r == RESULT_OK) {
        reservation_release(input->parent_id, input->name, input->client_id);
    }
    return r;
}

/**
 * @brief Kiểm tra `node_id` có nằm bên trong cây con có gốc `root_id` hay không
 *        (tính cả trường hợp `node_id == root_id`) bằng cách đi ngược chuỗi `parent_id` lên trên.
 *
 * [Caller]:
 * - dispatch_resource() và resource_move() gọi để chặn chu trình (không cho MOVE thư mục vào chính nó
 *   hoặc vào thư mục con cháu của nó).
 * - lock_busy_tree_checked() và reservation_busy_tree_checked() trong locks.c gọi để xem 1 lock/reservation
 *   có nằm trong cây đang định xóa/di chuyển hay không.
 *
 * @param[in]  node_id ID nút cần kiểm tra (ví dụ: thư mục đích của MOVE hoặc ID đang bị lock).
 * @param[in]  root_id ID nút gốc cần đối chiếu (ví dụ: thư mục đang bị MOVE/DELETE).
 * @param[out] inside  Ghi 1 nếu `node_id` thuộc cây con của `root_id`, ghi 0 nếu không.
 * @return RESULT_OK nếu duyệt xong, NOT_FOUND/BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside) {
    if (node_id <= 0 || root_id <= 0 || inside == NULL) {
        return BAD_REQUEST;
    }
    *inside = 0;

    /* Leo ngược từ `node_id` lên các thư mục cha cho tới khi chạm gốc (parent_id == 0). */
    int64_t current = node_id;
    while (current > 0) {
        if (current == root_id) {
            *inside = 1; /* Đụng đúng `root_id` -> nằm trong cây con! */
            return RESULT_OK;
        }
        Resource res;
        Result r = resource_get(current, &res);
        if (r != RESULT_OK) {
            return r;
        }
        current = res.parent_id;
    }
    return RESULT_OK;
}

/**
 * @brief Di chuyển file hoặc thư mục `id` sang thư mục cha mới `destination_id` trong SQLite.
 *        Chỉ sửa đúng 1 cột `parent_id`; giữ nguyên ID, owner và file blob trên đĩa.
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh MOVE (sau khi đã kiểm quyền
 *           owner + quyền ở 2 thư mục cha + không bị lock + đã reserve tên ở đích).
 *
 * @param[in] id             ID file/thư mục cần di chuyển (cấm di chuyển root).
 * @param[in] destination_id ID thư mục đích (phải là DIR và không nằm trong cây con của `id`).
 * @return RESULT_OK nếu xong, FORBIDDEN (root), BAD_REQUEST (đích sai/tạo chu trình),
 *         CONFLICT (trùng tên ở thư mục đích), NOT_FOUND/IO_ERROR.
 */
Result resource_move(int64_t id, int64_t destination_id) {
    /* Bước 1: Đọc nguồn và đích; cấm di chuyển root, đích bắt buộc phải là DIR. */
    Resource source, destination;
    Result r = resource_get(id, &source);
    if (r != RESULT_OK) {
        return r;
    }
    r = resource_get(destination_id, &destination);
    if (r != RESULT_OK) {
        return r;
    }
    if (source.parent_id == 0) {
        return FORBIDDEN;
    }
    if (destination.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* Bước 2: Chống chu trình — không cho di chuyển thư mục vào chính nó hoặc vào con cháu của nó. */
    int cycle = 0;
    r = resource_is_descendant(destination_id, id, &cycle);
    if (r != RESULT_OK) {
        return r;
    }
    if (cycle) {
        return BAD_REQUEST;
    }

    /* Nếu đích chính là cha hiện tại thì không cần sửa DB. */
    if (source.parent_id == destination_id) {
        return RESULT_OK;
    }

    /* Bước 3: Cập nhật cột `parent_id` trong bảng `resources`. */
    const char *sql = "UPDATE resources SET parent_id = ? WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, destination_id);
    sqlite3_bind_int64(stmt, 2, id);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        r = RESULT_OK;
    } else if (sqlite3_errcode(db_handle()) == SQLITE_CONSTRAINT) {
        r = CONFLICT; /* Trùng tên với mục khác đã có ở thư mục đích. */
    } else {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);
    return r;
}

/* Helper nội bộ của resource_delete(): hoàn tác transaction và trả lại blob từ trash nếu là FILE. */
static Result delete_rollback_and_restore(sqlite3 *db, const Resource *res) {
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (res->kind == RESOURCE_FILE && storage_restore_blob(res->storage_key) != RESULT_OK) {
        /* Hiếm gặp: DB đã rollback nhưng không đưa được file từ trash về blobs -> báo lỗi nặng. */
        fatal_storage_error = 1;
    }
    return IO_ERROR;
}

/**
 * @brief Xóa 1 file hoặc 1 thư mục rỗng (cấm xóa root; thư mục còn con trả CONFLICT).
 *        Với FILE, dời tạm blob vào `storage/trash/` trước khi DELETE trong SQLite để nếu DB lỗi
 *        thì vẫn khôi phục lại được blob gốc; chỉ sau khi COMMIT xong mới xóa hẳn file trong trash.
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh DELETE (sau khi đã kiểm quyền
 *           owner + quyền ở cha + không bị lock/reservation).
 *           Nếu là thư mục và trả RESULT_OK, caller tự đưa cwd_id của mọi client đang đứng trong
 *           thư mục đó về lại root_id.
 *
 * @param[in]  id              ID file/thư mục cần xóa.
 * @param[out] cleanup_pending Ghi 1 nếu xóa DB đã xong nhưng xóa file trong trash gặp lỗi (sẽ dọn lúc restart).
 * @return RESULT_OK khi xóa xong, FORBIDDEN (root), CONFLICT (thư mục không rỗng), NOT_FOUND/IO_ERROR.
 */
Result resource_delete(int64_t id, int *cleanup_pending) {
    if (cleanup_pending == NULL) {
        return BAD_REQUEST;
    }
    *cleanup_pending = 0;

    /* Bước 1: Đọc thông tin tài nguyên; cấm xóa thư mục gốc root (`parent_id == 0`). */
    Resource res;
    Result r = resource_get(id, &res);
    if (r != RESULT_OK) {
        return r;
    }
    if (res.parent_id == 0) {
        return FORBIDDEN;
    }

    /* Bước 2: Mở transaction SQLite để đảm bảo kiểm tra rỗng và xóa metadata đi liền nhau. */
    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }

    /* Bước 3: Xử lý riêng theo loại tài nguyên (DIR vs FILE). */
    if (res.kind == RESOURCE_DIR) {
        /* Ngày 4 chỉ cho xóa thư mục rỗng -> kiểm tra xem còn mục con nào có parent_id == id không. */
        sqlite3_stmt *check = NULL;
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM resources WHERE parent_id = ? LIMIT 1", -1,
                               &check, NULL) != SQLITE_OK) {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            return IO_ERROR;
        }
        sqlite3_bind_int64(check, 1, id);
        int step = sqlite3_step(check);
        sqlite3_finalize(check);

        if (step == SQLITE_ROW) {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            return CONFLICT; /* Thư mục vẫn còn file/thư mục con -> không cho xóa. */
        }
        if (step != SQLITE_DONE) {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            return IO_ERROR;
        }
    } else {
        /* Với FILE: chuyển tạm blob sang `storage/trash/` trước khi chạy DELETE SQL. */
        r = storage_trash_blob(res.storage_key);
        if (r != RESULT_OK) {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            return r;
        }
    }

    /* Bước 4: Xóa dòng trong bảng `resources` rồi COMMIT transaction.
     * Nếu bước DELETE hoặc COMMIT lỗi -> rollback DB và khôi phục lại blob từ trash về blobs/. */
    sqlite3_stmt *del = NULL;
    if (sqlite3_prepare_v2(db, "DELETE FROM resources WHERE id = ?", -1, &del, NULL) != SQLITE_OK) {
        return delete_rollback_and_restore(db, &res);
    }
    sqlite3_bind_int64(del, 1, id);
    int step = sqlite3_step(del);
    sqlite3_finalize(del);

    if (step != SQLITE_DONE || sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        return delete_rollback_and_restore(db, &res);
    }

    /* Bước 5: Metadata đã xóa xong -> xóa hẳn file trong `storage/trash/`.
     * Nếu unlink lỗi, vẫn coi xóa thành công nhưng đặt `*cleanup_pending = 1` để lần restart sau dọn tiếp. */
    if (res.kind == RESOURCE_FILE && storage_remove_trash(res.storage_key) != RESULT_OK) {
        *cleanup_pending = 1;
    }
    return RESULT_OK;
}
