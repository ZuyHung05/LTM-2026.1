#include "acl.h"
#include "../database/db.h"
#include "../resources/resource.h"
#include <sqlite3.h>

/**
 * @brief Đổi hành động (`Action`) sang tập bit quyền (`PERM_R=4, PERM_W=2, PERM_X=1`) cần có.
 *
 * [Caller]: Hàm acl_can() bên dưới gọi để biết thao tác này đòi hỏi những quyền nào.
 *
 * @return Bitmask quyền yêu cầu (> 0), hoặc 0 nếu action không hợp lệ.
 */
static int action_to_perm(Action action) {
    switch (action) {
    case ACTION_READ:
    case ACTION_COPY:
        return PERM_R; /* Chỉ cần quyền đọc (r = 4). */
    case ACTION_TRAVERSE:
        return PERM_X; /* Chỉ cần quyền đi vào/duyệt qua thư mục (x = 1). */
    case ACTION_LIST:
        return PERM_R | PERM_X; /* Xem danh sách con cần vừa vào được (x) vừa đọc được (r). */
    case ACTION_WRITE:
    case ACTION_RENAME:
    case ACTION_DELETE:
    case ACTION_MOVE:
    case ACTION_SHARE:
        return PERM_W; /* Các thao tác sửa/xóa/chia sẻ cần quyền ghi (w = 2). */
    case ACTION_CREATE:
        return PERM_W | PERM_X; /* Tạo mục mới trong thư mục cha cần cả ghi (w) và duyệt (x). */
    default:
        return 0;
    }
}

/**
 * @brief Kiểm tra quyền TRỰC TIẾP của `user` ngay tại 1 tài nguyên `resource` (chưa xét thư mục cha).
 *        Quy tắc 3 chế độ hiển thị:
 *        - Owner (`resource->owner_id == user`): có toàn quyền tại chính tài nguyên này.
 *        - PRIVATE: chỉ owner được phép, mọi user khác bị FORBIDDEN.
 *        - PUBLIC : mọi user đều có quyền đọc (`r`); nếu là thư mục (DIR) có thêm quyền duyệt (`x`).
 *                   Không tự cấp quyền ghi (`w`).
 *        - SHARED : tra bảng `acl` trong SQLite lấy cột `permissions` của cặp `(resource_id, user_id)`.
 *
 * [Caller]: Hàm acl_can() bên dưới gọi cho chính tài nguyên đích và cho từng thư mục cha phía trên.
 *
 * @param[in] user     ID người dùng đang thao tác.
 * @param[in] resource Bản ghi tài nguyên cần kiểm tra.
 * @param[in] required Bitmask quyền yêu cầu (ví dụ PERM_R | PERM_X).
 * @return RESULT_OK nếu đủ quyền, FORBIDDEN nếu thiếu quyền, IO_ERROR nếu SQLite lỗi.
 */
static Result local_permission(int64_t user, const Resource *resource, int required) {
    /* 1. Chủ sở hữu có đầy đủ quyền ngay trên tài nguyên của mình. */
    if (resource->owner_id == user) {
        return RESULT_OK;
    }

    /* 2. Tài nguyên PRIVATE -> người khác bị cấm tuyệt đối. */
    if (resource->visibility == PRIVATE) {
        return FORBIDDEN;
    }

    /* 3. Tài nguyên PUBLIC -> chỉ cấp quyền đọc (và duyệt nếu là thư mục). */
    if (resource->visibility == PUBLIC) {
        int granted = (resource->kind == RESOURCE_DIR) ? (PERM_R | PERM_X) : PERM_R;
        /* Phép AND bit: (granted & required) == required nghĩa là có đủ tất cả bit yêu cầu. */
        return ((granted & required) == required) ? RESULT_OK : FORBIDDEN;
    }

    /* 4. Tài nguyên SHARED -> truy vấn bảng `acl` xem user này được cấp những bit quyền nào. */
    const char *sql = "SELECT permissions FROM acl WHERE resource_id = ? AND user_id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, resource->id);
    sqlite3_bind_int64(stmt, 2, user);

    int step = sqlite3_step(stmt);
    Result result = IO_ERROR;
    if (step == SQLITE_ROW) {
        int granted = sqlite3_column_int(stmt, 0);
        result = ((granted & required) == required) ? RESULT_OK : FORBIDDEN;
    } else if (step == SQLITE_DONE) {
        /* Không có dòng nào trong bảng acl cấp quyền cho user này -> từ chối. */
        result = FORBIDDEN;
    }
    sqlite3_finalize(stmt);
    return result;
}

/**
 * @brief Cổng kiểm tra quyền tập trung cho toàn bộ File Server: kiểm tra `user_id` có được làm
 *        `action` trên `resource_id` hay không (gồm cả quyền tại đích lẫn quyền đi qua các thư mục cha).
 *
 * [Caller]:
 * - dispatch_resource() và list_visit() trong command.c gọi trước mọi lệnh CWD, LIST, MKDIR,
 *   RENAME, DELETE, MOVE, COPY.
 * - copy_start() trong copy.c gọi trước khi bắt đầu copy file.
 *
 * @param[in] user_id     ID user lấy từ phiên đăng nhập c->user_id.
 * @param[in] resource_id ID file/thư mục cần thao tác.
 * @param[in] action      Loại thao tác (ACTION_LIST, ACTION_TRAVERSE, ACTION_CREATE, ACTION_RENAME...).
 * @return RESULT_OK nếu được phép, FORBIDDEN nếu không có quyền, NOT_FOUND nếu ID không tồn tại.
 */
Result acl_can(int64_t user_id, int64_t resource_id, Action action) {
    if (user_id <= 0 || resource_id <= 0) {
        return BAD_REQUEST;
    }

    /* Bước 1: Đọc thông tin tài nguyên từ SQLite (nếu không tồn tại trả NOT_FOUND ngay). */
    Resource resource;
    Result r = resource_get(resource_id, &resource);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 2: Đổi hành động sang bitmask quyền.
     * Riêng RENAME, DELETE, MOVE, SHARE bắt buộc phải là chủ sở hữu (owner) mới được phép. */
    int required = action_to_perm(action);
    if (required == 0) {
        return FORBIDDEN;
    }
    if ((action == ACTION_RENAME || action == ACTION_DELETE || action == ACTION_MOVE ||
         action == ACTION_SHARE) &&
        resource.owner_id != user_id) {
        return FORBIDDEN;
    }

    /* Bước 3: Kiểm tra quyền ngay tại chính tài nguyên đích. */
    r = local_permission(user_id, &resource, required);
    if (r != RESULT_OK) {
        return r;
    }

    /* Nếu đích là thư mục gốc `root` của chính mình -> xong luôn, không có cha để kiểm. */
    if (resource.parent_id == 0 && resource.owner_id == user_id) {
        return RESULT_OK;
    }
    /* Nếu người khác truy cập trực tiếp vào 1 mục SHARED/PUBLIC -> đây là điểm bắt đầu (mount point),
     * không cần bắt user phải có quyền trên các thư mục PRIVATE phía trên nó. */
    if (resource.owner_id != user_id && resource.visibility != PRIVATE) {
        return RESULT_OK;
    }

    /* Bước 4: Đi ngược chuỗi `parent_id` lên trên, đảm bảo user có quyền duyệt (`PERM_X`)
     * trên mọi thư mục cha cho tới khi chạm `root` của mình hoặc một thư mục được chia sẻ hợp lệ. */
    int64_t parent_id = resource.parent_id;
    while (parent_id > 0) {
        Resource parent;
        r = resource_get(parent_id, &parent);
        if (r != RESULT_OK) {
            return r;
        }
        if (parent.kind != RESOURCE_DIR) {
            return FORBIDDEN;
        }
        r = local_permission(user_id, &parent, PERM_X);
        if (r != RESULT_OK) {
            return r;
        }
        /* Dừng khi đã về tới `root` của chính user, hoặc tới thư mục cha được share/public của người khác. */
        if ((parent.owner_id == user_id && parent.parent_id == 0) ||
            (parent.owner_id != user_id && parent.visibility != PRIVATE)) {
            return RESULT_OK;
        }
        parent_id = parent.parent_id;
    }
    return FORBIDDEN;
}
