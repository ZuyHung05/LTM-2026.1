#include "database/db.h"
#include "io/io_multiplexing.h"
#include "net/client.h"
#include "resources/storage.h"
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

/**
 * @brief Tạo đường dẫn file schema.sql mặc định nằm cùng thư mục với file thực thi file_server.
 *
 * [Caller]: Hàm main() bên dưới gọi khi người dùng không truyền tham số thứ 3 (`schema_path`).
 *           Ví dụ: nếu chạy `./server/file_server`, hàm ghép thành `./server/database/schema.sql`
 *           để dù đứng ở thư mục nào chạy server vẫn tìm thấy file schema.sql.
 *
 * @param[in]  argv0 Chuỗi lệnh thực thi (argv[0]).
 * @param[out] out   Mảng ký tự nhận đường dẫn kết quả.
 * @param[in]  cap   Kích thước tối đa của mảng `out`.
 */
static void default_schema_path(const char *argv0, char *out, size_t cap) {
    /* Tìm dấu '/' cuối cùng để tách phần thư mục chứa file thực thi. */
    const char *slash = strrchr(argv0, '/');
    if (slash != NULL) {
        int dir_len = (int)(slash - argv0);
        snprintf(out, cap, "%.*s/database/schema.sql", dir_len, argv0);
    } else {
        /* Không có dấu '/' -> đang chạy ngay trong thư mục server/. */
        snprintf(out, cap, "database/schema.sql");
    }
}

/**
 * @brief Điểm vào chính của File Server: mở TCP socket, mở SQLite và chạy event loop select().
 *
 * [Caller]: Hệ điều hành gọi khi người dùng chạy `./file_server [port] [db_path] [schema_path]`.
 *           Mặc định: port = 1234, db_path = "file_server.db", schema nằm cạnh file_server.
 *
 * @return 0 nếu dừng bình thường (SIGINT/SIGTERM), 1 nếu có lỗi khởi tạo hoặc lỗi vòng lặp.
 */
int main(int argc, char **argv) {
    if (argc > 4) {
        fprintf(stderr, "Usage: %s [port] [db_path] [schema_path]\n", argv[0]);
        return 1;
    }

    /* Bước 1: Đọc cổng lắng nghe từ argv[1] (nếu có) và kiểm tra nằm trong khoảng 1..65535. */
    long port = 1234;
    if (argc >= 2) {
        char *end = NULL;
        port = strtol(argv[1], &end, 10);
        if (end == argv[1] || *end != '\0' || port < 1 || port > 65535) {
            fprintf(stderr, "Port không hợp lệ\n");
            return 1;
        }
    }

    /* Bước 2: Xác định đường dẫn file SQLite (argv[2]) và file schema.sql (argv[3]). */
    const char *db_path = (argc >= 3) ? argv[2] : "file_server.db";
    char schema_buf[4096];
    default_schema_path(argv[0], schema_buf, sizeof(schema_buf));
    const char *schema_path = (argc >= 4) ? argv[3] : schema_buf;

    /* Bước 3: Tạo TCP socket lắng nghe, bật SO_REUSEADDR (tránh lỗi kẹt port khi restart),
     * đặt chế độ non-blocking rồi bind() vào mọi địa chỉ mạng (INADDR_ANY) và listen(). */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("socket");
        return 1;
    }

    int reuse = 1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);

    if (listener >= FD_SETSIZE ||
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0 ||
        set_nonblocking(listener) < 0 ||
        bind(listener, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(listener, MAX_CLIENTS) < 0) {
        perror("listener");
        close(listener);
        return 1;
    }

    /* Bước 4: Khởi tạo mảng 30 slot client, mở SQLite (nạp schema nếu DB mới) và tạo thư mục lưu file. */
    clients_init();
    if (db_open(db_path, schema_path) < 0) {
        close(listener);
        return 1;
    }
    if (storage_init() != RESULT_OK || storage_recover_trash() != RESULT_OK) {
        fprintf(stderr, "Storage init failed\n");
        close(listener);
        db_close();
        return 1;
    }

    printf("Listening on %ld\n", port);
    fflush(stdout);

    /* Bước 5: Chuyển quyền điều khiển vào vòng lặp select() phục vụ nhiều client.
     * Khi vòng lặp thoát (Ctrl+C hoặc SIGTERM), đóng socket lắng nghe và đóng SQLite sạch sẽ. */
    int status = run_server_loop(listener);
    close(listener);
    db_close();
    return (status < 0) ? 1 : 0;
}
