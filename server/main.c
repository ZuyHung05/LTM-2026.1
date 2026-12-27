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
 * @brief Tìm đường dẫn mặc định tới `database/schema.sql` nằm cạnh file thực thi.
 *
 * @param[in]  argv0  Đường dẫn lệnh khởi chạy chương trình (`argv[0]`).
 * @param[out] out    Bộ đệm nhận đường dẫn kết quả (thuộc caller).
 * @param[in]  size   Kích thước bộ đệm `out` tính theo byte.
 */
static void find_schema_path(const char *argv0, char *out, size_t size) {
    const char *slash = strrchr(argv0, '/');
    if (slash != NULL) {
        snprintf(out, size, "%.*s/database/schema.sql", (int)(slash - argv0), argv0);
    } else {
        snprintf(out, size, "database/schema.sql");
    }
}

/**
 * @brief Đổi chuỗi cổng thành số trong khoảng 1..65535.
 *
 * @param[in] text  Chuỗi cổng lấy từ dòng lệnh.
 * @return Số cổng nếu hợp lệ; -1 nếu rỗng, có ký tự thừa hoặc ngoài khoảng.
 */
static int parse_port(const char *text) {
    char *end = NULL;
    long value = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || value < 1 || value > 65535) return -1;
    return (int)value;
}

/**
 * @brief Điểm vào chính của TCP File Server: khởi tạo socket, SQLite, storage và chạy `select()`.
 *
 * Cách chạy: `./file_server [port] [db_path] [schema_path]`.
 *
 * @param[in] argc  Số lượng tham số dòng lệnh.
 * @param[in] argv  Mảng chuỗi tham số dòng lệnh.
 * @return 0 khi dừng sạch bởi SIGINT/SIGTERM; 1 khi tham số, socket, DB hoặc storage lỗi.
 */
int main(int argc, char **argv) {
    int port = 1234;
    if (argc >= 2) {
        port = parse_port(argv[1]); /* Đổi chuỗi cổng sang số 1..65535 (-1 nếu sai). */
    }
    if (port < 0) {
        fprintf(stderr, "Port khong hop le\n");
        return 1;
    }

    const char *db_path = "file_server.db";
    if (argc >= 3) {
        db_path = argv[2];
    }
    char default_schema[512];
    find_schema_path(argv[0], default_schema, sizeof(default_schema)); /* Tìm đường dẫn database/schema.sql cạnh file chạy. */
    const char *schema_path = default_schema;
    if (argc >= 4) {
        schema_path = argv[3];
    }

    /* 1. Tạo TCP socket lắng nghe (non-blocking + SO_REUSEADDR). */
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (listen_fd >= FD_SETSIZE) {
        fprintf(stderr, "listener fd exceeds FD_SETSIZE\n");
        close(listen_fd);
        return 1;
    }
    /* SO_REUSEADDR: khởi động lại server ngay được, không phải chờ cổng cũ hết TIME_WAIT. */
    if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0 ||
        set_nonblocking(listen_fd) < 0) { /* Bật cờ O_NONBLOCK để accept() không bao giờ chặn server. */
        perror("listener setup");
        close(listen_fd);
        return 1;
    }

    /* INADDR_ANY: nhận kết nối từ mọi card mạng. htons/htonl đổi số sang thứ tự byte của mạng. */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(listen_fd, MAX_CLIENTS) < 0) {
        perror("bind/listen");
        close(listen_fd);
        return 1;
    }

    /* 2. Khởi tạo bảng client, mở SQLite và tạo thư mục lưu file. */
    clients_init(); /* Reset toàn bộ 30 slot client về trống (fd = -1). */
    if (db_open(db_path, schema_path) < 0 || /* Mở SQLite, bật WAL/FK và chạy schema.sql. */
        storage_init() != RESULT_OK) {       /* Tạo sẵn thư mục storage/, storage/tmp/, storage/blobs/. */
        close(listen_fd);
        db_close(); /* Đóng kết nối SQLite an toàn. */
        return 1;
    }

    printf("Listening on %d\n", port);
    fflush(stdout);

    /* 3. Chạy vòng lặp select() phục vụ nhiều client; thoát ra thì đóng sạch. */
    int status = run_server_loop(listen_fd); /* Vòng sự kiện select() phục vụ tối đa 30 client tới khi dừng. */
    close(listen_fd);
    db_close(); /* Đóng SQLite trước khi kết thúc tiến trình. */
    if (status < 0) {
        return 1;
    }
    return 0;
}
