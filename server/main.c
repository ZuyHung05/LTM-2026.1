#include "database/db.h"
#include "io/io_multiplexing.h"
#include "net/client.h"
#include "resources/storage.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

/**
 * @brief tạo TCP listener, mở SQLite rồi chạy event loop.
 * Đầu vào: argv tùy chọn gồm port, đường dẫn DB và đường dẫn schema.
 * Port mặc định 1234; schema mặc định nằm cạnh executable.
 * Đầu ra: 0 khi dừng bình thường, 1 khi tham số/socket/DB/loop lỗi.
 * main sở hữu listener và DB; loop sở hữu các client được accept.
 * @param[in] argc số đối số dòng lệnh.
 * @param[in] argv mảng đối số dòng lệnh.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int main(int argc, char **argv) {
    if (argc > 4) {
        fprintf(stderr, "Usage: %s [port] [db_path] [schema_path]\n", argv[0]);
        return 1;
    }

    /* Bước 1: kiểm port trước khi mở bất kỳ tài nguyên nào. */
    long port = 1234;
    if (argc >= 2) {
        char *end = NULL;
        errno = 0;
        port = strtol(argv[1], &end, 10);
        if (errno != 0 || end == argv[1] || *end != '\0' || port < 1 || port > 65535) {
            fprintf(stderr, "Port không hợp lệ\n");
            return 1;
        }
    }

    /* Bước 2: chọn DB và schema. Dùng thư mục của executable thay vì cwd. */
    const char *db_path = "file_server.db";
    if (argc >= 3) {
        db_path = argv[2];
    }
    char default_schema[4096];
    const char *slash = strrchr(argv[0], '/');
    size_t directory_length = 0;
    if (slash != NULL) {
        directory_length = (size_t)(slash - argv[0]);
    }
    if (directory_length + sizeof("/database/schema.sql") > sizeof(default_schema)) {
        fprintf(stderr, "Đường dẫn executable quá dài\n");
        return 1;
    }
    if (slash != NULL) {
        memcpy(default_schema, argv[0], directory_length);
        snprintf(default_schema + directory_length, sizeof(default_schema) - directory_length,
                 "/database/schema.sql");
    } else {
        snprintf(default_schema, sizeof(default_schema), "database/schema.sql");
    }
    const char *schema_path = default_schema;
    if (argc >= 4) {
        schema_path = argv[3];
    }

    /* Bước 3: listener non-blocking để accept không chặn event loop. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int reuse_address = 1;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons((unsigned short)port);
    if (fd >= FD_SETSIZE ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse_address, sizeof(reuse_address)) < 0 ||
        set_nonblocking(fd) < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        listen(fd, MAX_CLIENTS) < 0) {
        perror("listener");
        close(fd);
        return 1;
    }

    /* Bước 4: mở metadata trước khi chấp nhận lệnh của client. */
    clients_init();
    if (db_open(db_path, schema_path) < 0) {
        close(fd);
        return 1;
    }
    if (storage_init() != RESULT_OK) {
        fprintf(stderr, "Storage init failed\n");
        close(fd);
        db_close();
        return 1;
    }
    if (storage_recover_trash() != RESULT_OK) {
        fprintf(stderr, "Storage recovery failed\n");
        close(fd);
        db_close();
        return 1;
    }
    printf("Listening on %ld\n", port);
    fflush(stdout);

    /* Bước 5: loop dọn client; main đóng listener và DB sau khi loop dừng. */
    int result = run_server_loop(fd);
    close(fd);
    db_close();
    if (result < 0) {
        return 1;
    }
    return 0;
}
