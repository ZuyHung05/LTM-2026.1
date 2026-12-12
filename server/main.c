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

/* Tìm file database/schema.sql nằm cạnh file thực thi file_server. */
static void find_schema_path(const char *argv0, char *out, size_t size) {
    const char *slash = strrchr(argv0, '/');
    if (slash != NULL) {
        snprintf(out, size, "%.*s/database/schema.sql", (int)(slash - argv0), argv0);
    } else {
        snprintf(out, size, "database/schema.sql");
    }
}

/* Cách chạy: ./file_server [port] [db_path] [schema_path] */
int main(int argc, char **argv) {
    int port = (argc >= 2) ? atoi(argv[1]) : 1234;
    if (port < 1 || port > 65535) {
        fprintf(stderr, "Port khong hop le\n");
        return 1;
    }

    const char *db_path = (argc >= 3) ? argv[2] : "file_server.db";
    char default_schema[512];
    find_schema_path(argv[0], default_schema, sizeof(default_schema));
    const char *schema_path = (argc >= 4) ? argv[3] : default_schema;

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
    if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0 ||
        set_nonblocking(listen_fd) < 0) {
        perror("listener setup");
        close(listen_fd);
        return 1;
    }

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
    clients_init();
    if (db_open(db_path, schema_path) < 0 || storage_init() != RESULT_OK) {
        close(listen_fd);
        db_close();
        return 1;
    }

    printf("Listening on %d\n", port);
    fflush(stdout);

    /* 3. Chạy vòng lặp select() phục vụ nhiều client; thoát ra thì đóng sạch. */
    int status = run_server_loop(listen_fd);
    close(listen_fd);
    db_close();
    return (status < 0) ? 1 : 0;
}
