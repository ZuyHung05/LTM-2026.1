/**
 * @file client.c
 * @brief Client dòng lệnh: gõ lệnh, gửi frame REQUEST, nhận và in frame RESPONSE.
 *
 * Cách chạy: ./client <IPAddress> <PortNumber>
 */
#include "../server/protocol/frame.h"
#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <errno.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define LINE_SIZE 1024

/**
 * @brief Gửi đủ `len` byte vì `send()` trên TCP có thể chỉ gửi một phần.
 *
 * @param[in] fd    Socket TCP đã kết nối tới server.
 * @param[in] data  Bộ đệm dữ liệu nguồn cần gửi.
 * @param[in] len   Số byte cần gửi đủ.
 * @return 0 nếu gửi đủ; -1 nếu gặp lỗi socket hoặc kết nối đóng.
 */
static int send_all(int fd, const void *data, size_t len) {
    const char *p = data;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/**
 * @brief Nhận đủ `len` byte vì TCP là dòng byte, `recv()` có thể trả thiếu.
 *
 * @param[in]  fd    Socket TCP đã kết nối tới server.
 * @param[out] data  Bộ đệm nhận dữ liệu (thuộc caller, đủ `len` byte).
 * @param[in]  len   Số byte cần nhận đủ.
 * @return 0 nếu nhận đủ; -1 nếu lỗi hoặc server đóng kết nối.
 */
static int recv_all(int fd, void *data, size_t len) {
    char *p = data;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/**
 * @brief Tách từ tiếp theo theo dấu cách, đồng thời dời `*s` tới ngay sau từ đó.
 *
 * @param[in,out] s    Con trỏ chuỗi đầu vào (được cập nhật trỏ tới phần còn lại).
 * @param[out]    out  Bộ đệm nhận từ tách được (thuộc caller).
 * @param[in]     cap  Kích thước bộ đệm `out` tính theo byte.
 * @return 1 nếu tách được một từ hợp lệ; 0 nếu hết chuỗi hoặc từ dài quá `cap - 1`.
 */
static int take_token(char **s, char *out, size_t cap) {
    while (**s == ' ') (*s)++;
    size_t n = strcspn(*s, " ");
    if (n == 0 || n >= cap) return 0;
    memcpy(out, *s, n);
    out[n] = '\0';
    *s += n;
    if (**s == ' ') (*s)++;
    return 1;
}

/**
 * @brief Đổi một dòng người dùng gõ thành tham số JSON của lệnh.
 *
 * Tên file là phần còn lại của dòng nên có thể chứa dấu cách.
 *
 * @param[in]  cmd   Tên lệnh giao thức, ví dụ `MKDIR`.
 * @param[in]  rest  Phần còn lại của dòng sau tên lệnh.
 * @param[out] args  Object JSON nhận tham số.
 * @return 1 nếu đúng cú pháp; 0 nếu thiếu tham số hoặc lệnh lạ.
 */
static int build_args(const char *cmd, char *rest, cJSON *args) {
    char a[LINE_SIZE], b[LINE_SIZE];

    if (strcmp(cmd, "PING") == 0 || strcmp(cmd, "LOGOUT") == 0 ||
        strcmp(cmd, "GET_PROFILE") == 0 || strcmp(cmd, "LIST_SHARED") == 0 ||
        strcmp(cmd, "LIST_PUBLIC") == 0) {
        return 1;
    }
    if (strcmp(cmd, "LIST") == 0) { /* LIST [after_id] */
        if (take_token(&rest, a, sizeof(a))) cJSON_AddNumberToObject(args, "after_id", atoll(a));
        return 1;
    }
    if (strcmp(cmd, "MKDIR") == 0 || strcmp(cmd, "SEARCH") == 0) {
        if (strcmp(cmd, "MKDIR") == 0) {
            cJSON_AddStringToObject(args, "name", rest);
        } else {
            cJSON_AddStringToObject(args, "query", rest);
        }
        return rest[0] != '\0';
    }
    if (strcmp(cmd, "UPDATE_PROFILE") == 0) {
        cJSON_AddStringToObject(args, "display_name", rest);
        return 1;
    }

    /* Các lệnh còn lại đều có ít nhất một tham số đứng đầu. */
    if (!take_token(&rest, a, sizeof(a))) return 0;
    if (strcmp(cmd, "REGISTER") == 0 || strcmp(cmd, "LOGIN") == 0) {
        cJSON_AddStringToObject(args, "username", a);
        cJSON_AddStringToObject(args, "password", rest);
        return rest[0] != '\0';
    }
    if (strcmp(cmd, "CHANGE_PASSWORD") == 0) {
        cJSON_AddStringToObject(args, "old_password", a);
        cJSON_AddStringToObject(args, "new_password", rest);
        return rest[0] != '\0';
    }
    cJSON_AddNumberToObject(args, "id", atoll(a));
    if (strcmp(cmd, "CWD") == 0 || strcmp(cmd, "DELETE") == 0 ||
        strcmp(cmd, "GET_ACL") == 0)
        return 1;
    if (strcmp(cmd, "RENAME") == 0) {
        cJSON_AddStringToObject(args, "name", rest);
        return rest[0] != '\0';
    }
    if (strcmp(cmd, "MOVE") == 0 || strcmp(cmd, "COPY") == 0) {
        if (!take_token(&rest, b, sizeof(b))) return 0;
        cJSON_AddNumberToObject(args, "dest_parent_id", atoll(b));
        return 1;
    }
    if (strcmp(cmd, "REVOKE") == 0) {
        cJSON_AddStringToObject(args, "username", rest);
        return rest[0] != '\0';
    }
    if (strcmp(cmd, "SET_VISIBILITY") == 0) { /* SET_VISIBILITY <id> <visibility> [1..7] */
        if (!take_token(&rest, b, sizeof(b))) {
            return 0;
        }
        cJSON_AddStringToObject(args, "visibility", b);
        if (rest[0] != '\0') {
            cJSON_AddNumberToObject(args, "permissions", atoi(rest));
        }
        return 1;
    }
    if (strcmp(cmd, "GRANT") == 0) { /* GRANT <id> <username> <1..7> */
        if (!take_token(&rest, b, sizeof(b))) return 0;
        cJSON_AddStringToObject(args, "username", b);
        cJSON_AddNumberToObject(args, "permissions", atoi(rest));
        return 1;
    }
    return 0;
}

/**
 * @brief Gửi một frame TLP gồm 5 byte header (type + độ dài big-endian) và `len` byte payload.
 *
 * @param[in] fd       Socket TCP đã kết nối.
 * @param[in] type     Loại frame TLP (`REQUEST..FILE_END`).
 * @param[in] payload  Vùng dữ liệu cần gửi (có thể NULL nếu `len == 0`).
 * @param[in] len      Số byte payload.
 * @return 0 nếu gửi đủ cả header và payload; -1 nếu lỗi socket.
 */
static int send_frame(int fd, uint8_t type, const void *payload, uint32_t len) {
    uint8_t header[HEADER_SIZE];
    frame_header(header, type, len); /* Đóng 5B header TLP (1B type + 4B độ dài big-endian). */
    if (send_all(fd, header, HEADER_SIZE) < 0 || /* Gửi lặp cho tới khi đủ 5B header. */
        send_all(fd, payload, len) < 0) {        /* Gửi nối tiếp cho tới khi đủ `len` byte payload. */
        return -1;
    }
    return 0;
}

/**
 * @brief Nhận một frame TLP vào `buf` và tự động gắn ký tự kết thúc `'\0'` ở cuối.
 *
 * @param[in]  fd   Socket TCP đã kết nối.
 * @param[out] buf  Bộ đệm nhận payload ít nhất `DATA_MAX + 1` byte (thuộc caller).
 * @param[out] len  Nhận số byte payload của frame (thuộc caller).
 * @return Loại frame (`1..4`) nếu nhận đủ; -1 nếu mất kết nối hoặc độ dài vượt `DATA_MAX`.
 */
static int recv_frame(int fd, char *buf, uint32_t *len) {
    uint8_t header[HEADER_SIZE];
    if (recv_all(fd, header, HEADER_SIZE) < 0) return -1; /* Đọc đủ 5B header TLP từ dòng TCP. */
    memcpy(len, header + 1, 4);
    *len = ntohl(*len);
    if (*len > DATA_MAX || recv_all(fd, buf, *len) < 0) return -1; /* Đọc đủ `len` byte payload vào `buf`. */
    buf[*len] = '\0';
    return header[0];
}

/**
 * @brief Gửi một lệnh điều khiển `REQUEST {cmd, args}` theo khung TLP và chờ nhận đúng một `RESPONSE`.
 *
 * Luồng xử lý 4 bước:
 * 1. Bọc `cmd` và `args` thành object JSON `{"cmd": "...", "args": {...}}`.
 * 2. Chuyển object JSON thành chuỗi gọn (không xuống dòng) rồi giải phóng cây `cJSON`
 *    (bao gồm luôn `args` vì `args` đã được gắn làm node con của `body`).
 * 3. Đóng gói chuỗi JSON vào frame TLP loại `REQUEST` (5 byte header + payload) và gửi qua TCP.
 * 4. Đọc đúng một frame TLP loại `RESPONSE` từ server, in chuỗi JSON ra `stdout` và parse vào `*reply`.
 *
 * @param[in]  fd     Socket TCP đã kết nối tới server.
 * @param[in]  cmd    Tên lệnh giao thức (ví dụ `"LOGIN"`, `"LIST"`, `"MKDIR"`).
 * @param[in]  args   Object JSON tham số (hàm tiếp nhận quyền sở hữu và tự giải phóng; caller không gọi `cJSON_Delete(args)` nữa).
 * @param[out] reply  Nhận đối tượng JSON trả lời đã parse (caller chịu trách nhiệm gọi `cJSON_Delete(*reply)`).
 * @return 0 nếu gửi `REQUEST` và nhận đúng `RESPONSE`; -1 nếu lỗi cấp phát, gửi lỗi hoặc mất kết nối.
 */
static int send_request(int fd, const char *cmd, cJSON *args, cJSON **reply) {
    /* Bước 1: Tạo khung JSON chuẩn {"cmd": cmd, "args": args}. */
    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "cmd", cmd);
    cJSON_AddItemToObject(body, "args", args); /* Chuyển quyền sở hữu `args` vào `body`. */

    /* Bước 2: Serialize sang chuỗi JSON gọn trên heap, rồi hủy ngay `body` (kéo theo giải phóng `args`). */
    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json == NULL) return -1;

    /* Bước 3: Gửi frame TLP loại REQUEST (1 byte type + 4 byte length + payload JSON), sau đó free chuỗi `json`. */
    int failed = send_frame(fd, REQUEST, json, (uint32_t)strlen(json));
    free(json);

    /* Bước 4: Đọc frame trả lời từ server; bắt buộc phải có type == RESPONSE, nếu không coi như lỗi/đứt luồng. */
    char text[DATA_MAX + 1];
    uint32_t len;
    if (failed || recv_frame(fd, text, &len) != RESPONSE) return -1;

    /* In nguyên văn JSON server trả về cho người dùng CLI thấy và parse sang cJSON để caller kiểm tra (như `is_ok`). */
    printf("%s\n", text);
    *reply = cJSON_Parse(text);
    return 0;
}

/**
 * @brief Kiểm tra trường `ok` trong đối tượng JSON RESPONSE có mang giá trị `true` không.
 *
 * @param[in] reply  Đối tượng JSON phản hồi (có thể NULL).
 * @return 1 nếu `ok == true`; 0 trong các trường hợp còn lại.
 */
static int is_ok(const cJSON *reply) {
    return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(reply, "ok"));
}

/**
 * @brief In tiến độ truyền file trên cùng một dòng, mỗi 64 MiB một lần và khi hoàn tất.
 *
 * @param[in] done   Số byte đã truyền xong.
 * @param[in] total  Tổng kích thước tệp tính theo byte.
 */
static void show_progress(uint64_t done, uint64_t total) {
    if (done % (64u * 1024 * 1024) != 0 && done != total) return;
    printf("\r%llu / %llu byte", (unsigned long long)done, (unsigned long long)total);
    if (done == total) printf("\n");
    fflush(stdout);
}

/**
 * @brief Kết thúc phép băm SHA-256 và đóng gói JSON `FILE_END {size, sha256}` vào `json`.
 *
 * @param[in,out] hash  Ngữ cảnh SHA-256 của OpenSSL đã cập nhật đủ dữ liệu.
 * @param[in]     size  Tổng số byte đã băm.
 * @param[out]    json  Bộ đệm nhận chuỗi JSON kết quả (thuộc caller).
 * @param[in]     cap   Kích thước bộ đệm `json` tính theo byte.
 */
static void make_file_end(EVP_MD_CTX *hash, uint64_t size, char *json, size_t cap) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    char hex[2 * EVP_MAX_MD_SIZE + 1] = "";
    EVP_DigestFinal_ex(hash, digest, &len);
    for (unsigned int i = 0; i < len; ++i) snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    snprintf(json, cap, "{\"size\":%llu,\"sha256\":\"%s\"}", (unsigned long long)size, hex);
}

/**
 * @brief Xử lý lệnh `UPLOAD <đường dẫn>`: gửi tệp vào thư mục hiện tại theo từng khúc 64 KiB.
 *
 * @param[in] fd    Socket TCP đã kết nối tới server.
 * @param[in] path  Đường dẫn tệp cục bộ cần tải lên.
 * @return 0 nếu kết nối còn dùng tiếp được; -1 nếu mất kết nối giữa chừng.
 */
static int upload_file(int fd, const char *path) {
    /* 1. Mở file, lấy kích thước và tên (phần sau dấu '/' cuối). */
    struct stat info;
    FILE *file = fopen(path, "rb");
    if (file == NULL || fstat(fileno(file), &info) < 0 || !S_ISREG(info.st_mode)) {
        printf("Khong mo duoc file\n");
        if (file != NULL) fclose(file);
        return 0;
    }
    uint64_t size = (uint64_t)info.st_size, done = 0;
    const char *slash = strrchr(path, '/');

    /* 2. Xin phép gửi; chỉ gửi dữ liệu khi server trả READY. */
    cJSON *args = cJSON_CreateObject(), *reply = NULL;
    const char *file_name = path;
    if (slash != NULL) {
        file_name = slash + 1;
    }
    cJSON_AddStringToObject(args, "name", file_name);
    cJSON_AddNumberToObject(args, "size", (double)size);
    int rc = send_request(fd, "UPLOAD_BEGIN", args, &reply); /* Gửi REQUEST xin upload và nhận RESPONSE READY. */
    int ready = is_ok(reply);                                /* Kiểm trường "ok": true trong JSON phản hồi. */
    cJSON_Delete(reply);
    if (rc < 0 || !ready) {
        fclose(file);
        return rc;
    }

    /* 3. Đọc tới đâu gửi tới đó, đồng thời cộng vào SHA-256. */
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    EVP_DigestInit_ex(hash, EVP_sha256(), NULL);
    char buf[DATA_MAX + 1];
    size_t n;
    while (rc == 0 && (n = fread(buf, 1, DATA_MAX, file)) > 0) {
        EVP_DigestUpdate(hash, buf, n);
        rc = send_frame(fd, FILE_DATA, buf, (uint32_t)n); /* Gửi 1 frame FILE_DATA (5B header + n byte nhị phân). */
        done += n;
        show_progress(done, size); /* In tiến độ tải lên mỗi 64 MiB và lúc hoàn tất. */
    }
    fclose(file);

    /* 4. Báo hết file và chờ server kiểm tra. */
    make_file_end(hash, done, buf, sizeof(buf)); /* Kết thúc SHA-256 và tạo JSON {"size","sha256"}. */
    EVP_MD_CTX_free(hash);
    uint32_t len;
    if (rc < 0 ||
        send_frame(fd, FILE_END, buf, (uint32_t)strlen(buf)) < 0 || /* Gửi frame FILE_END chốt kích thước & hash. */
        recv_frame(fd, buf, &len) != RESPONSE)                      /* Chờ nhận đúng 1 frame RESPONSE cuối từ server. */
        return -1;
    printf("%s\n", buf);
    return 0;
}

/**
 * @brief Xử lý lệnh `DOWNLOAD <id> <đường dẫn>`: tải tệp theo luồng TLP, kiểm tra SHA-256 rồi mới lưu đích.
 *
 * Luồng xử lý 4 bước:
 * 1. Mở sẵn tệp tạm `<path>.part` ở chế độ ghi nhị phân `"wb"` để tránh để lại tệp hỏng nếu tải lỗi giữa chừng.
 * 2. Gửi `REQUEST("DOWNLOAD_BEGIN", {id})` và chờ `RESPONSE`: kiểm tra `ok == true` và lấy kích thước `size`
 *    để hiển thị tiến độ; nếu bị từ chối hoặc lỗi thì xóa ngay `<path>.part`.
 * 3. Lặp gọi `recv_frame()` nhận từng khung `FILE_DATA` (tối đa 64 KiB/khung), vừa ghi ra tệp `.part`
 *    vừa cập nhật băm SHA-256. Nếu đĩa đầy/ghi lỗi vẫn tiếp tục đọc hết luồng để không lệch frame trên socket.
 * 4. Khi gặp frame `FILE_END` từ server, đóng tệp, kết xuất JSON `{"size", "sha256"}` của phía client và
 *    so khớp với payload `FILE_END` server gửi. Chỉ khi khớp hoàn toàn và không có lỗi ghi mới `rename()`
 *    từ `<path>.part` sang `<path>`; ngược lại xóa tệp `.part`.
 *
 * @param[in] fd    Socket TCP đã kết nối tới server.
 * @param[in] id    ID tài nguyên tệp trên server cần tải về.
 * @param[in] path  Đường dẫn lưu tệp đích trên máy client.
 * @return 0 nếu kết nối còn dùng tiếp được (dù tải thành công hay thất bại nghiệp vụ); -1 nếu đứt kết nối giữa chừng.
 */
static int download_file(int fd, int64_t id, const char *path) {
    /* Bước 1: Tạo tệp tạm `<path>.part` trước khi xin tải; không tạo được thì dừng mà vẫn giữ socket. */
    char part[LINE_SIZE + 8];
    snprintf(part, sizeof(part), "%s.part", path);
    FILE *file = fopen(part, "wb");
    if (file == NULL) {
        printf("Khong tao duoc file\n");
        return 0;
    }

    /* Bước 2: Gửi DOWNLOAD_BEGIN {id} để server kiểm tra quyền đọc, giữ khóa LOCK_READ và trả metadata. */
    cJSON *args = cJSON_CreateObject(), *reply = NULL;
    cJSON_AddNumberToObject(args, "id", (double)id);
    int rc = send_request(fd, "DOWNLOAD_BEGIN", args, &reply); /* Gửi REQUEST xin tải file và nhận metadata. */
    int ready = is_ok(reply);                                  /* Kiểm trường "ok": true trong phản hồi. */
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(reply, "data");
    const cJSON *size_item = cJSON_GetObjectItemCaseSensitive(data, "size");
    uint64_t size = 0;
    uint64_t done = 0;
    if (cJSON_IsNumber(size_item)) {
        size = (uint64_t)size_item->valuedouble;
    }
    cJSON_Delete(reply);
    if (rc < 0 || !ready) {
        /* Server từ chối (FORBIDDEN/NOT_FOUND/BUSY) hoặc đứt kết nối: dọn tệp tạm `.part` vừa tạo. */
        fclose(file);
        remove(part);
        return rc;
    }

    /* Bước 3: Nhận liên tiếp các frame FILE_DATA, ghi xuống tệp `.part` và băm SHA-256 trực tiếp.
     * Nếu ghi đĩa lỗi (ví dụ đầy ổ cứng), đặt `write_error = 1` nhưng vẫn đọc hết các frame còn lại
     * tới lúc gặp FILE_END để luồng TCP không bị kẹt/lệch frame cho các lệnh kế tiếp. */
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    EVP_DigestInit_ex(hash, EVP_sha256(), NULL);
    char buf[DATA_MAX + 1], expected[256];
    uint32_t len;
    int type, write_error = 0;
    while ((type = recv_frame(fd, buf, &len)) == FILE_DATA) { /* Nhận từng frame FILE_DATA (<= 64 KiB) từ server. */
        if (fwrite(buf, 1, len, file) != len) write_error = 1;
        EVP_DigestUpdate(hash, buf, len);
        done += len;
        show_progress(done, size); /* In tiến độ tải về mỗi 64 MiB và lúc hoàn tất. */
    }

    /* Đóng tệp (kiểm tra lỗi flush cuối cùng) và tạo chuỗi JSON `{"size":...,"sha256":"..."}` do client tự tính. */
    if (fclose(file) != 0) write_error = 1;
    make_file_end(hash, done, expected, sizeof(expected)); /* Kết xuất JSON {"size","sha256"} để so với FILE_END của server. */
    EVP_MD_CTX_free(hash);

    /* Bước 4: Xác thực toàn vẹn và hoàn tất lưu tệp.
     * Vòng lặp trên dừng khi nhận được frame không phải FILE_DATA (bình thường là `type == FILE_END`,
     * lúc đó `buf` đang chứa JSON `{"size":...,"sha256":"..."}` server gửi). Vì hai bên định dạng
     * JSON y hệt nhau nên chỉ cần `strcmp(buf, expected) == 0`. Đủ cả 4 điều kiện mới đổi tên `.part` -> đích. */
    if (type == FILE_END && !write_error && strcmp(buf, expected) == 0 && rename(part, path) == 0) {
        printf("Da luu %s\n", path);
    } else {
        printf("Tai file that bai\n");
        remove(part); /* Hủy tệp tạm hỏng/thiếu dữ liệu để không để rác trên máy người dùng. */
    }

    /* `type < 0` nghĩa là `recv_frame()` bị đứt socket giữa chừng -> báo -1 để main() thoát. */
    if (type < 0) {
        return -1;
    }
    return 0;
}

/**
 * @brief Chuyển chuỗi cổng TCP thành số nguyên hợp lệ trong khoảng `1..65535`.
 *
 * @param[in] text  Chuỗi số cổng từ dòng lệnh.
 * @return Số cổng (`1..65535`) nếu hợp lệ; -1 nếu rỗng, có ký tự thừa hoặc ngoài khoảng.
 */
static int parse_port(const char *text) {
    char *end = NULL;
    long value = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || value < 1 || value > 65535) return -1;
    return (int)value;
}

/**
 * @brief Điểm vào client dòng lệnh: kết nối tới server rồi lặp đọc lệnh, gửi và in kết quả.
 *
 * Luồng hoạt động chính:
 * 1. Kiểm tra tham số dòng lệnh (`<IPAddress> <PortNumber>`) và chuyển sang `sockaddr_in`.
 * 2. Bỏ qua `SIGPIPE`, tạo TCP socket (`AF_INET`, `SOCK_STREAM`) và `connect()` tới server.
 * 3. Lặp đọc từng dòng lệnh từ `stdin`:
 *    - `QUIT` hoặc EOF: kết thúc vòng lặp và đóng kết nối.
 *    - `UPLOAD` / `DOWNLOAD`: xử lý riêng luồng truyền tệp nhị phân nhiều khung TLP
 *      (`DATA_FRAME`, `END_FRAME`) qua `upload_file()` / `download_file()`.
 *    - Các lệnh điều khiển còn lại: tách tham số JSON qua `build_args()`, đóng gói
 *      `CONTROL_REQ` và chờ phản hồi `CONTROL_RESP` qua `send_request()`.
 *
 * @param[in] argc  Số lượng tham số dòng lệnh (yêu cầu bằng 3: IP và Port).
 * @param[in] argv  Mảng chuỗi tham số dòng lệnh.
 * @return 0 khi thoát bình thường bằng `QUIT` hoặc EOF; 1 nếu sai tham số, không kết nối được hoặc mất kết nối.
 */
int main(int argc, char **argv) {
    /* Bước 1: Khởi tạo địa chỉ IPv4 và kiểm tra hợp lệ cho cặp tham số <IPAddress> <PortNumber>. */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    int port = -1;
    if (argc == 3) {
        port = parse_port(argv[2]); /* Đổi chuỗi cổng sang số 1..65535 (-1 nếu sai). */
    }
    if (port < 0 || inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "Usage: ./client <IPAddress> <PortNumber>\n");
        return 1;
    }
    addr.sin_port = htons((uint16_t)port); /* Đổi số cổng sang network byte order (big-endian). */

    /* Bước 2: Thiết lập tín hiệu và mở kết nối TCP tới server. */
    signal(SIGPIPE, SIG_IGN); /* Để send() trả lỗi EPIPE thay vì làm chương trình bị kết thúc đột ngột. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        return 1;
    }

    /* Bước 3: Vòng lặp tương tác dòng lệnh (REPL) với người dùng. */
    char line[LINE_SIZE], cmd[32];
    int status = 0;
    while (1) {
        printf("> ");
        fflush(stdout); /* Đẩy dấu nhắc ra màn hình ngay vì không có ký tự '\n'. */
        if (fgets(line, sizeof(line), stdin) == NULL) break; /* Thoát khi gặp EOF (Ctrl+D). */
        line[strcspn(line, "\r\n")] = '\0';                  /* Bỏ ký tự xuống dòng cuối chuỗi. */

        /* Tách từ khóa lệnh đầu tiên; bỏ qua dòng trống và dừng nếu người dùng nhập QUIT. */
        char *rest = line;
        if (!take_token(&rest, cmd, sizeof(cmd))) continue; /* Cắt từ đầu vào `cmd` và đẩy `rest` sang tham số sau. */
        if (strcmp(cmd, "QUIT") == 0) break;

        /* Nhánh 3a: Lệnh UPLOAD <local_path> (tải tệp lên thư mục hiện hành trên server). */
        if (strcmp(cmd, "UPLOAD") == 0) {
            /* Sau khi đã bóc từ "UPLOAD", toàn bộ chuỗi còn lại trong `rest` là đường dẫn tệp cục bộ. */
            const char *local_path = rest;
            if (local_path[0] == '\0') {
                printf("Sai cu phap\n");
                continue;
            }
            int rc = upload_file(fd, local_path); /* Gửi UPLOAD_BEGIN -> các FILE_DATA -> FILE_END. */
            /* rc == 0: xong thao tác (hoặc lỗi nghiệp vụ nhưng kết nối vẫn sống); rc != 0: đứt socket. */
            if (rc == 0) continue;
            fprintf(stderr, "Mat ket noi toi server\n");
            status = 1;
            break;
        }

        /* Nhánh 3b: Lệnh DOWNLOAD <id> <local_path> (tải tệp mã <id> về lưu tại <local_path>). */
        if (strcmp(cmd, "DOWNLOAD") == 0) {
            /*
             * Tách tham số đầu tiên (<id>) khỏi `rest`; `take_token()` sẽ tự dời con trỏ `rest`
             * vượt qua `<id>` và 1 dấu cách, nên phần còn lại của `rest` chính là `<local_path>`
             * (giữ nguyên được cả dấu cách bên trong tên/đường dẫn tệp).
             * Ví dụ: "12 /tmp/bao cao.pdf" -> id = "12", local_path = "/tmp/bao cao.pdf".
             */
            char id[32] = "";
            if (!take_token(&rest, id, sizeof(id)) || rest[0] == '\0') {
                printf("Sai cu phap\n");
                continue;
            }
            const char *local_path = rest;
            int rc = download_file(fd, atoll(id), local_path); /* Gửi DOWNLOAD_BEGIN -> nhận FILE_DATA -> FILE_END. */
            if (rc == 0) continue;
            fprintf(stderr, "Mat ket noi toi server\n");
            status = 1;
            break;
        }

        /* Nhánh 3c: Các lệnh điều khiển JSON (LOGIN, LIST, MKDIR, GRANT, SEARCH, ...). */
        cJSON *args = cJSON_CreateObject(), *reply = NULL;
        if (!build_args(cmd, rest, args)) { /* Đổi chuỗi tham số `rest` thành các trường JSON trong `args`. */
            printf("Sai cu phap\n");
            cJSON_Delete(args);
            continue;
        }

        /* Đóng gói CONTROL_REQ theo khung TLP, gửi lên server và đọc CONTROL_RESP (send_request tự giải phóng args). */
        int rc = send_request(fd, cmd, args, &reply); /* Gửi frame REQUEST, chờ RESPONSE, in ra màn hình và parse `reply`. */
        cJSON_Delete(reply);
        if (rc < 0) {
            fprintf(stderr, "Mat ket noi toi server\n");
            status = 1;
            break;
        }
    }

    /* Bước 4: Đóng socket trước khi thoát tiến trình. */
    close(fd);
    return status;
}
