#include "hash.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

/**
 * @brief Sinh salt ngẫu nhiên (16 byte) và băm mật khẩu ra hash (32 byte) bằng PBKDF2-SHA256.
 *
 * [Caller]: Hàm auth_register() trong server/auth/auth.c gọi khi người dùng đăng ký tài khoản mới.
 *           Caller truyền vào mật khẩu gốc cùng 2 mảng trống `salt[16]` và `hash[32]`;
 *           sau khi hàm trả về 0, caller đem lưu `salt`, `hash` và `HASH_ITERATIONS` vào bảng `users`.
 *
 * @param[in]  password Chuỗi mật khẩu người dùng nhập (ví dụ "password123").
 * @param[in]  length   Độ dài mật khẩu (tính theo byte).
 * @param[out] salt     Mảng 16 byte để ghi salt ngẫu nhiên mới sinh.
 * @param[out] hash     Mảng 32 byte để ghi mã băm kết quả.
 * @return 0 nếu thành công, -1 nếu thư viện OpenSSL báo lỗi.
 */
int password_create(const char *password, size_t length, uint8_t salt[SALT_LEN],
                    uint8_t hash[HASH_LEN]) {
    /* Bước 1: Dùng OpenSSL sinh 16 byte ngẫu nhiên làm salt riêng cho tài khoản này.
     * Nhờ mỗi user có 1 salt riêng, 2 người cùng đặt 1 mật khẩu vẫn có 2 chuỗi hash khác nhau trong DB. */
    if (RAND_bytes(salt, SALT_LEN) != 1) {
        return -1;
    }

    /* Bước 2: Trộn mật khẩu với salt rồi băm lặp lại HASH_ITERATIONS (600.000) vòng SHA-256.
     * Kết quả 32 byte được ghi thẳng vào mảng `hash`. OpenSSL trả 1 là thành công. */
    int ok = PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, HASH_ITERATIONS, EVP_sha256(),
                               HASH_LEN, hash);
    if (ok != 1) {
        return -1;
    }
    return 0;
}

/**
 * @brief Kiểm tra mật khẩu đăng nhập có khớp với dữ liệu đã lưu trong DB hay không.
 *
 * [Caller]: Hàm auth_login() trong server/auth/auth.c gọi sau khi đã SELECT được `salt`,
 *           `password_hash` và `iterations` của user từ bảng `users`.
 *           Caller dựa vào kết quả trả về (1 / 0 / -1) để quyết định cho phép LOGIN hay báo lỗi.
 *
 * @param[in] password   Mật khẩu người dùng vừa gửi lên trong lệnh LOGIN.
 * @param[in] length     Độ dài mật khẩu vừa gửi.
 * @param[in] salt       Salt 16 byte đã lưu trong DB của user này.
 * @param[in] hash       Mã băm 32 byte gốc đã lưu trong DB.
 * @param[in] iterations Số vòng băm đã lưu trong DB lúc user đăng ký.
 * @return 1 nếu mật khẩu khớp, 0 nếu sai mật khẩu, -1 nếu số vòng sai hoặc OpenSSL lỗi.
 */
int password_verify(const char *password, size_t length, const uint8_t salt[SALT_LEN],
                    const uint8_t hash[HASH_LEN], int iterations) {
    /* Số vòng băm phải >= 1 để OpenSSL chạy hợp lệ. */
    if (iterations < 1) {
        return -1;
    }

    /* Bước 1: Đem mật khẩu vừa nhập đi băm lại theo đúng `salt` và `iterations` cũ lấy từ DB.
     * Kết quả tạm lưu vào mảng `candidate[32]`. */
    uint8_t candidate[HASH_LEN];
    int ok = PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, iterations, EVP_sha256(),
                               HASH_LEN, candidate);
    if (ok != 1) {
        return -1;
    }

    /* Bước 2: So sánh 32 byte vừa tính (`candidate`) với 32 byte gốc trong DB (`hash`).
     * memcmp trả 0 nghĩa là giống hệt nhau -> trả 1 (khớp); khác 0 -> trả 0 (sai mật khẩu). */
    if (memcmp(candidate, hash, HASH_LEN) == 0) {
        return 1;
    }
    return 0;
}
