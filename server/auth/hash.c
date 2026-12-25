#include "hash.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

/**
 * @brief Sinh salt ngẫu nhiên 16 byte (`RAND_bytes`) và băm mật khẩu 32 byte bằng PBKDF2-HMAC-SHA256.
 *
 * @param[in]  password  Chuỗi mật khẩu thuần cần băm.
 * @param[in]  length    Độ dài mật khẩu tính theo byte.
 * @param[out] salt      Mảng `SALT_LEN` byte nhận salt ngẫu nhiên (thuộc caller).
 * @param[out] hash      Mảng `HASH_LEN` byte nhận digest kết quả (thuộc caller).
 * @return 0 nếu sinh salt và băm thành công; -1 nếu OpenSSL trả lỗi.
 */
int password_create(const char *password, size_t length, uint8_t salt[SALT_LEN],
                    uint8_t hash[HASH_LEN]) {
    if (RAND_bytes(salt, SALT_LEN) != 1) {
        return -1;
    }
    if (PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, HASH_ITERATIONS, EVP_sha256(),
                          HASH_LEN, hash) != 1) {
        return -1;
    }
    return 0;
}

/**
 * @brief Băm lại mật khẩu theo `salt`/`iterations` đã lưu rồi so sánh với `hash`.
 *
 * @param[in] password    Chuỗi mật khẩu cần kiểm tra.
 * @param[in] length      Độ dài mật khẩu tính theo byte.
 * @param[in] salt        Salt `SALT_LEN` byte đọc từ SQLite.
 * @param[in] hash        Hash `HASH_LEN` byte đọc từ SQLite.
 * @param[in] iterations  Số vòng lặp PBKDF2 (phải >= 1).
 * @return 1 nếu mật khẩu khớp; 0 nếu sai; -1 nếu tham số hoặc OpenSSL lỗi.
 */
int password_verify(const char *password, size_t length, const uint8_t salt[SALT_LEN],
                    const uint8_t hash[HASH_LEN], int iterations) {
    if (iterations < 1) {
        return -1;
    }
    uint8_t candidate[HASH_LEN];
    if (PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, iterations, EVP_sha256(),
                          HASH_LEN, candidate) != 1) {
        return -1;
    }
    if (memcmp(candidate, hash, HASH_LEN) == 0) {
        return 1;
    }
    return 0;
}
