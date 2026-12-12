#include "hash.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

/* Sinh salt ngẫu nhiên 16 byte và băm mật khẩu ra 32 byte bằng PBKDF2-SHA256 (dùng khi REGISTER). */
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

/* Băm lại mật khẩu đăng nhập theo salt/iterations lấy từ DB rồi so sánh (1=khớp, 0=sai, -1=lỗi). */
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
    return (memcmp(candidate, hash, HASH_LEN) == 0) ? 1 : 0;
}
