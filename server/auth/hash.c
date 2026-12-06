#include "hash.h"
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/**
 * @brief sinh salt ngẫu nhiên và hash PBKDF2 cho password.
 * Đầu vào: password/length thuộc caller; salt và hash là buffer caller cấp.
 * Đầu ra: 0 khi cả hai bước thành công, -1 khi length/OpenSSL lỗi.
 * Không giữ password, salt hoặc hash sau khi trả.
 * @param[in] password mật khẩu thuộc caller.
 * @param[in] length độ dài dữ liệu đầu vào.
 * @param[in] salt buffer salt thuộc caller.
 * @param[in] hash buffer hash thuộc caller.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int password_create(const char *password, size_t length, uint8_t salt[SALT_LEN],
                    uint8_t hash[HASH_LEN]) {
    if (length > INT_MAX) {
        return -1;
    }

    /* Mỗi tài khoản có salt độc lập trước khi tính PBKDF2. */
    if (RAND_bytes(salt, SALT_LEN) != 1) {
        return -1;
    }
    int ok = PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, HASH_ITERATIONS, EVP_sha256(),
                               HASH_LEN, hash);
    if (ok != 1) {
        return -1;
    }
    return 0;
}

/**
 * @brief tính lại hash của password đăng nhập rồi so sánh với DB.
 * Đầu vào: password/length, salt/hash và iterations mượn từ caller.
 * Đầu ra: 1 nếu khớp, 0 nếu sai, -1 khi input/OpenSSL lỗi.
 * Hash tính tạm được xóa trước khi trả; không sửa dữ liệu của caller.
 * @param[in] password mật khẩu thuộc caller.
 * @param[in] length độ dài dữ liệu đầu vào.
 * @param[in] salt buffer salt thuộc caller.
 * @param[in] hash buffer hash thuộc caller.
 * @param[in] iterations số vòng PBKDF2.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int password_verify(const char *password, size_t length, const uint8_t salt[SALT_LEN],
                    const uint8_t hash[HASH_LEN], int iterations) {
    if (length > INT_MAX || iterations < 1) {
        return -1;
    }

    uint8_t candidate[HASH_LEN];
    int ok = PKCS5_PBKDF2_HMAC(password, (int)length, salt, SALT_LEN, iterations, EVP_sha256(),
                               HASH_LEN, candidate);
    if (ok != 1) {
        return -1;
    }

    /* CRYPTO_memcmp tránh so sánh dừng ở byte sai đầu tiên. */
    int equal = CRYPTO_memcmp(candidate, hash, HASH_LEN) == 0;
    OPENSSL_cleanse(candidate, sizeof(candidate));
    return equal;
}
