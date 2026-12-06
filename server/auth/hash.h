#ifndef HASH_H
#define HASH_H
#include <stddef.h>
#include <stdint.h>
#define SALT_LEN 16
#define HASH_LEN 32
#define HASH_ITERATIONS 600000
/* Tạo salt và PBKDF2 hash từ password mượn; trả 0/-1. */
int password_create(const char *password, size_t length, uint8_t salt[SALT_LEN],
                    uint8_t hash[HASH_LEN]);
/* Kiểm password với salt/hash lưu DB; trả 1 khớp, 0 sai, -1 lỗi. */
int password_verify(const char *password, size_t length, const uint8_t salt[SALT_LEN],
                    const uint8_t hash[HASH_LEN], int iterations);
#endif
