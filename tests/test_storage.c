#include "../server/resources/storage.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/**
 * @brief Kiểm vòng đời temp -> blob -> mở đọc -> xóa trong thư mục riêng.
 * @return 0 nếu mọi assertion qua; abort nếu API storage sai.
 */
int main(void) {
    char directory[] = "/tmp/it4062-storage-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    assert(chdir(directory) == 0);
    assert(storage_init() == RESULT_OK);

    char temp_path[64];
    FILE *temporary = NULL;
    assert(storage_make_temp(temp_path, sizeof(temp_path), &temporary) == RESULT_OK);
    const unsigned char payload[] = {0, 1, '\n', 255};
    assert(fwrite(payload, 1, sizeof(payload), temporary) == sizeof(payload));
    assert(fclose(temporary) == 0);

    char key[65];
    assert(storage_new_key(key) == RESULT_OK);
    assert(storage_commit_temp(temp_path, key) == RESULT_OK);
    FILE *blob = NULL;
    assert(storage_open_blob(key, &blob) == RESULT_OK);
    unsigned char received[sizeof(payload)];
    assert(fread(received, 1, sizeof(received), blob) == sizeof(received));
    assert(memcmp(payload, received, sizeof(payload)) == 0);
    assert(fclose(blob) == 0);
    assert(storage_remove_blob(key) == RESULT_OK);
    assert(storage_open_blob(key, &blob) == NOT_FOUND);

    assert(rmdir("storage/tmp") == 0);
    assert(rmdir("storage/blobs") == 0);
    assert(rmdir("storage/trash") == 0);
    assert(rmdir("storage") == 0);
    assert(chdir("/") == 0);
    assert(rmdir(directory) == 0);
    return 0;
}
