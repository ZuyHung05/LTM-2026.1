#ifndef TYPES_H
#define TYPES_H
#include <stdint.h>
typedef enum {
    RESULT_OK,
    BAD_REQUEST,
    UNAUTHENTICATED,
    FORBIDDEN,
    NOT_FOUND,
    CONFLICT,
    BUSY,
    INVALID_STATE,
    TOO_LARGE,
    IO_ERROR,
    INTEGRITY_ERROR,
    INTERNAL_ERROR
} Result;
typedef enum { RESOURCE_FILE, RESOURCE_DIR } ResourceKind;
typedef enum { PRIVATE, SHARED, PUBLIC } Visibility;
typedef enum {
    ACTION_READ,
    ACTION_WRITE,
    ACTION_TRAVERSE,
    ACTION_LIST,
    ACTION_CREATE,
    ACTION_RENAME,
    ACTION_DELETE,
    ACTION_MOVE,
    ACTION_COPY,
    ACTION_SHARE
} Action;
typedef enum { LOCK_READ, LOCK_WRITE } LockMode;
enum { PERM_R = 4, PERM_W = 2, PERM_X = 1 };
typedef struct {
    int64_t id, owner_id, parent_id;
    char name[256], storage_key[65], sha256[65];
    ResourceKind kind;
    Visibility visibility;
    uint64_t size;
} Resource;
typedef struct {
    int64_t owner_id, parent_id;
    const char *name, *storage_key, *sha256;
    uint64_t size;
    int client_id;
} UploadCommit;
#endif
