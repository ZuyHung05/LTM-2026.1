#ifndef TREE_H
#define TREE_H
#include "../protocol/types.h"

#define TREE_MAX 1024
#define TREE_DEPTH_MAX 64

typedef struct {
    Resource resource;
    int parent_index;
} TreeEntry;

typedef struct {
    TreeEntry entries[TREE_MAX];
    int count;
} TreeSnapshot;

/* Chụp cây theo thứ tự cha trước con; parent_index=-1 ở gốc. */
Result tree_snapshot(int64_t root_id, TreeSnapshot *out);

#endif
