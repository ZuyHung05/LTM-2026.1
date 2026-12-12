#ifndef SEARCH_H
#define SEARCH_H
#include "resource.h"

typedef enum { SEARCH_NAME, SEARCH_SHARED, SEARCH_PUBLIC } SearchMode;
typedef Result (*SearchVisit)(const Resource *resource, void *context);

/* Duyệt tối đa limit ứng viên theo ID; callback tự lọc quyền. */
Result resource_search(SearchMode mode, int64_t user_id, const char *query,
                       int64_t after_id, int limit, SearchVisit visit, void *context,
                       int64_t *next_after_id);
#endif
