#include "locks.h"
#include "resource.h"
#include <stdlib.h>
#include <string.h>

typedef struct Entry { int64_t id,parent; int client; LockMode mode; char *name; struct Entry *next; } Entry;
static Entry *entries;

/* Lấy lock; nhiều reader được phép, writer độc quyền với client khác.
 * Trả OK/BUSY/IO_ERROR/BAD_REQUEST; client phải release khi xong. */
Result lock_acquire(int64_t id,LockMode mode,int client) {
    if(id<=0 || client<0) return BAD_REQUEST;
    Entry *e=entries;
    while(e) { if(!e->name && e->id==id && (mode==LOCK_WRITE || e->mode==LOCK_WRITE)) return BUSY; e=e->next; }
    e=calloc(1,sizeof(*e)); if(!e) return IO_ERROR;
    e->id=id; e->client=client; e->mode=mode; e->next=entries; entries=e; return RESULT_OK;
}

/* Bỏ một lock của client; không ảnh hưởng reservation/lock khác. */
void lock_release(int64_t id,int client) {
    Entry **p=&entries;
    while(*p) { Entry *e=*p; if(!e->name && e->id==id && e->client==client) { *p=e->next; free(e); return; } p=&e->next; }
}

/* Xét node có nằm trong subtree bằng cách đi lên parent chain.
 * Trả 1 nếu nằm trong cây; 0 nếu không hoặc resource đã biến mất. */
static int inside(int64_t node,int64_t root) {
    while(node>0) { if(node==root) return 1; Resource r; if(resource_get(node,&r)!=RESULT_OK) return 0; node=r.parent_id; }
    return 0;
}

/* Kiểm lock của subtree trước rename; trả 1 khi có lock. */
int lock_busy_tree(int64_t root) {
    Entry *e=entries; while(e) { if(!e->name && inside(e->id,root)) return 1; e=e->next; } return 0;
}

/* Reserve cặp parent/name, kể cả khi chính client đã reserve thì vẫn CONFLICT.
 * name được copy; trả OK/CONFLICT/IO_ERROR/BAD_REQUEST. */
Result reservation_acquire(int64_t parent,const char *name,int client) {
    if(parent<=0 || !name || client<0) return BAD_REQUEST;
    Entry *e=entries; while(e) { if(e->name && e->parent==parent && !strcmp(e->name,name)) return CONFLICT; e=e->next; }
    e=calloc(1,sizeof(*e)); if(!e) return IO_ERROR;
    e->name=strdup(name); if(!e->name) { free(e); return IO_ERROR; }
    e->parent=parent; e->client=client; e->next=entries; entries=e; return RESULT_OK;
}

/* Xác nhận reservation của client trước commit. */
int reservation_owned(int64_t parent,const char *name,int client) {
    if(!name) return 0;
    Entry *e=entries; while(e) { if(e->name && e->parent==parent && e->client==client && !strcmp(e->name,name)) return 1; e=e->next; } return 0;
}

/* Bỏ đúng reservation; dùng sau commit hoặc lỗi transfer. */
void reservation_release(int64_t parent,const char *name,int client) {
    if(!name) return;
    Entry **p=&entries; while(*p) { Entry *e=*p; if(e->name && e->parent==parent && e->client==client && !strcmp(e->name,name)) { *p=e->next; free(e->name); free(e); return; } p=&e->next; }
}

/* Kiểm reservation trong subtree trước rename folder. */
int reservation_busy_tree(int64_t root) {
    Entry *e=entries; while(e) { if(e->name && inside(e->parent,root)) return 1; e=e->next; } return 0;
}

/* Dọn tất cả state của client khi logout/disconnect. */
void lock_release_client(int client) {
    Entry **p=&entries; while(*p) { Entry *e=*p; if(e->client==client) { *p=e->next; free(e->name); free(e); } else p=&e->next; }
}
