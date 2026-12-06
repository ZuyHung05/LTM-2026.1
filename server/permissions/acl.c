#include "acl.h"
#include "../resources/resource.h"
#include "../database/db.h"
#include <sqlite3.h>

/* Kiểm bit ACL tại chính resource; owner được toàn quyền, PUBLIC chỉ r/x.
 * user/resource phải dương; trả OK/FORBIDDEN/NOT_FOUND/IO_ERROR. */
static Result local_permission(int64_t user,int64_t id,int bits) {
    Resource r; Result result=resource_get(id,&r);
    if(result!=RESULT_OK) return result;
    if(r.owner_id==user) return RESULT_OK;
    if(r.visibility==PUBLIC) {
        int granted=r.kind==RESOURCE_DIR?PERM_R|PERM_X:PERM_R;
        return (granted&bits)==bits?RESULT_OK:FORBIDDEN;
    }
    if(r.visibility==PRIVATE) return FORBIDDEN;
    sqlite3_stmt *s=NULL;
    if(sqlite3_prepare_v2(db_handle(),"SELECT permissions FROM acl WHERE resource_id=? AND user_id=?",-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,id); sqlite3_bind_int64(s,2,user);
    int step=sqlite3_step(s);
    result=step==SQLITE_ROW?((sqlite3_column_int(s,0)&bits)==bits?RESULT_OK:FORBIDDEN):
           step==SQLITE_DONE?FORBIDDEN:IO_ERROR;
    sqlite3_finalize(s); return result;
}

/* Kiểm quyền theo action trên resource. Direct share/PUBLIC là điểm bắt đầu;
 * tài nguyên dưới nó cần x trên từng cha cho tới mount đó. Không cấp ngầm
 * quyền cho con. Trả OK/FORBIDDEN/NOT_FOUND/IO_ERROR/BAD_REQUEST. */
Result acl_can(int64_t user_id,int64_t resource_id,Action action) {
    if(user_id<=0 || resource_id<=0) return BAD_REQUEST;
    Resource r; Result result=resource_get(resource_id,&r);
    if(result!=RESULT_OK) return result;
    int bits=0;
    switch(action) {
    case ACTION_READ: bits=PERM_R; break;
    case ACTION_TRAVERSE: bits=PERM_X; break;
    case ACTION_LIST: bits=PERM_R|PERM_X; break;
    case ACTION_WRITE: bits=PERM_W; break;
    case ACTION_CREATE: bits=PERM_W|PERM_X; break;
    case ACTION_COPY: bits=PERM_R; break;
    case ACTION_RENAME: case ACTION_DELETE: case ACTION_MOVE: case ACTION_SHARE:
        if(r.owner_id!=user_id) return FORBIDDEN;
        bits=PERM_W; break;
    default: return FORBIDDEN;
    }
    result=local_permission(user_id,resource_id,bits);
    if(result!=RESULT_OK) return result;
    /* Bắt đầu tại resource được share trực tiếp hoặc thuộc user. */
    if(r.owner_id==user_id || (r.visibility!=PRIVATE && local_permission(user_id,r.id,PERM_R)==RESULT_OK)) return RESULT_OK;
    int64_t parent=r.parent_id;
    while(parent>0) {
        Resource ancestor; result=resource_get(parent,&ancestor);
        if(result!=RESULT_OK) return result;
        result=local_permission(user_id,parent,PERM_X);
        if(result!=RESULT_OK) return result;
        if(ancestor.owner_id==user_id || ancestor.visibility!=PRIVATE) return RESULT_OK;
        parent=ancestor.parent_id;
    }
    return FORBIDDEN;
}
