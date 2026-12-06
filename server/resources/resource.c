#include "resource.h"
#include "locks.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

/* Kiểm tên logic trước khi lưu DB: tránh tên đường dẫn và tên không hiển thị.
 * name mượn; trả 1 hợp lệ, 0 nếu NULL, quá dài hoặc có ký tự cấm. */
int resource_valid_name(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    if (n == 0 || n > 255 || !strcmp(name,".") || !strcmp(name,"..")) return 0;
    size_t i = 0;
    while (i < n) {
        unsigned char ch = (unsigned char)name[i++];
        if (ch < 32 || ch == 127 || ch == '/' || ch == '\\') return 0;
    }
    return 1;
}

/* Chép một hàng SQLite vào struct do caller sở hữu; chỉ gọi với SQLITE_ROW.
 * Trả OK, IO_ERROR nếu dữ liệu không hợp lệ hoặc vượt buffer. */
static Result read_row(sqlite3_stmt *s, Resource *r) {
    const unsigned char *name=sqlite3_column_text(s,3);
    const unsigned char *kind=sqlite3_column_text(s,4);
    const unsigned char *visibility=sqlite3_column_text(s,5);
    const unsigned char *key=sqlite3_column_text(s,7);
    const unsigned char *hash=sqlite3_column_text(s,8);
    if (!name || !kind || !visibility || strlen((const char *)name)>255 ||
        (key && strlen((const char *)key)>64) || (hash && strlen((const char *)hash)>64)) return IO_ERROR;
    memset(r,0,sizeof(*r));
    r->id=sqlite3_column_int64(s,0); r->owner_id=sqlite3_column_int64(s,1);
    r->parent_id=sqlite3_column_int64(s,2);
    strcpy(r->name,(const char *)name);
    r->kind=!strcmp((const char *)kind,"DIR")?RESOURCE_DIR:RESOURCE_FILE;
    r->visibility=!strcmp((const char *)visibility,"PUBLIC")?PUBLIC:
                  !strcmp((const char *)visibility,"SHARED")?SHARED:PRIVATE;
    r->size=(uint64_t)sqlite3_column_int64(s,6);
    if(key) strcpy(r->storage_key,(const char *)key);
    if(hash) strcpy(r->sha256,(const char *)hash);
    return RESULT_OK;
}

/* Tra resource theo id; out thuộc caller và chỉ có giá trị khi OK.
 * Trả BAD_REQUEST với id/out sai, NOT_FOUND nếu vắng, IO_ERROR khi SQLite lỗi. */
Result resource_get(int64_t id, Resource *out) {
    if(id<=0 || !out) return BAD_REQUEST;
    sqlite3_stmt *s=NULL;
    const char *sql="SELECT id,owner_id,parent_id,name,kind,visibility,size,storage_key,sha256 FROM resources WHERE id=?";
    if(sqlite3_prepare_v2(db_handle(),sql,-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,id);
    int step=sqlite3_step(s);
    Result r=step==SQLITE_ROW?read_row(s,out):step==SQLITE_DONE?NOT_FOUND:IO_ERROR;
    sqlite3_finalize(s);
    return r;
}

/* Duyệt một trang theo id tăng dần; callback chỉ mượn từng bản sao trong lời gọi.
 * next_after_id là id cuối đã xét hoặc 0 khi hết; trả lỗi DB/callback. */
Result resource_list(int64_t parent_id,int64_t after_id,int limit,ResourceVisit visit,void *context,int64_t *next_after_id) {
    if(parent_id<=0 || after_id<0 || limit<1 || limit>100 || !visit || !next_after_id) return BAD_REQUEST;
    *next_after_id=0;
    /* Bước 1: chỉ lấy tối đa limit+1 hàng để biết có trang kế tiếp. */
    sqlite3_stmt *s=NULL;
    const char *sql="SELECT id,owner_id,parent_id,name,kind,visibility,size,storage_key,sha256 FROM resources WHERE parent_id=? AND id>? ORDER BY id LIMIT ?";
    if(sqlite3_prepare_v2(db_handle(),sql,-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,parent_id); sqlite3_bind_int64(s,2,after_id); sqlite3_bind_int(s,3,limit+1);
    int count=0,step=SQLITE_DONE; Result r=RESULT_OK;
    /* Bước 2: callback quyết định item hiển thị; cursor theo hàng đã xét,
     * kể cả hàng bị ACL lọc, để trang sau không lặp. */
    while((step=sqlite3_step(s))==SQLITE_ROW) {
        if(count==limit) break;
        Resource item;
        r=read_row(s,&item);
        if(r!=RESULT_OK) break;
        int visited=visit(&item,context);
        if(visited<0) { r=IO_ERROR; break; }
        if(visited>0) break;
        *next_after_id=item.id;
        count++;
    }
    if(step!=SQLITE_DONE && step!=SQLITE_ROW) r=IO_ERROR;
    if(step==SQLITE_DONE) *next_after_id=0;
    /* Bước 3: giải phóng statement trên cả đường thành công và lỗi. */
    sqlite3_finalize(s);
    return r;
}

/* Tạo DIR dưới parent đã được caller kiểm quyền; id thuộc caller.
 * Kiểm parent và tên lần nữa; trả NOT_FOUND/BAD_REQUEST/CONFLICT/IO_ERROR. */
Result resource_mkdir(int64_t owner_id,int64_t parent_id,const char *name,int64_t *id) {
    if(owner_id<=0 || !id || !resource_valid_name(name)) return BAD_REQUEST;
    /* Bước 1: xác nhận parent là thư mục; quyền do caller đã kiểm. */
    Resource parent; Result r=resource_get(parent_id,&parent);
    if(r!=RESULT_OK) return r;
    if(parent.kind!=RESOURCE_DIR) return BAD_REQUEST;
    /* Bước 2: INSERT một statement nguyên tử; constraint DB chặn tên trùng. */
    sqlite3_stmt *s=NULL;
    if(sqlite3_prepare_v2(db_handle(),"INSERT INTO resources(owner_id,parent_id,name,kind,visibility) VALUES(?,?,?,'DIR','PRIVATE')",-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,owner_id); sqlite3_bind_int64(s,2,parent_id); sqlite3_bind_text(s,3,name,-1,SQLITE_TRANSIENT);
    int step=sqlite3_step(s);
    r=step==SQLITE_DONE?RESULT_OK:step==SQLITE_CONSTRAINT?CONFLICT:IO_ERROR;
    if(r==RESULT_OK) *id=sqlite3_last_insert_rowid(db_handle());
    sqlite3_finalize(s); return r;
}

/* Đổi tên metadata sau khi caller kiểm owner/cha/lock; không đổi blob.
 * Trả BAD_REQUEST/NOT_FOUND/CONFLICT/IO_ERROR hoặc OK. */
Result resource_rename(int64_t id,const char *name) {
    if(id<=0 || !resource_valid_name(name)) return BAD_REQUEST;
    /* Bước 1: chặn root theo parent_id NULL. */
    Resource current; Result r=resource_get(id,&current);
    if(r!=RESULT_OK) return r;
    if(current.parent_id==0) return FORBIDDEN;
    /* Bước 2: chỉ cập nhật tên logic; storage key/blob giữ nguyên. */
    sqlite3_stmt *s=NULL;
    if(sqlite3_prepare_v2(db_handle(),"UPDATE resources SET name=? WHERE id=?",-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_text(s,1,name,-1,SQLITE_TRANSIENT); sqlite3_bind_int64(s,2,id);
    int step=sqlite3_step(s);
    r=step==SQLITE_DONE?RESULT_OK:step==SQLITE_CONSTRAINT?CONFLICT:IO_ERROR;
    sqlite3_finalize(s); return r;
}

/* Reserve tên trước upload; client_id là slot đang hoạt động.
 * Trả OK/CONFLICT/NOT_FOUND/BAD_REQUEST/IO_ERROR; release ở cleanup. */
Result resource_reserve_name(int64_t parent_id,const char *name,int client_id) {
    if(parent_id<=0 || client_id<0 || !resource_valid_name(name)) return BAD_REQUEST;
    /* Bước 1: kiểm parent và tên trước khi giữ reservation trong RAM. */
    Resource parent; Result r=resource_get(parent_id,&parent);
    if(r!=RESULT_OK) return r;
    if(parent.kind!=RESOURCE_DIR) return BAD_REQUEST;
    /* Bước 2: DB kiểm tên đã commit; bảng RAM kiểm transfer chưa commit. */
    sqlite3_stmt *s=NULL;
    if(sqlite3_prepare_v2(db_handle(),"SELECT 1 FROM resources WHERE parent_id=? AND name=?",-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,parent_id); sqlite3_bind_text(s,2,name,-1,SQLITE_TRANSIENT);
    int step=sqlite3_step(s); sqlite3_finalize(s);
    if(step==SQLITE_ROW) return CONFLICT;
    if(step!=SQLITE_DONE) return IO_ERROR;
    return reservation_acquire(parent_id,name,client_id);
}

/* Ghi metadata file sau khi transfer đã kiểm byte/hash và commit blob.
 * input/chuỗi mượn, id thuộc caller; lỗi giữ reservation để caller cleanup. */
Result resource_commit_upload(const UploadCommit *input,int64_t *resource_id) {
    if(!input || !resource_id || input->owner_id<=0 || input->parent_id<=0 ||
       input->size>INT64_MAX || !resource_valid_name(input->name) ||
       !input->storage_key || strlen(input->storage_key)!=64 ||
       !input->sha256 || strlen(input->sha256)!=64 ||
       !reservation_owned(input->parent_id,input->name,input->client_id)) return BAD_REQUEST;
    /* Bước 1: reservation phải còn thuộc transfer gọi; parent phải là DIR. */
    Resource parent; Result r=resource_get(input->parent_id,&parent);
    if(r!=RESULT_OK) return r;
    if(parent.kind!=RESOURCE_DIR) return BAD_REQUEST;
    /* Bước 2: INSERT metadata bằng một statement nguyên tử. Blob đã được
     * caller commit; caller xóa blob nếu bước này lỗi. */
    sqlite3_stmt *s=NULL;
    if(sqlite3_prepare_v2(db_handle(),"INSERT INTO resources(owner_id,parent_id,name,kind,visibility,size,storage_key,sha256) VALUES(?,?,?,'FILE','PRIVATE',?,?,?)",-1,&s,NULL)!=SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(s,1,input->owner_id); sqlite3_bind_int64(s,2,input->parent_id);
    sqlite3_bind_text(s,3,input->name,-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(s,4,(sqlite3_int64)input->size);
    sqlite3_bind_text(s,5,input->storage_key,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(s,6,input->sha256,-1,SQLITE_TRANSIENT);
    int step=sqlite3_step(s);
    r=step==SQLITE_DONE?RESULT_OK:step==SQLITE_CONSTRAINT?CONFLICT:IO_ERROR;
    if(r==RESULT_OK) *resource_id=sqlite3_last_insert_rowid(db_handle());
    sqlite3_finalize(s);
    /* Bước 3: chỉ giải phóng reservation sau khi DB đã có file hoàn chỉnh. */
    if(r==RESULT_OK) reservation_release(input->parent_id,input->name,input->client_id);
    return r;
}
