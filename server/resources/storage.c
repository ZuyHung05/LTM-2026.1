#include "storage.h"
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>

/* Tạo thư mục storage cố định; nhận thư mục đã có, từ chối file cùng tên.
 * Trả OK/IO_ERROR; không đổi cwd. */
Result storage_init(void) {
    const char *paths[]={"storage","storage/tmp","storage/blobs"};
    size_t i=0;
    while(i<3) {
        if(mkdir(paths[i],0700)!=0 && errno!=EEXIST) return IO_ERROR;
        struct stat st; if(stat(paths[i],&st)!=0 || !S_ISDIR(st.st_mode)) return IO_ERROR;
        i++;
    }
    return RESULT_OK;
}

/* Sinh 32 byte ngẫu nhiên qua OpenSSL và mã hóa hex cho tên blob.
 * out thuộc caller, cần 65 byte; trả OK/IO_ERROR. */
Result storage_new_key(char out[65]) {
    if(!out) return BAD_REQUEST;
    unsigned char raw[32]; const char hex[]="0123456789abcdef";
    if(RAND_bytes(raw,sizeof(raw))!=1) return IO_ERROR;
    size_t i=0; while(i<32) { out[2*i]=hex[raw[i]>>4]; out[2*i+1]=hex[raw[i]&15]; i++; }
    out[64]='\0'; return RESULT_OK;
}

/* Tạo temp độc lập bằng mkstemp; caller sở hữu FILE* và phải fclose.
 * path cần đủ 24 byte; lỗi tự close/unlink temp. */
Result storage_make_temp(char *path,size_t capacity,FILE **out) {
    const char *pattern="storage/tmp/file-XXXXXX";
    if(!path || !out || capacity<=strlen(pattern)) return BAD_REQUEST;
    *out=NULL; strcpy(path,pattern);
    int fd=mkstemp(path); if(fd<0) return IO_ERROR;
    FILE *file=fdopen(fd,"w+b");
    if(!file) { close(fd); unlink(path); return IO_ERROR; }
    *out=file; return RESULT_OK;
}

/* Chỉ chấp nhận key 64 hex để không nhận path từ client. */
static int valid_key(const char *key) {
    if(!key || strlen(key)!=64) return 0;
    size_t i=0; while(i<64) { char c=key[i++]; if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0; }
    return 1;
}

/* Chỉ nhận đúng mẫu path do mkstemp tạo: prefix cố định và sáu ký tự.
 * Trả 1 hợp lệ, 0 nếu có suffix hoặc separator. */
static int valid_temp(const char *path) {
    const char *prefix="storage/tmp/file-";
    if(!path || strncmp(path,prefix,strlen(prefix))!=0) return 0;
    const char *suffix=path+strlen(prefix);
    if(strlen(suffix)!=6) return 0;
    size_t i=0;
    while(i<6) {
        char ch=suffix[i++];
        if(!((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||(ch>='0'&&ch<='9'))) return 0;
    }
    return 1;
}

/* Chuyển temp đã đóng sang blob, không ghi đè blob sẵn có.
 * temp_path phải do storage_make_temp trả; trả OK/BAD_REQUEST/CONFLICT/IO_ERROR. */
Result storage_commit_temp(const char *temp_path,const char *key) {
    if(!valid_temp(temp_path) || !valid_key(key)) return BAD_REQUEST;
    char dest[96]; snprintf(dest,sizeof(dest),"storage/blobs/%s.bin",key);
    struct stat st;
    if(stat(dest,&st)==0) return CONFLICT;
    if(errno!=ENOENT) return IO_ERROR;
    /* link tạo tên mới theo kiểu không ghi đè; temp và blob cùng filesystem. */
    if(link(temp_path,dest)!=0) return errno==EEXIST?CONFLICT:IO_ERROR;
    if(unlink(temp_path)!=0) { unlink(dest); return IO_ERROR; }
    return RESULT_OK;
}

/* Xóa blob theo key server sinh; ENOENT báo NOT_FOUND. */
Result storage_remove_blob(const char *key) {
    if(!valid_key(key)) return BAD_REQUEST;
    char path[96]; snprintf(path,sizeof(path),"storage/blobs/%s.bin",key);
    if(unlink(path)==0) return RESULT_OK;
    return errno==ENOENT?NOT_FOUND:IO_ERROR;
}

/* Xóa temp theo path do server sinh; caller đã đóng FILE*.
 * Trả OK/NOT_FOUND/BAD_REQUEST/IO_ERROR. */
Result storage_remove_temp(const char *path) {
    if(!valid_temp(path)) return BAD_REQUEST;
    if(unlink(path)==0) return RESULT_OK;
    return errno==ENOENT?NOT_FOUND:IO_ERROR;
}
