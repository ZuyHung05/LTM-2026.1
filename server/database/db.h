#ifndef DB_H
#define DB_H
#include "../protocol/types.h"
#include <sqlite3.h>
/* Mở DB dùng chung của event loop; path/schema_path mượn, trả 0 hoặc -1.
 * Thành công giữ connection đến db_close; lỗi tự đóng connection. */
int db_open(const char *path, const char *schema_path);
/* Trả connection mượn, chỉ hợp lệ giữa db_open thành công và db_close. */
sqlite3 *db_handle(void);
/* Đóng connection do db_open sở hữu; gọi sau khi dọn client. */
void db_close(void);
sqlite3_stmt *db_prepare(const char *sql);
Result db_finish_write(sqlite3_stmt *stmt);
#endif
