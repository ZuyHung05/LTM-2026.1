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
/* Biên dịch câu SQL có dấu ?; trả NULL nếu lỗi. Dùng xong phải sqlite3_finalize. */
sqlite3_stmt *db_prepare(const char *sql);
/* Chạy câu INSERT/UPDATE/DELETE đã bind rồi tự finalize; trùng dữ liệu trả CONFLICT. */
Result db_finish_write(sqlite3_stmt *stmt);
/* Mở transaction: các câu ghi sau đó hoặc được lưu hết, hoặc không lưu gì. */
Result db_begin(void);
/* Đóng transaction: r là OK thì COMMIT, ngược lại ROLLBACK. Trả kết quả cuối cùng. */
Result db_end(Result r);
#endif
