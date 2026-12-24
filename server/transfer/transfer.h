#ifndef TRANSFER_H
#define TRANSFER_H
#include "../net/client.h"
#include "../protocol/frame.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Bắt đầu upload/download; trả OK nghĩa là READY, client được gửi/nhận FILE_DATA. */
Result handle_upload_begin(Client *c, const cJSON *args, cJSON **data);
Result handle_download_begin(Client *c, const cJSON *args, cJSON **data);
/* Hủy lần truyền đang chạy nhưng giữ kết nối. */
Result handle_cancel(Client *c, const cJSON *args, cJSON **data);

/* Nhận một frame FILE_DATA hoặc FILE_END của upload; trả -1 nếu phải đóng kết nối. */
int transfer_on_frame(Client *c, const Frame *f);
/* Trả 1 khi đang download, tức là còn dữ liệu cần gửi. */
int transfer_wants_writable(const Client *c);
/* Đọc một khúc 64 KiB của file download vào bộ đệm gửi; trả -1 nếu phải đóng kết nối. */
int transfer_on_writable(Client *c);
/* Ghi audit lỗi rồi dọn; gọi khi hủy, LOGOUT hoặc mất kết nối giữa chừng. */
void transfer_abort(Client *c);
/* Đóng file, xóa file tạm, nhả khóa và đặt chỗ. */
void transfer_cleanup(Client *c);
#endif
