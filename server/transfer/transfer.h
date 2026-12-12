#ifndef TRANSFER_H
#define TRANSFER_H
#include "../net/client.h"
#include "../protocol/frame.h"
/* Xử lý frame mượn trong lời gọi cho client; kết quả gửi qua queue. */
void transfer_on_frame(Client *client, const Frame *frame);
/* Sinh tối đa một chunk khi writable; client sở hữu state/queue. */
void transfer_on_writable(Client *client);
/* Trả 1 khi download thật có thể sinh thêm dữ liệu; upload/stub trả 0. */
int transfer_wants_writable(const Client *client);
/* Dọn FILE/temp/lock của client, reset state; gọi trước khi reset slot. */
void transfer_cleanup(Client *client);
#endif
