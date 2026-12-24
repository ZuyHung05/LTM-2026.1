#ifndef COMMAND_H
#define COMMAND_H

#include "../net/client.h"
#include "frame.h"
#include "types.h"
#include <cjson/cJSON.h>

/* Đóng gói và xếp frame JSON RESPONSE chuẩn vào hàng đợi gửi (nhận ownership data). */
int command_respond(Client *c, Result r, cJSON *data);
/* Điều phối một frame TLP đã nhận đủ từ client (payload chỉ mượn trong lời gọi). */
int command_dispatch(Client *c, const Frame *f);
/* Kết thúc COPY: ghi audit và gửi RESPONSE cuối với ID mới hoặc ID nguồn. */
int command_copy_finished(Client *c, Result result, int64_t created_id);
/* Ghi một dòng audit cho thao tác kết thúc sau nhiều lượt select(). */
void command_audit(Client *c, const char *action, int64_t resource_id, Result result);
/* Ghi audit và xếp RESPONSE cuối cho COPY, UPLOAD hoặc DOWNLOAD bị lỗi. */
int command_transfer_finished(Client *c, const char *action, Result result, int64_t id);

#endif
