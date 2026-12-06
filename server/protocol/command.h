#ifndef COMMAND_H
#define COMMAND_H
#include "../net/client.h"
#include "frame.h"
#include "types.h"
/* Dispatch frame; 0 thành công, -1 phải đóng. Payload chỉ mượn trong lời gọi.
 */
int command_dispatch(Client *c, const Frame *f);
int command_copy_finished(Client *c, Result result, int64_t created_id);
#endif
