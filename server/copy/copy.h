#ifndef COPY_H
#define COPY_H
#include "../net/client.h"
#include "../protocol/types.h"
Result copy_start(Client *client, int64_t source_id, int64_t destination_id);
Result copy_step(Client *client, int *done, int64_t *created_id);
void copy_cleanup(Client *client);
#endif
