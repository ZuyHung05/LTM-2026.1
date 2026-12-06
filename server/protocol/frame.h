#ifndef FRAME_H
#define FRAME_H
#include <stddef.h>
#include <stdint.h>
#define CONTROL_MAX 16384u
#define DATA_MAX 65536u
#define HEADER_SIZE 5u
typedef enum { REQUEST = 1, RESPONSE = 2, FILE_DATA = 3, FILE_END = 4 } FrameType;
typedef struct {
    uint8_t type;
    uint32_t len;
    const uint8_t *payload;
} Frame;
typedef enum { FRAME_INVALID = -1, FRAME_INCOMPLETE = 0, FRAME_READY = 1 } FrameParseResult;
/* Đọc frame; buf thuộc caller, out mượn payload đến khi buffer bị thay đổi.
 * Đầu ra: trạng thái parser; consumed chỉ khác 0 khi đủ frame. */
FrameParseResult frame_peek(const uint8_t *buf, size_t len, Frame *out, size_t *consumed);
/* Mã hóa header từ type/len vào out 5 byte; không có giá trị trả về. */
void frame_header(uint8_t out[5], uint8_t type, uint32_t len);
#endif
