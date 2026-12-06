#include "../server/protocol/frame.h"
#include <assert.h>
#include <string.h>
/* Kiểm split/coalesce/binary/length; không có đầu vào, trả 0 khi pass. */
int main(void) {
    uint8_t buf[DATA_MAX + 10];
    Frame f;
    size_t n;
    frame_header(buf, FILE_DATA, DATA_MAX);
    memset(buf + 5, 0, DATA_MAX);
    buf[7] = '\r';
    buf[8] = '\n';
    for (size_t i = 0; i < DATA_MAX + 5; ++i) {
        assert(frame_peek(buf, i, &f, &n) == FRAME_INCOMPLETE && n == 0);
    }
    assert(frame_peek(buf, DATA_MAX + 5, &f, &n) == FRAME_READY && n == DATA_MAX + 5);
    assert(f.payload[0] == 0 && f.payload[2] == '\r');
    frame_header(buf, REQUEST, 0);
    frame_header(buf + 5, REQUEST, 0);
    assert(frame_peek(buf, 10, &f, &n) == FRAME_READY && n == 5);
    assert(frame_peek(buf + n, 10 - n, &f, &n) == FRAME_READY);
    frame_header(buf, REQUEST, CONTROL_MAX + 1);
    assert(frame_peek(buf, 5, &f, &n) == FRAME_INVALID);
    frame_header(buf, 9, 0);
    assert(frame_peek(buf, 5, &f, &n) == FRAME_INVALID);
    return 0;
}
