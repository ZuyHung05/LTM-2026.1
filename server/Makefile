CC = cc
CPPFLAGS += $(shell pkg-config --cflags libcjson sqlite3 openssl)
CFLAGS += -std=c11 -Wall -Wextra -g -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
LDLIBS += $(shell pkg-config --libs libcjson sqlite3 openssl)
LDLIBS += -lm
SOURCES = main.c io/io_multiplexing.c net/client.c net/stream.c protocol/frame.c protocol/command.c database/db.c auth/auth.c auth/hash.c resources/resource.c resources/storage.c resources/locks.c permissions/acl.c copy/copy.c utils/audit.c
all: file_server
file_server: $(SOURCES) $(wildcard */*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@ $(LDLIBS)
test_frame: ../tests/test_frame.c protocol/frame.c
	$(CC) $(CFLAGS) $^ -o $@
test_stream: ../tests/test_stream.c net/stream.c protocol/frame.c
	$(CC) $(CFLAGS) $^ -o $@
test_day3: ../tests/test_day3.c resources/resource.c resources/locks.c resources/storage.c permissions/acl.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ -lsqlite3 -lcrypto
test_storage: ../tests/test_storage.c resources/storage.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ -lsqlite3 -lcrypto
test_day4: ../tests/test_day4.c copy/copy.c database/db.c net/client.c permissions/acl.c resources/resource.c resources/locks.c resources/storage.c utils/audit.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ -lsqlite3 -lcrypto
test: file_server test_frame test_stream test_day3 test_storage test_day4
	./test_frame
	./test_stream
	./test_day3
	./test_storage
	./test_day4
	python3 -m unittest discover -s ../tests -p 'test_*.py' -v
clean:
	rm -f file_server test_frame test_stream test_day3 test_storage test_day4
.PHONY: all test clean
