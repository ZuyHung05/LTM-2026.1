CC = cc
CPPFLAGS += $(shell pkg-config --cflags libcjson sqlite3 openssl)
CFLAGS += -std=c11 -Wall -Wextra -g -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
ifeq ($(shell uname -s),Darwin)
CFLAGS += -D_DARWIN_C_SOURCE
endif
LDLIBS += $(shell pkg-config --libs libcjson sqlite3 openssl)
LDLIBS += -lm
# Mọi file trừ main.c; các chương trình test C cũng link với danh sách này.
CORE = io/io_multiplexing.c net/client.c protocol/frame.c protocol/command.c database/db.c \
       auth/auth.c auth/hash.c permissions/acl.c \
       resources/resource.c resources/search.c resources/storage.c resources/locks.c \
       copy/copy.c transfer/transfer.c transfer/manifest.c
C_TESTS = test_frame test_stream test_day3 test_auth_errors test_tree test_storage test_day4

all: file_server client
client: ../client/client.c protocol/frame.c protocol/frame.h
	$(CC) $(CPPFLAGS) $(CFLAGS) ../client/client.c protocol/frame.c -o $@ $(LDLIBS)
file_server: main.c $(CORE) $(wildcard */*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) main.c $(CORE) -o $@ $(LDLIBS)
$(C_TESTS): %: ../tests/%.c $(CORE) $(wildcard */*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(CORE) -o $@ $(LDLIBS)
test: file_server $(C_TESTS)
	./test_frame
	./test_stream
	./test_day3
	./test_auth_errors
	./test_tree
	./test_storage
	./test_day4
	python3 -m unittest discover -s ../tests -p 'test_*.py' -v
clean:
	rm -f file_server client $(C_TESTS)
.PHONY: all test clean
