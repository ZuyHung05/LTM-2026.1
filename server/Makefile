CC = cc
CPPFLAGS += $(shell pkg-config --cflags libcjson sqlite3 openssl)
CFLAGS += -std=c11 -Wall -Wextra -g -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
ifeq ($(shell uname -s),Darwin)
CFLAGS += -D_DARWIN_C_SOURCE
endif
LDLIBS += $(shell pkg-config --libs libcjson sqlite3 openssl)
LDLIBS += -lm
SOURCES = main.c io/io_multiplexing.c net/client.c net/stream.c protocol/frame.c protocol/json_args.c protocol/command.c database/db.c auth/auth.c auth/auth_handlers.c auth/hash.c resources/resource.c resources/resource_handlers.c resources/tree.c resources/search.c resources/search_handlers.c resources/storage.c resources/locks.c permissions/acl.c permissions/acl_handlers.c copy/copy.c transfer/transfer.c transfer/manifest.c utils/audit.c
all: file_server client
client: ../client/client.c protocol/frame.c protocol/frame.h
	$(CC) $(CPPFLAGS) $(CFLAGS) ../client/client.c protocol/frame.c -o $@ $(LDLIBS)
file_server: $(SOURCES) $(wildcard */*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@ $(LDLIBS)
test_frame: ../tests/test_frame.c protocol/frame.c
	$(CC) $(CFLAGS) $^ -o $@
test_stream: ../tests/test_stream.c net/stream.c protocol/frame.c
	$(CC) $(CFLAGS) $^ -o $@
test_day3: ../tests/test_day3.c resources/resource.c resources/locks.c resources/storage.c permissions/acl.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
test_auth_errors: ../tests/test_auth_errors.c auth/auth.c auth/hash.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
test_tree: ../tests/test_tree.c resources/tree.c resources/resource.c resources/locks.c resources/storage.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
test_storage: ../tests/test_storage.c resources/storage.c database/db.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
test_day4: ../tests/test_day4.c copy/copy.c database/db.c io/io_multiplexing.c net/client.c net/stream.c protocol/frame.c protocol/json_args.c protocol/command.c permissions/acl.c resources/resource.c resources/resource_handlers.c resources/tree.c resources/search.c resources/search_handlers.c resources/locks.c resources/storage.c auth/auth.c auth/auth_handlers.c auth/hash.c utils/audit.c permissions/acl_handlers.c transfer/transfer.c transfer/manifest.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
test: file_server test_frame test_stream test_day3 test_auth_errors test_tree test_storage test_day4
	./test_frame
	./test_stream
	./test_day3
	./test_auth_errors
	./test_tree
	./test_storage
	./test_day4
	python3 -m unittest discover -s ../tests -p 'test_*.py' -v
clean:
	rm -f file_server client test_frame test_stream test_day3 test_auth_errors test_tree test_storage test_day4
.PHONY: all test clean
