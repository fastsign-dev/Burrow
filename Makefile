# make            the library and the command line tool, in build/
# make check      every test that needs no real certificate (Python 3 and the openssl command)
# OPENSSL=DIR uses the OpenSSL in DIR/include and DIR/lib instead of the system's. OUT=DIR builds somewhere else.
OUT ?= build
CXXFLAGS ?= -O2
FLAGS := -std=c++17 $(CXXFLAGS) -g1 -Wall -Wextra -Wno-deprecated-declarations -MMD -Iinclude -Isrc
LIBS := -lcrypto -lz -lpthread
ifdef OPENSSL
FLAGS += -I$(OPENSSL)/include
LIBS := $(OPENSSL)/lib/libcrypto.a -lz -lpthread -ldl
endif
ifneq ($(findstring x86_64,$(shell $(CXX) -dumpmachine)),)
FLAGS += -mbmi2
endif

LIBRARY := $(patsubst src/%.cpp,$(OUT)/o/%.o,$(wildcard src/*.cpp))
TESTS := $(patsubst tests/%.cpp,$(OUT)/%,$(wildcard tests/*.cpp))

all: $(OUT)/libburrow.a $(OUT)/burrow_sign
tests: $(TESTS)
check: all tests
	sh tests/run.sh $(OUT)

$(OUT)/libburrow.a: $(LIBRARY)
	rm -f $@ && $(AR) rcs $@ $^
$(OUT)/o/%.o: src/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -c $< -o $@
$(OUT)/o/tests/%.o: tests/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -c $< -o $@
$(OUT)/o/tools/%.o: tools/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -c $< -o $@
$(OUT)/burrow_sign: $(OUT)/o/tools/burrow_sign.o $(OUT)/libburrow.a
	$(CXX) $(FLAGS) $^ $(LDFLAGS) $(LIBS) -o $@
$(TESTS): $(OUT)/%: $(OUT)/o/tests/%.o $(OUT)/libburrow.a
	$(CXX) $(FLAGS) $^ $(LDFLAGS) $(LIBS) -o $@
clean:
	rm -rf $(OUT)
.PHONY: all tests check clean
.SECONDARY:
-include $(shell find $(OUT)/o -name '*.d' 2>/dev/null)
