# Burrow's own checks and command line, built for this machine. OpenSSL comes from scripts/build-openssl.sh --host.
ROOT := ../..
OPENSSL ?= $(ROOT)/.ios-cache/openssl-host/out
OUT ?= $(ROOT)/build/burrow
Z := $(ROOT)/FastSign/Sources/ZSign
B := $(ROOT)/FastSign/Sources/Burrow
CXXFLAGS ?= -O2
FLAGS := -std=c++17 $(CXXFLAGS) -g1 -Wall -Wextra -Wno-deprecated-declarations -MMD -I$(OPENSSL)/include -I$(B) -I$(B)/include -I$(Z)/include -I$(Z)/upstream -I$(Z)/upstream/common
ifneq ($(findstring x86_64,$(shell $(CXX) -dumpmachine)),)
FLAGS += -mbmi2
endif
LIBS ?= $(OPENSSL)/lib/libcrypto.a -lz -lpthread -ldl
BURROW := $(patsubst $(B)/%.cpp,$(OUT)/o/burrow/%.o,$(wildcard $(B)/*.cpp))
ZSIGN := $(patsubst $(Z)/%.cpp,$(OUT)/o/%.o,$(wildcard $(Z)/upstream/*.cpp) $(wildcard $(Z)/upstream/common/*.cpp)) $(patsubst $(Z)/%.c,$(OUT)/o/%.o,$(wildcard $(Z)/upstream/third-party/minizip/*zip.c) $(Z)/upstream/third-party/minizip/ioapi.c)
TOOLS := $(patsubst %.cpp,$(OUT)/%,$(wildcard *.cpp))

all: $(TOOLS)
checks: $(OUT)/hash_check $(OUT)/inflate_check
$(OUT)/o/burrow/%.o: $(B)/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -c $< -o $@
$(OUT)/o/upstream/%.o: $(Z)/upstream/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -w -DZSIGN_VERSION=1.1.3-fastsign -c $< -o $@
$(OUT)/o/upstream/%.o: $(Z)/upstream/%.c
	@mkdir -p $(@D)
	$(CC) $(filter-out -std=c++17,$(FLAGS)) -w -c $< -o $@
$(OUT)/o/%.o: %.cpp
	@mkdir -p $(@D)
	$(CXX) $(FLAGS) -c $< -o $@
$(OUT)/%: $(OUT)/o/%.o $(BURROW) $(ZSIGN)
	$(CXX) $(FLAGS) $^ $(LIBS) -o $@
.SECONDARY:
-include $(shell find $(OUT)/o -name '*.d' 2>/dev/null)
