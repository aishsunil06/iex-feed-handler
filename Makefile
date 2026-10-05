# No cmake on the dev box, so the build is a plain Makefile. mingw32-make on
# Windows, make elsewhere.

CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS  ?=

LIB_SRCS  := src/symbol.cpp src/pcap.cpp src/iextp.cpp src/deep.cpp \
             src/book.cpp src/stats.cpp src/pipeline.cpp
MAIN_SRCS := src/main.cpp
TEST_SRCS := tests/framework.cpp tests/test_types.cpp tests/test_pcap.cpp \
             tests/test_iextp.cpp tests/test_deep.cpp tests/test_book.cpp \
             tests/test_stats.cpp tests/test_pipeline.cpp

LIB_OBJS  := $(LIB_SRCS:.cpp=.o)
MAIN_OBJS := $(MAIN_SRCS:.cpp=.o)
TEST_OBJS := $(TEST_SRCS:.cpp=.o)

ifeq ($(OS),Windows_NT)
  EXT := .exe
  RM_F := del /Q
else
  EXT :=
endif

FEEDHANDLER := iexfh$(EXT)
TESTRUNNER  := iexfh_tests$(EXT)

.PHONY: all test clean
all: $(FEEDHANDLER) $(TESTRUNNER)

$(FEEDHANDLER): $(LIB_OBJS) $(MAIN_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

$(TESTRUNNER): $(LIB_OBJS) $(TEST_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

test: $(TESTRUNNER)
	./$(TESTRUNNER)

clean:
	-rm -f $(LIB_OBJS) $(MAIN_OBJS) $(TEST_OBJS) $(FEEDHANDLER) $(TESTRUNNER)
