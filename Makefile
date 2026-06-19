# Cmake-free build for the network packet analyzer. Builds the analyzer, the
# fixture generator, and the test driver, then runs the tests via `make test`.

CXX      ?= c++
CXXSTD   := -std=c++17
WARN     := -Wall -Wextra -Wpedantic
OPT      := -O2
CXXFLAGS ?= $(CXXSTD) $(WARN) $(OPT)
INCLUDES := -Iinclude

BUILDDIR := build-make
BIN      := $(BUILDDIR)/pktanalyzer
GEN      := $(BUILDDIR)/gen_sample
TESTBIN  := $(BUILDDIR)/npa_tests
SAMPLE   := examples/sample.pcap

CORE_SRC := src/packet.cpp src/pcap_reader.cpp src/analyzer.cpp src/reporter.cpp
CORE_OBJ := $(patsubst src/%.cpp,$(BUILDDIR)/%.o,$(CORE_SRC))

.PHONY: all clean test sample run

all: $(BIN) $(TESTBIN) sample

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/%.o: src/%.cpp | $(BUILDDIR)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

$(BIN): $(CORE_OBJ) $(BUILDDIR)/main.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(GEN): tools/gen_sample.cpp | $(BUILDDIR)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@

# Regenerate the bundled sample capture from the generator.
sample: $(SAMPLE)

$(SAMPLE): $(GEN)
	$(GEN) $(SAMPLE)

$(TESTBIN): $(CORE_OBJ) $(BUILDDIR)/run_tests.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILDDIR)/run_tests.o: tests/run_tests.cpp | $(BUILDDIR)
	$(CXX) $(CXXFLAGS) -UNDEBUG $(INCLUDES) -c $< -o $@

test: $(TESTBIN) $(SAMPLE)
	$(TESTBIN) $(SAMPLE)

run: $(BIN) $(SAMPLE)
	$(BIN) $(SAMPLE)

clean:
	rm -rf $(BUILDDIR)
