// Harness: the YAML test-suite reader (yaml-cpp, the textual instruction parser, the option parser), the
// first half of what `run_yaml <file>` does (src/test/run_yaml.cpp). The analysis of each case is not run
// here: run_yaml_test_case costs ~0.3 s a case and keeps ~1 GB resident after a hundred inputs, and the
// verifier itself is fuzzed by fuzz_raw_verify on the same instruction sequences.
#include <cstdint>
#include <cstddef>
#include <sstream>
#include <string>

#include "test/ebpf_yaml.hpp"
#include "ebpf_verifier.hpp"

using namespace prevail;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
    try {
        (void)read_yaml_suite(in, "fuzz.yaml");
    } catch (const RuntimeInputError&) {
        // Rejected suite.
    }
    return 0;
}
