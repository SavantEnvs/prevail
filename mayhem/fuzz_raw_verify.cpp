// Harness: raw eBPF bytecode -> unmarshal -> CFG -> verifier (what a loader hands to the verifier).
// Input: 1 byte selecting the program type, then 8-byte eBPF instructions.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <variant>

#include "analysis_context.hpp"
#include "harness_common.hpp"
#include "ir/program.hpp"
#include "ir/unmarshal.hpp"
#include "platform.hpp"
#include "verifier.hpp"

using namespace prevail;

static const char* const kSections[] = {"unspec", "xdp", "socket", "kprobe", "sk_skb", "cgroup/sock",
                                        "sched_cls", "tracepoint", "cgroup/skb", "sockops", "lwt_in", "perf_event"};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 + sizeof(EbpfInst)) {
        return -1; // not even one instruction
    }
    const char* section = kSections[data[0] % (sizeof(kSections) / sizeof(kSections[0]))];
    data++;
    size--;
    const size_t count = size / sizeof(EbpfInst);
    RawProgram raw;
    raw.section_name = section;
    raw.prog.resize(count);
    std::memcpy(raw.prog.data(), data, count * sizeof(EbpfInst));
    raw.info.platform = &g_ebpf_platform_linux;
    raw.info.type = g_ebpf_platform_linux.get_program_type(section, "");

    const VerifierOptions opts = harness::options();
    try {
        auto seq = unmarshal(raw, opts);
        if (std::holds_alternative<std::string>(seq)) {
            return 0; // reported fault of the program
        }
        Program prog = Program::from_sequence(std::get<InstructionSeq>(seq), raw.info, opts);
        const AnalysisContext context{std::move(prog), opts};
        (void)summarize(context);
    } catch (const RuntimeInputError&) {
        // Rejected program.
    }
    return 0;
}
