// Harness: the whole `prevail <file.o>` pipeline: ELF loader -> unmarshal -> CFG -> abstract interpretation.
// Mirrors src/main.cpp: ElfObject::get_programs, unmarshal, Program::from_sequence, summarize.
#include <cstdint>
#include <cstddef>
#include <variant>

#include "analysis_context.hpp"
#include "harness_common.hpp"
#include "io/elf_loader.hpp"
#include "ir/program.hpp"
#include "ir/unmarshal.hpp"
#include "platform.hpp"
#include "verifier.hpp"

using namespace prevail;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    harness::ScratchFile file(data, size);
    const VerifierOptions opts = harness::options();
    try {
        ElfObject elf{file.path(), opts, &g_ebpf_platform_linux};
        for (const RawProgram& raw : elf.get_programs()) {
            auto seq = unmarshal(raw, opts);
            if (std::holds_alternative<std::string>(seq)) {
                continue; // reported fault of the program
            }
            Program prog = Program::from_sequence(std::get<InstructionSeq>(seq), raw.info, opts);
            const AnalysisContext context{std::move(prog), opts};
            (void)summarize(context);
        }
    } catch (const RuntimeInputError&) {
        // Rejected input.
    }
    return 0;
}
