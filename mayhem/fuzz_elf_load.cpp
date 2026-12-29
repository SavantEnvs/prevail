// Harness: the ELF loader (ElfObject): ELF parsing, sections, relocations, maps, BTF, CO-RE.
// The entry points are what `prevail <file> --list` and `prevail <file> <section>` call.
#include <cstdint>
#include <cstddef>

#include "harness_common.hpp"
#include "io/elf_loader.hpp"
#include "platform.hpp"

using namespace prevail;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    harness::ScratchFile file(data, size);
    try {
        ElfObject elf{file.path(), harness::options(), &g_ebpf_platform_linux};
        (void)elf.list_programs();
        (void)elf.get_programs();
    } catch (const RuntimeInputError&) {
        // A malformed object is rejected with this error: the documented outcome for untrusted input.
    }
    return 0;
}
