// Shared by the prevail harnesses: write the input to a scratch file (ElfObject takes a path),
// and the verifier options every harness uses.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

#include "config.hpp"

namespace harness {

// RAII scratch file under $TMPDIR (fallback /tmp), removed on scope exit.
class ScratchFile {
  public:
    ScratchFile(const uint8_t* data, size_t size) {
        const char* dir = getenv("TMPDIR");
        path_ = std::string(dir && *dir ? dir : "/tmp") + "/prevail-fuzz-XXXXXX";
        const int fd = mkstemp(path_.data());
        if (fd < 0) {
            abort();
        }
        size_t off = 0;
        while (off < size) {
            const ssize_t n = write(fd, data + off, size - off);
            if (n <= 0) {
                abort();
            }
            off += static_cast<size_t>(n);
        }
        close(fd);
    }
    ~ScratchFile() { unlink(path_.c_str()); }
    ScratchFile(const ScratchFile&) = delete;
    ScratchFile& operator=(const ScratchFile&) = delete;
    const std::string& path() const { return path_; }

  private:
    std::string path_;
};

// Default options, with a smaller fixpoint budget (RuntimeConfig::max_fixpoint_evaluations) so that one
// input is a short execution. A program that needs more is rejected by the verifier, as designed.
inline prevail::VerifierOptions options() {
    prevail::VerifierOptions o;
    o.runtime.max_fixpoint_evaluations = 20000;
    return o;
}

} // namespace harness
