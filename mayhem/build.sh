#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Upstream's CMake fetches GSL and expects the libbtf / bpf_conformance / elfio submodules, which a
# checkout does not carry. The Dockerfile caches them (pinned) under /opt/toolchains/deps, and this
# script compiles upstream's own sources directly against them (no network, re-runnable).
D=/opt/toolchains/deps
INC=(-I"$SRC/src" -I"$SRC/external"
     -isystem "$D/gsl-4.2.2/src/include"
     -isystem "$D/elfio-660e905/src"
     -isystem "$D/bpf-conformance-5feac6e/src/lib/include" -isystem "$D/bpf-conformance-5feac6e/src/lib/src"
     -isystem "$D/libbtf-505214b/src" -isystem "$D/libbtf-505214b/src/libbtf")
DEFS=(-DSIZEOF_VOID_P=8 -DSIZEOF_LONG=8 -DBPF_CONFORMANCE_HAS_ELFIO)
CXXSTD=(-std=c++23)

LIB_SRC=$(sed -n '/^set(prevail_LIB_SRC/,/^)/p' CMakeLists.txt | grep -o 'src/[A-Za-z0-9_/]*\.cpp')
BTF_SRC="btf_json btf_map btf_parse btf_type_data btf_write"
for f in $BTF_SRC; do EXT_SRC+=" $D/libbtf-505214b/src/libbtf/$f.cpp"; done
for f in bpf_assembler bpf_disassembler bpf_test_parser bpf_conformance bpf_writer; do
  EXT_SRC+=" $D/bpf-conformance-5feac6e/src/lib/src/$f.cc"; done
TEST_LIB_SRC="src/test/ebpf_yaml.cpp src/test/marshal.cpp src/test/parse.cpp"
ALL_SRC="$LIB_SRC $EXT_SRC $TEST_LIB_SRC"

# compile_all <outdir> <flags...>: one object per source file, in parallel.
compile_all() {
  local out="$1"; shift
  mkdir -p "$out"
  printf '%s\n' $ALL_SRC | xargs -P "$MAYHEM_JOBS" -I{} bash -c '
    src="$1"; out="$2"; shift 2
    obj="$out/$(echo "$src" | sed "s|^/||; s|/|_|g").o"
    $CXX "$@" -c "$src" -o "$obj"' _ {} "$out" "$@"
}

YAMLCPP=/usr/lib/x86_64-linux-gnu/libyaml-cpp.a
[ -f "$YAMLCPP" ] || YAMLCPP=-lyaml-cpp

# 1) The sanitized, SanCov-instrumented project (fuzz flags).
FUZZ_FLAGS=(${CXXSTD[@]} $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link "${DEFS[@]}" "${INC[@]}")
compile_all "$SRC/build-fuzz" "${FUZZ_FLAGS[@]}"

# 2) The harnesses: a libFuzzer binary and a standalone reproducer each.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$SRC/build-fuzz/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$SRC/build-fuzz/lsan_off.o"
for h in fuzz_elf_load fuzz_elf_verify fuzz_raw_verify fuzz_yaml; do
  $CXX "${FUZZ_FLAGS[@]}" -I"$SRC/mayhem" -c "$SRC/mayhem/$h.cpp" -o "$SRC/build-fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$SRC/build-fuzz/$h.o" "$SRC"/build-fuzz/src_*.o \
      "$SRC"/build-fuzz/opt_*.o "$SRC/build-fuzz/lsan_off.o" "$YAMLCPP" -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$SRC/build-fuzz/$h.o" "$SRC/build-fuzz/standalone_main.o" "$SRC"/build-fuzz/src_*.o \
      "$SRC"/build-fuzz/opt_*.o "$SRC/build-fuzz/lsan_off.o" "$YAMLCPP" -o "$SRC/$h-standalone"
done

# 3) The test suite: upstream's YAML runner (src/test/run_yaml.cpp) with the project's NORMAL flags
#    (no sanitizers); mayhem/test.sh runs it on test-data/*.yaml.
TEST_FLAGS=(${CXXSTD[@]} -O1 $COVERAGE_FLAGS "${DEFS[@]}" "${INC[@]}")
compile_all "$SRC/build-test" "${TEST_FLAGS[@]}"
$CXX "${TEST_FLAGS[@]}" -c "$SRC/src/test/run_yaml.cpp" -o "$SRC/build-test/run_yaml.o"
$CXX $COVERAGE_FLAGS "$SRC/build-test/run_yaml.o" "$SRC"/build-test/src_*.o "$SRC"/build-test/opt_*.o "$YAMLCPP" \
    -o "$SRC/run_yaml-test"
