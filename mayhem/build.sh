#!/usr/bin/env bash
# mayhem/build.sh — build Sandboxed API's fuzz harnesses and a subset of its own unit tests.
#
# mayhem/CMakeLists.txt embeds upstream (add_subdirectory(..)) and adds the harnesses. Upstream's
# FetchContent dependencies are pre-fetched by the Dockerfile into /opt/toolchains/deps/*/src; a
# writable copy of each goes under mayhem/build/deps-src (libunwind configures and libcap generates
# headers inside their source trees) and FETCHCONTENT_SOURCE_DIR_<NAME> points at it, with
# downloads disconnected, so this script runs offline and is re-runnable.
#
# The unit tests share this build tree, so the sandboxed_api libraries they link carry the same
# ASan/UBSan instrumentation as the harnesses (one tree keeps the build of abseil + protobuf to
# a single pass).
#
# $SANITIZER_FLAGS go on EVERY compile, abseil and protobuf included, not only on sandboxed_api/:
# with ASan on, abseil's raw_hash_set.h defines ABSL_SWISSTABLE_ENABLE_GENERATIONS, which changes
# the layout of its hash tables. Mixing ASan-built sandboxed_api objects with non-ASan libabsl_* /
# libprotobuf is an ODR violation that crashes inside abseil ("Use of moved-from hash table" during
# protobuf's DescriptorPool setup). SanCov (-fsanitize=fuzzer-no-link) stays on sandboxed_api/ only.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export CC CXX

SRC="${SRC:-/mayhem}"
B="$SRC/mayhem/build"
DEPS=/opt/toolchains/deps
mkdir -p "$B/deps-src"

declare -A dep=(
  [ABSL]=abseil-cpp-20260526.0
  [PROTOBUF]=protobuf-34.1
  [LIBUNWIND]=libunwind-1.8.3
  [LIBCAP]=libcap-2.27
  [GOOGLETEST]=googletest-1.17.0
  [BENCHMARK]=benchmark-1.9.5
  [ZLIB]=zlib-1.3.2
)
fc_args=()
for k in "${!dep[@]}"; do
  d="$B/deps-src/${dep[$k]}"
  if [ ! -d "$d" ]; then
    cp -a "$DEPS/${dep[$k]}/src" "$d.tmp"
    chmod -R u+w "$d.tmp"
    mv "$d.tmp" "$d"
  fi
  fc_args+=("-DFETCHCONTENT_SOURCE_DIR_${k}=$d")
done

# mayhem/lsan_off.cc (LeakSanitizer off, ASan/UBSan stay on) is compiled with the sanitizer flags
# and linked into every fuzz, -standalone and test executable by mayhem/CMakeLists.txt.
# SanCov on the project code only when sanitizers are on: the sanitizer runtime provides the
# coverage callbacks the -standalone binaries need.
fuzz_cflags="$SANITIZER_FLAGS $DEBUG_FLAGS"
[ -z "$SANITIZER_FLAGS" ] || fuzz_cflags="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"

cmake -S "$SRC/mayhem" -B "$B/tree" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COVERAGE_FLAGS" \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COVERAGE_FLAGS" \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O1" \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1" \
  -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
  "${fc_args[@]}" \
  -DSAPI_BUILD_EXAMPLES=ON \
  -DSAPI_DOWNLOAD_ZLIB=ON \
  -DSAPI_BUILD_TESTING=ON \
  -DBUILD_TESTING=ON \
  -DSAPI_CLANG_TOOL_EXECUTABLE=/bin/true \
  -DSAPI_FUZZ_COMPILE_FLAGS="$fuzz_cflags" \
  -DSAPI_FUZZ_LINK_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS" \
  -DSAPI_FUZZ_ENGINE="$LIB_FUZZING_ENGINE" \
  -DSAPI_STANDALONE_MAIN="$STANDALONE_FUZZ_MAIN" \
  -DSAPI_LSAN_OFF_SRC="$SRC/mayhem/lsan_off.cc"

# The offline unit tests test.sh runs (it says why the others are left out). mounts_test also needs
# the testcases/minimal_dynamic binary, util_test the testcases/util_communicate binary, and
# sapi_embed_data_test the embed_argv0_helper and
# embed_benchmark_helper executables (add_dependencies upstream), which this target list builds.
TESTS=(sandbox2_minielf_test sandbox2_maps_parser_test sandbox2_syscall_test
       sandbox2_bpfdisassembler_test sandbox2_bpf_evaluator_test
       sandbox2_filtering_test sandbox2_comms_test
       sandbox2_mounts_test sandbox2_testcase_minimal_dynamic
       sandbox2_bpf_helper_test sandbox2_result_test
       sapi_status_test sapi_fileops_test sapi_file_base_test sapi_file_helpers_test
       sapi_checked_math_test sapi_strerror_test sapi_temp_file_test
       embed_file_test sandbox_config_test shared_memory_rpcchannel_test
       sandbox2_asynchronous_byte_transport_test
       sapi_lwbox_runtime_test sapi_lwbox_sandbox_config_test sapi_lwbox_sandboxee_registry_test
       sapi_embed_data_test embed_argv0_helper embed_benchmark_helper
       sandbox2_policybuilder_test sandbox2_pid_waiter_test sandbox2_server_test
       sandbox2_util_test sandbox2_testcase_util_communicate
       sandbox2_seccomp_unotify_test sandbox2_network_proxy_client_test)
cmake --build "$B/tree" -j"$MAYHEM_JOBS" --target mayhem_fuzzers "${TESTS[@]}"

# The unit tests find their testdata at $TEST_SRCDIR/com_google_sandboxed_api/sandboxed_api/...
mkdir -p "$B/testsrc"
ln -sfn "$SRC" "$B/testsrc/com_google_sandboxed_api"
# ...except mounts_test, util_test and embed_data_test, whose testcases/minimal_dynamic,
# testcases/util_communicate and tests/embed_*_helper are built binaries: like upstream's CMake
# (TEST_SRCDIR=${PROJECT_BINARY_DIR}), it gets the build tree of sandboxed_api.
mkdir -p "$B/testbin"
ln -sfn "$B/tree/sapi" "$B/testbin/com_google_sandboxed_api"

ls -l "$B/tree/bin"
