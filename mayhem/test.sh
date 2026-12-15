#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own gtest unit tests, built by mayhem/build.sh: every upstream test binary that runs
# offline without a sandbox. They cover the code the harnesses fuzz (ELF parser, maps parser,
# syscall tables, BPF disassembler/evaluator/helpers, network-proxy filter, Comms TLV/fd/creds IPC,
# MountTree/Mounts and path handling, the asynchronous byte transport over a Comms pair), the
# sapi::util helpers it is built on (status, file ops, paths, temp files, checked math, strerror),
# embedded files (incl. embed_data_test: the TOC of data embedded in an unmapped ELF section,
# found through sandbox2::minielf, and materialized by spawned plain helper executables), the shared-memory RPC channel,
# PolicyBuilder (policies built with TryBuild() and run through the BPF evaluator, no seccomp
# installed), PidWaiter (on a mocked waitpid), the network-proxy server (NetworkProxyServer over a
# socketpair, with the AllowedEndpoints filter), the network-proxy client (over a socketpair and a
# SIGSYS trap), sandbox2::util (memfd, /proc/self, ForkWithFlags, reads and writes of its own
# memory, and the plain testcases/util_communicate helper), the seccomp user-notification wrapper
# (on a mocked SeccompUnotify), and the lwbox runtime, sandbox config and
# sandboxee registry (a mocked RPC channel / fake sandbox, no sandboxee). Each binary's gtest
# summary is parsed; a binary that is missing or ends without a summary counts as a failure.
#
# Left out, because they cannot run in an unprivileged container build without a live sandbox:
#  * they run a Sandbox2/Executor or fork a sandboxee: sandbox2_test, policy_test, buffer_test,
#    ipc_test, limits_test, notify_test, namespace_test, sanitizer_test, stack_trace_test,
#    forkserver_test, global_forkclient*_test, network_proxy_test, landlock_test,
#    sapi_test, sandbox_pool_test, and the examples' tests;
#  * they ptrace a forked child (regs_test) or install a seccomp filter in the test process
#    (syscall_trap_test);
#  * they assert wall-clock timings, which depend on host speed: deadline_manager_test,
#    latency_stop_watch_test;
#  * generator_test needs the LLVM clang_generator, which build.sh does not build;
#  * filewrapper_test fails under upstream's own CMake build: it expects the payload Bazel's genrule
#    writes ("filewrapper test embedded payload\n", tools/filewrapper/BUILD), but CMake embeds the
#    checked-in 256-byte testdata/filewrapper_embedded.bin instead.
#
# comms_test excludes the 4 tests that send an empty TLV: under the halting UBSan build each stops on
# the same memcpy(dst, nullptr, 0) in Comms::SendTLV (comms.cc:269), a real upstream UB that halts the
# whole binary. Its 53 other tests run.
# pid_waiter_test excludes NotifyConcurrent: it never joins its notify thread, and the open-source
# sapi::Thread (util/thread.h) has no joining destructor, so ~std::thread on a joinable thread calls
# std::terminate ("terminate called without an active exception", exit 134) and aborts the whole
# binary, in any build. Its 13 other tests run.
B="$SRC/mayhem/build"
S="$B/tree/sapi/sandboxed_api"
T="$S/sandbox2"
# Testdata is read at $TEST_SRCDIR/com_google_sandboxed_api/sandboxed_api/...: the source tree for
# most tests, the build tree for mounts_test, util_test and embed_data_test
# (testcases/minimal_dynamic, testcases/util_communicate and tests/embed_*_helper are built binaries).
SRCDIR_SOURCE="$B/testsrc"
declare -A SRCDIR=([sandbox2/mounts_test]="$B/testbin" [sandbox2/util_test]="$B/testbin"
                   [tests/sapi_embed_data_test]="$B/testbin")
# CreateNamedTempFile(GetTestTempPath()) creates "$TEST_TMPDIR" + "XXXXXX", a sibling of the
# directory, so it must sit in a writable parent (a bare /tmp would mean /tmpXXXXXX in /).
TEST_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/sapi-test.XXXXXX")"; export TEST_TMPDIR
trap 'rm -rf "$TEST_TMPDIR"' EXIT
# Comms tests write to a closed socket and expect an EPIPE failure (as under Bazel), not SIGPIPE.
trap '' PIPE
COMMS_EMPTY_TLV='CommsTest.TestSendRecvEmptyArray:CommsTest.TestSendRecvEmptyTLV:CommsTest.TestSendRecvEmptyTLV2:CommsTest.TestSendRecvBarrier'
declare -A ARGS=([sandbox2/sandbox2_comms_test]="--gtest_filter=-$COMMS_EMPTY_TLV"
                 [sandbox2/util/pid_waiter_test]="--gtest_filter=-PidWaiterTest.NotifyConcurrent")
# Paths under $S, the build tree of sandboxed_api/.
TESTS=(sandbox2/util/minielf_test sandbox2/util/maps_parser_test sandbox2/syscall_test
       sandbox2/bpfdisassembler_test sandbox2/bpf_evaluator_test
       sandbox2/network_proxy/filtering_test sandbox2/sandbox2_comms_test
       sandbox2/mounts_test sandbox2/util/bpf_helper_test sandbox2/result_test
       util/status_test util/fileops_test util/file_base_test util/file_helpers_test
       util/checked_math_test util/strerror_test util/temp_file_test
       embed_file_test sandbox_config_test shared_memory_rpcchannel_test
       sandbox2/util/asynchronous_byte_transport_test
       lwbox/runtime/sapi_lwbox_runtime_test lwbox/runtime/sapi_lwbox_sandbox_config_test
       lwbox/runtime/sapi_lwbox_sandboxee_registry_test tests/sapi_embed_data_test
       sandbox2/policybuilder_test sandbox2/util/pid_waiter_test
       sandbox2/network_proxy/server_test sandbox2/util_test
       sandbox2/util/seccomp_unotify_test sandbox2/network_proxy/client_test)
# seccomp_unotify_test hands fd 1 to SeccompUnotify::Init(FDCloser(1)), which closes stdout, so its
# gtest summary never reaches the captured output: its counts are read from the gtest XML report.
declare -A XMLOUT=([sandbox2/util/seccomp_unotify_test]=1)
passed=0 failed=0 skipped=0
for t in "${TESTS[@]}"; do
  if [ ! -x "$S/$t" ]; then
    echo "MISSING test binary $S/$t (build.sh should have built it)" >&2
    failed=$((failed + 1)); continue
  fi
  xml=""
  [ -z "${XMLOUT[$t]:-}" ] || xml="$TEST_TMPDIR/$(basename "$t").xml"
  out=$(cd "$T" && TEST_SRCDIR="${SRCDIR[$t]:-$SRCDIR_SOURCE}" timeout 600 "$S/$t" ${ARGS[$t]:-} \
          ${xml:+--gtest_output=xml:$xml} 2>&1); rc=$?
  if [ -n "$xml" ]; then
    # <testsuites tests=N failures=F disabled=D errors=E ...>; skipped tests have result="skipped".
    p="" f="" s=""
    root=$(grep -m1 '<testsuites ' "$xml" 2>/dev/null)
    if [ -n "$root" ]; then
      attr() { printf '%s\n' "$root" | sed -n "s/.* $1=\"\([0-9]*\)\".*/\1/p"; }
      n=$(attr tests) f=$(( $(attr failures) + $(attr errors) )) s=$(grep -c 'result="skipped"' "$xml")
      p=$(( n - f - s - $(attr disabled) ))
    fi
  else
    p=$(printf '%s\n' "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) test.*/\1/p' | tail -1)
    f=$(printf '%s\n' "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) test.*/\1/p' | tail -1)
    s=$(printf '%s\n' "$out" | sed -n 's/^\[  SKIPPED \] \([0-9]*\) test.*/\1/p' | tail -1)
  fi
  if [ -z "$p" ] && [ -z "$f" ]; then
    echo "FAIL $t: no gtest summary (exit $rc)"; printf '%s\n' "$out" | tail -20
    failed=$((failed + 1)); continue
  fi
  p=${p:-0} f=${f:-0} s=${s:-0}
  [ "$rc" -eq 0 ] || [ "$f" -gt 0 ] || f=1
  echo "$t: passed=$p failed=$f skipped=$s"
  [ "$f" -eq 0 ] || printf '%s\n' "$out" | grep -E '^\[  FAILED  \]' || true
  [ "$f" -eq 0 ] || [ -z "$xml" ] || grep -B1 '<failure' "$xml" || true
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
done
emit_ctrf "gtest" "$passed" "$failed" "$skipped"
