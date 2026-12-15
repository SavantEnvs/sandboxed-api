// Fuzzes sandbox2's seccomp-BPF disassembler and evaluator: the first sizeof(seccomp_data) bytes
// are the syscall being checked, the rest is a classic-BPF program (8-byte sock_filter
// instructions) that is disassembled (bpf::Disasm) and run (bpf::Evaluate).
#include <linux/filter.h>
#include <linux/seccomp.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "absl/types/span.h"
#include "sandboxed_api/sandbox2/bpf_evaluator.h"
#include "sandboxed_api/sandbox2/bpfdisassembler.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < sizeof(seccomp_data)) return -1;
  seccomp_data sd;
  memcpy(&sd, data, sizeof(sd));
  data += sizeof(sd);
  size -= sizeof(sd);
  std::vector<sock_filter> prog(size / sizeof(sock_filter));
  if (!prog.empty()) memcpy(prog.data(), data, prog.size() * sizeof(sock_filter));
  absl::Span<const sock_filter> span(prog);
  (void)sandbox2::bpf::Disasm(span);
  (void)sandbox2::bpf::Evaluate(span, sd);
  return 0;
}
