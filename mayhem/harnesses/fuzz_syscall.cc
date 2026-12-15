// Fuzzes sandbox2::Syscall name/argument formatting (syscall.cc + syscall_defs.cc) for
// sandboxee-controlled syscall numbers and arguments, as used in violation reports. The pid-less
// constructor is used, so pointer arguments are formatted but never dereferenced.
#include <cstddef>
#include <cstdint>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "sandboxed_api/config.h"
#include "sandboxed_api/sandbox2/syscall.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  static constexpr sapi::cpu::Architecture kArchs[] = {
      sapi::cpu::kX8664, sapi::cpu::kX86,   sapi::cpu::kPPC64LE,
      sapi::cpu::kArm64, sapi::cpu::kArm,   sapi::cpu::kRiscv64,
      sapi::cpu::kUnknown};
  const auto arch = fdp.PickValueInArray(kArchs);
  const uint64_t nr = fdp.ConsumeBool() ? fdp.ConsumeIntegralInRange<uint64_t>(0, 600)
                                        : fdp.ConsumeIntegral<uint64_t>();
  sandbox2::Syscall::Args args;
  for (auto& a : args) a = fdp.ConsumeIntegral<uint64_t>();
  sandbox2::Syscall sc(arch, nr, args);
  (void)sc.GetName();
  (void)sc.GetDescription();
  for (const auto& s : sc.GetArgumentsDescription()) (void)s.size();
  (void)sandbox2::Syscall::GetArchDescription(arch);
  (void)sandbox2::Syscall::AuditArchToCPUArch(fdp.ConsumeIntegral<uint32_t>());
  return 0;
}
