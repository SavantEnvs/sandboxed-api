// Fuzzes sandbox2::Mounts' mount-tree bookkeeping (mounts.cc, path validation and resolution):
// a sequence of AddFileAt / AddDirectoryAt / AddTmpfs / Remove / ResolvePath calls with
// input-chosen paths on one Mounts object. CreateMounts (the actual mount syscalls) is not
// called. Host-side lookups of the "outside" paths only stat(), never write.
#include <cstddef>
#include <cstdint>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "sandboxed_api/sandbox2/mounts.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  sandbox2::Mounts mounts;
  int steps = 0;
  while (fdp.remaining_bytes() > 0 && steps++ < 32) {
    switch (fdp.ConsumeIntegralInRange<int>(0, 5)) {
      case 0: {
        std::string outside = fdp.ConsumeRandomLengthString(64);
        std::string inside = fdp.ConsumeRandomLengthString(64);
        (void)mounts.AddFileAt(outside, inside, fdp.ConsumeBool());
        break;
      }
      case 1: {
        std::string outside = fdp.ConsumeRandomLengthString(64);
        std::string inside = fdp.ConsumeRandomLengthString(64);
        (void)mounts.AddDirectoryAt(outside, inside, fdp.ConsumeBool());
        break;
      }
      case 2:
        (void)mounts.AddTmpfs(fdp.ConsumeRandomLengthString(64),
                              fdp.ConsumeIntegral<uint32_t>());
        break;
      case 3:
        (void)mounts.Remove(fdp.ConsumeRandomLengthString(64));
        break;
      case 4:
        (void)mounts.ResolvePath(fdp.ConsumeRandomLengthString(64));
        break;
      case 5:
        (void)mounts.AllowMountPropagation(fdp.ConsumeRandomLengthString(64));
        break;
    }
  }
  return 0;
}
