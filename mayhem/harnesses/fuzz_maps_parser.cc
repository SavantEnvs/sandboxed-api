// Fuzzes sandbox2::ParseProcMaps: the host parses the sandboxee's /proc/<pid>/maps text (stack
// traces, violation reports). The input is the maps file content.
#include <cstddef>
#include <cstdint>
#include <string>

#include "sandboxed_api/sandbox2/util/maps_parser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::string contents(reinterpret_cast<const char*>(data), size);
  auto entries = sandbox2::ParseProcMaps(contents);
  if (entries.ok()) {
    for (const auto& e : *entries) (void)e.path.size();
  }
  return 0;
}
