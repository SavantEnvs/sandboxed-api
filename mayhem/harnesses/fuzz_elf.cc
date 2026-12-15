// Fuzzes sandbox2's ELF parser (util/minielf + util/elf_parser): the host parses sandboxee
// binaries and the libraries they load (interpreter, symbols, imported libraries, sections).
// Input byte 0 picks the feature set and mmap vs read; the rest is the ELF file, staged in a
// memfd and parsed through the public ElfFile::ParseFromFd / GetSectionLocation entry points.
#include <sys/mman.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>

#include "sandboxed_api/sandbox2/util/minielf.h"
#include "sandboxed_api/util/fileops.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const uint8_t mode = data[0];
  data++;
  size--;
  int fd = memfd_create("fuzz_elf", MFD_CLOEXEC);
  if (fd < 0) return 0;
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, data + off, size - off);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  lseek(fd, 0, SEEK_SET);
  const uint32_t features = mode & sandbox2::ElfFile::kAll;
  const bool use_mmap = mode & 0x80;
  int dupfd = dup(fd);
  if (dupfd >= 0) {
    auto elf = sandbox2::ElfFile::ParseFromFd(
        sapi::file_util::fileops::FDCloser(dupfd), features, use_mmap);
    if (elf.ok()) {
      (void)elf->interpreter();
      for (const auto& sym : elf->symbols()) (void)sym.name.size();
      for (const auto& lib : elf->imported_libraries()) (void)lib.size();
    }
  }
  lseek(fd, 0, SEEK_SET);
  (void)sandbox2::ElfFile::GetSectionLocation(fd, ".text");
  close(fd);
  return 0;
}
