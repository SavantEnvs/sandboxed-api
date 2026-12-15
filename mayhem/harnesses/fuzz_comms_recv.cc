// Fuzzes sandbox2::Comms receive side: the TLV framing a sandboxee sends to the host over the
// comms socket (RecvTLV/RecvString/RecvBytes/RecvUint*/RecvBool/RecvProtoBuf/RecvStatus).
//
// Input layout: byte 0 = number of receive calls (1..8), then one opcode byte per call, then the
// raw byte stream the peer writes to the socket (it is closed after the last byte, so a short
// frame ends in EOF rather than a hang).
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

#include "absl/status/status.h"
#include "sandboxed_api/sandbox2/comms.h"
#include "sandboxed_api/util/status.pb.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  signal(SIGPIPE, SIG_IGN);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  size_t nops = data[0] % 8 + 1;
  if (size < 1 + nops) return -1;
  const uint8_t* ops = data + 1;
  const uint8_t* stream = data + 1 + nops;
  size_t stream_len = size - 1 - nops;

  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 0;

  // Peer: write the stream, then close so the receiver sees EOF.
  std::thread writer([fd = sv[1], stream, stream_len] {
    size_t off = 0;
    while (off < stream_len) {
      ssize_t n = send(fd, stream + off, stream_len - off, MSG_NOSIGNAL);
      if (n <= 0) break;
      off += static_cast<size_t>(n);
    }
    close(fd);
  });

  {
    sandbox2::Comms comms(sv[0], "fuzz");
    for (size_t i = 0; i < nops; ++i) {
      bool ok = false;
      switch (ops[i] % 11) {
        case 0: {
          uint32_t tag;
          std::vector<uint8_t> v;
          ok = comms.RecvTLV(&tag, &v);
          break;
        }
        case 1: {
          uint32_t tag;
          std::string v;
          ok = comms.RecvTLV(&tag, &v);
          break;
        }
        case 2: {
          uint32_t tag;
          size_t len;
          uint8_t buf[64];
          ok = comms.RecvTLV(&tag, &len, buf, sizeof(buf));
          break;
        }
        case 3: {
          std::string s;
          ok = comms.RecvString(&s);
          break;
        }
        case 4: {
          std::vector<uint8_t> b;
          ok = comms.RecvBytes(&b);
          break;
        }
        case 5: {
          uint32_t v;
          ok = comms.RecvUint32(&v);
          break;
        }
        case 6: {
          int64_t v;
          ok = comms.RecvInt64(&v);
          break;
        }
        case 7: {
          bool v;
          ok = comms.RecvBool(&v);
          break;
        }
        case 8: {
          sapi::StatusProto p;
          ok = comms.RecvProtoBuf(&p);
          break;
        }
        case 9: {
          sapi::StatusProto p;
          ok = comms.RecvProtoBufWithStatus(&p, 4096).ok();
          break;
        }
        case 10: {
          absl::Status st;
          ok = comms.RecvStatus(&st);
          break;
        }
      }
      if (!ok) break;
    }
  }  // ~Comms closes sv[0]; a writer blocked on a full socket gets EPIPE.
  writer.join();
  return 0;
}
