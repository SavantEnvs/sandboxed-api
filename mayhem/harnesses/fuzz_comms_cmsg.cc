// Fuzzes sandbox2::Comms control-message handling: RecvFD / RecvCreds read a TLV header plus
// SCM_RIGHTS / SCM_CREDENTIALS ancillary data sent by the (untrusted) peer. The peer side builds
// the sendmsg() from the input: TLV tag, TLV length, the control message type, its declared
// cmsg_len and payload, and any trailing stream bytes. The kernel rejects some malformed control
// messages on send; whatever it accepts reaches Comms' cmsg walking.
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "sandboxed_api/sandbox2/comms.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  signal(SIGPIPE, SIG_IGN);
  return 0;
}

namespace {
struct __attribute__((packed)) WireTLV {
  uint32_t tag;
  size_t len;
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  const bool want_creds = fdp.ConsumeBool();
  WireTLV tlv;
  switch (fdp.ConsumeIntegralInRange<int>(0, 2)) {
    case 0: tlv.tag = sandbox2::Comms::kTagFd; break;
    case 1: tlv.tag = sandbox2::Comms::kTagCreds; break;
    default: tlv.tag = fdp.ConsumeIntegral<uint32_t>(); break;
  }
  tlv.len = fdp.ConsumeBool() ? 0 : fdp.ConsumeIntegral<size_t>();
  const bool cmsg_rights = fdp.ConsumeBool();
  const bool send_cmsg = fdp.ConsumeIntegralInRange<int>(0, 7) != 0;
  const size_t nfds = fdp.ConsumeIntegralInRange<size_t>(0, 4);
  const size_t payload_len = fdp.ConsumeIntegralInRange<size_t>(0, 32);
  const size_t declared_len = fdp.ConsumeIntegralInRange<size_t>(0, 48);
  std::vector<uint8_t> payload = fdp.ConsumeBytes<uint8_t>(payload_len);
  payload.resize(payload_len);
  std::vector<uint8_t> trailing = fdp.ConsumeRemainingBytes<uint8_t>();

  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 0;
  int one = 1;
  setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one));

  std::vector<int> sent_fds;
  alignas(cmsghdr) char control[CMSG_SPACE(64)] = {};
  msghdr msg = {};
  iovec iov = {&tlv, sizeof(tlv)};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  if (send_cmsg) {
    cmsghdr* cmsg = reinterpret_cast<cmsghdr*>(control);
    cmsg->cmsg_level = SOL_SOCKET;
    if (cmsg_rights) {
      cmsg->cmsg_type = SCM_RIGHTS;
      std::vector<int> fds;
      for (size_t i = 0; i < nfds; ++i) {
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) fds.push_back(fd);
      }
      sent_fds = fds;
      size_t len = fds.size() * sizeof(int);
      if (len) memcpy(CMSG_DATA(cmsg), fds.data(), len);
      cmsg->cmsg_len = CMSG_LEN(len);
      msg.msg_controllen = CMSG_SPACE(len);
    } else {
      cmsg->cmsg_type = SCM_CREDENTIALS;
      struct ucred cred = {getpid(), getuid(), getgid()};
      size_t len = declared_len;
      // Real credentials first, fuzz bytes after (the kernel validates pid/uid/gid).
      if (!payload.empty()) memcpy(CMSG_DATA(cmsg), payload.data(), payload.size());
      if (len >= sizeof(cred)) memcpy(CMSG_DATA(cmsg), &cred, sizeof(cred));
      cmsg->cmsg_len = CMSG_LEN(len);
      msg.msg_controllen = CMSG_SPACE(len);
    }
  }

  std::thread writer([fd = sv[1], &msg, &trailing] {
    sendmsg(fd, &msg, MSG_NOSIGNAL);
    size_t off = 0;
    while (off < trailing.size()) {
      ssize_t n = send(fd, trailing.data() + off, trailing.size() - off, MSG_NOSIGNAL);
      if (n <= 0) break;
      off += static_cast<size_t>(n);
    }
    close(fd);
  });

  {
    sandbox2::Comms comms(sv[0], "fuzz");
    for (int i = 0; i < 2; ++i) {
      bool ok;
      if (want_creds) {
        pid_t pid;
        uid_t uid;
        gid_t gid;
        ok = comms.RecvCreds(&pid, &uid, &gid);
      } else {
        int fd = -1;
        ok = comms.RecvFD(&fd);
        if (ok && fd >= 0) close(fd);
      }
      if (!ok) break;
    }
  }
  writer.join();
  for (int fd : sent_fds) close(fd);
  return 0;
}
