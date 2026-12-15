// Fuzzes sandbox2's network-proxy endpoint filter (network_proxy/filtering): the policy strings
// (AllowIPv4/AllowIPv6 "ip/mask", AllowUnixSocket paths) and the sockaddr bytes a sandboxee sends
// in a connect request, checked by IsEndpointAllowed and printed by AddrToString. The sockaddr
// goes through the same family/size pre-check NetworkProxyServer::ProcessConnectRequest applies
// (network_proxy/server.cc) before it reaches the filter.
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "sandboxed_api/sandbox2/network_proxy/filtering.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  sandbox2::AllowedEndpoints allowed;
  const int nrules = fdp.ConsumeIntegralInRange<int>(0, 4);
  for (int i = 0; i < nrules; ++i) {
    switch (fdp.ConsumeIntegralInRange<int>(0, 2)) {
      case 0:
        (void)allowed.AllowIPv4(fdp.ConsumeRandomLengthString(64),
                                fdp.ConsumeIntegral<uint16_t>());
        break;
      case 1:
        (void)allowed.AllowIPv6(fdp.ConsumeRandomLengthString(96),
                                fdp.ConsumeIntegral<uint16_t>());
        break;
      case 2:
        (void)allowed.AllowUnixSocket(fdp.ConsumeRandomLengthString(128));
        break;
    }
  }
  std::vector<uint8_t> addr = fdp.ConsumeRemainingBytes<uint8_t>();
  if (addr.size() < sizeof(sa_family_t)) return 0;
  const auto* saddr = reinterpret_cast<const sockaddr*>(addr.data());
  const bool is_inet4 =
      addr.size() == sizeof(sockaddr_in) && saddr->sa_family == AF_INET;
  const bool is_inet6 =
      addr.size() == sizeof(sockaddr_in6) && saddr->sa_family == AF_INET6;
  const bool is_unix = addr.size() > offsetof(struct sockaddr_un, sun_path) &&
                       saddr->sa_family == AF_UNIX;
  if (!is_inet4 && !is_inet6 && !is_unix) return 0;
  std::string canonical;
  (void)allowed.IsEndpointAllowed(saddr, addr.size(), &canonical);
  (void)sandbox2::AddrToString(saddr, addr.size());
  return 0;
}
