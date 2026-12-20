//go:build linux && cgo

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/tcp.h>
#include <string.h>
#include "native.h"
#include <sched.h>
#include <unistd.h>

// Called only on a dedicated OS thread. The listening socket keeps its
// namespace when the host-side accept loop takes ownership of the fd.
int enter_private_net(void) {
    return unshare(CLONE_NEWNET);
}

int transparent_listener(const char *cc, int v6) {
    int family = v6 ? AF_INET6 : AF_INET;
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    const int one = 1;
    struct sockaddr_in v4addr = {.sin_family = AF_INET, .sin_port = htons(15001)};
    struct sockaddr_in6 v6addr = {.sin6_family = AF_INET6, .sin6_port = htons(15001)};
    if ((v6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one))) ||
        setsockopt(fd, v6 ? IPPROTO_IPV6 : SOL_IP,
                   v6 ? IPV6_TRANSPARENT : IP_TRANSPARENT, &one, sizeof(one)) ||
        setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, cc, strlen(cc)) ||
        (v6 ? bind(fd, (struct sockaddr *)&v6addr, sizeof(v6addr))
            : bind(fd, (struct sockaddr *)&v4addr, sizeof(v4addr))) ||
        listen(fd, SOMAXCONN)) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

// An idle check must not wrap the Go TCP connections (which would disable
// splice). Sample actual payload progress, ignoring pure ACKs and keepalives.
int tcp_progress(int fd, uint64_t *bytes) {
    struct tcp_info info = {0};
    socklen_t len = sizeof(info);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) < 0)
        return -1;
    *bytes = info.tcpi_bytes_received + info.tcpi_bytes_acked;
    return 0;
}
