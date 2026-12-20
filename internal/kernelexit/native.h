#pragma once
#include <stdint.h>

int enter_private_net(void);
int transparent_listener(const char *cc, int v6);
int tcp_progress(int fd, uint64_t *bytes);
