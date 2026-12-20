#pragma once
#include <stdint.h>

struct w2_ring;
struct w2_op {
    uint64_t id;
    int in, out;
    unsigned len;
    unsigned short events; // poll in for these events, or splice in -> out if zero
    unsigned short link;
};
struct w2_result {
    uint64_t id;
    int res;
};

struct w2_ring *w2_ring_open(unsigned entries);
void w2_ring_close(struct w2_ring *r);
int w2_ring_wait(struct w2_ring *r, const struct w2_op *ops, unsigned count,
                 struct w2_result *results, unsigned capacity);
