#pragma once
#include <linux/io_uring.h>
#include <stddef.h>
#include <stdint.h>

// cgo represents anonymous UAPI unions as opaque bytes. Name just the fields
// needed by POLL_ADD so Go can fill the mapped SQEs directly.
struct w2_sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t reserved[2];
    uint32_t len;
    uint16_t poll_events, reserved2;
    uint64_t user_data;
    uint64_t pad[3];
};
_Static_assert(sizeof(struct w2_sqe) == sizeof(struct io_uring_sqe), "SQE size");
#define W2_OFFSET(f) _Static_assert(offsetof(struct w2_sqe, f) == offsetof(struct io_uring_sqe, f), #f)
W2_OFFSET(fd);
W2_OFFSET(poll_events);
W2_OFFSET(user_data);
#undef W2_OFFSET

struct w2_ring {
    int fd;
    size_t ring_size, sqe_size;
    char *ring;
    struct w2_sqe *sqes;
    struct io_uring_cqe *cqes;
    unsigned *sq_head, *sq_tail, *cq_head, *cq_tail;
    unsigned sq_entries, cq_entries;
};

struct w2_ring *w2_ring_open(unsigned entries);
// On successful open Go owns r->fd. This releases only the mappings.
void w2_ring_free(struct w2_ring *r);
