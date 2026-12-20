#pragma once
#include <linux/io_uring.h>
#include <stddef.h>
#include <stdint.h>

// cgo represents anonymous UAPI unions as opaque bytes. Name just the fields
// needed by splice and poll so Go can fill the mapped SQEs directly.
struct w2_sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, splice_off_in;
    uint32_t len, splice_flags;
    uint64_t user_data;
    uint32_t reserved;
    int32_t splice_fd_in;
    uint64_t pad[2];
};
_Static_assert(sizeof(struct w2_sqe) == sizeof(struct io_uring_sqe), "SQE size");
#define W2_OFFSET(f) _Static_assert(offsetof(struct w2_sqe, f) == offsetof(struct io_uring_sqe, f), #f)
W2_OFFSET(fd);
W2_OFFSET(off);
W2_OFFSET(splice_off_in);
W2_OFFSET(len);
W2_OFFSET(splice_flags);
W2_OFFSET(user_data);
W2_OFFSET(splice_fd_in);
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
void w2_ring_close(struct w2_ring *r);
