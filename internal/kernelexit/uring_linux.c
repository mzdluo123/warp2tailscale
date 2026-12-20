//go:build linux && cgo

#define _GNU_SOURCE
#include "uring.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

void w2_ring_close(struct w2_ring *r) {
    if (r->sqes != MAP_FAILED) munmap(r->sqes, r->sqe_size);
    if (r->ring != MAP_FAILED) munmap(r->ring, r->ring_size);
    close(r->fd);
    free(r);
}

struct w2_ring *w2_ring_open(unsigned entries) {
    struct io_uring_params p = {0};
    int fd = syscall(SYS_io_uring_setup, entries, &p);
    if (fd < 0) return NULL;
    struct w2_ring *r = calloc(1, sizeof(*r));
    if (!r) {
        close(fd);
        errno = ENOMEM;
        return NULL;
    }
    r->fd = fd;
    r->ring = MAP_FAILED;
    r->sqes = MAP_FAILED;
    // Probe before accepting any stream, including on vendor kernels.
    struct {
        struct io_uring_probe probe;
        struct io_uring_probe_op ops[IORING_OP_SPLICE + 1];
    } info = {0};
    if (syscall(SYS_io_uring_register, fd, IORING_REGISTER_PROBE, &info,
                IORING_OP_SPLICE + 1) < 0) goto fail;
    if (!(p.features & IORING_FEAT_SINGLE_MMAP) || !(p.features & IORING_FEAT_NODROP) ||
        !(info.ops[IORING_OP_POLL_ADD].flags & IO_URING_OP_SUPPORTED) ||
        !(info.ops[IORING_OP_SPLICE].flags & IO_URING_OP_SUPPORTED)) {
        errno = EOPNOTSUPP;
        goto fail;
    }
    r->sq_entries = p.sq_entries;
    r->cq_entries = p.cq_entries;
    r->ring_size = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cq_size = p.cq_off.cqes + p.cq_entries * sizeof(*r->cqes);
    if (r->ring_size < cq_size) r->ring_size = cq_size;
    r->sqe_size = p.sq_entries * sizeof(*r->sqes);
    r->ring = mmap(NULL, r->ring_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, IORING_OFF_SQ_RING);
    if (r->ring == MAP_FAILED) goto fail;
    r->sqes = mmap(NULL, r->sqe_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED) goto fail;
    r->sq_head = (unsigned *)(r->ring + p.sq_off.head);
    r->sq_tail = (unsigned *)(r->ring + p.sq_off.tail);
    r->cq_head = (unsigned *)(r->ring + p.cq_off.head);
    r->cq_tail = (unsigned *)(r->ring + p.cq_off.tail);
    r->cqes = (struct io_uring_cqe *)(r->ring + p.cq_off.cqes);
    unsigned *array = (unsigned *)(r->ring + p.sq_off.array);
    for (unsigned i = 0; i < p.sq_entries; i++) array[i] = i;
    return r;
fail: {
    int saved = errno;
    w2_ring_close(r);
    errno = saved;
    return NULL;
}
}
