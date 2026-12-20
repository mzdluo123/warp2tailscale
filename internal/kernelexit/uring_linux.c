//go:build linux && cgo

#define _GNU_SOURCE
#include "uring.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

// One submitter, no SQPOLL. The kernel never retains pointers into Go memory.
struct w2_ring {
    int fd;
    size_t ring_size, sqe_size;
    char *ring;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    unsigned *sq_head, *sq_tail, *cq_head, *cq_tail;
    unsigned sq_entries, cq_entries;
};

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

// Flush the entire batch (including short submissions) and wait for at least
// one completion. A signal may interrupt enter even after the SQ advanced.
int w2_ring_wait(struct w2_ring *r, const struct w2_op *ops, unsigned count,
                 struct w2_result *results, unsigned capacity) {
    unsigned tail = *r->sq_tail;
    do {
        unsigned head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
        // A read/write pair must be submitted by the same enter call.
        while (count && tail - head + ops->link < r->sq_entries) {
            struct io_uring_sqe *sqe = &r->sqes[tail++ & (r->sq_entries - 1)];
            if (ops->events) {
                *sqe = (struct io_uring_sqe){.opcode = IORING_OP_POLL_ADD, .fd = ops->in,
                    .poll_events = ops->events, .user_data = ops->id};
            } else {
                *sqe = (struct io_uring_sqe){.opcode = IORING_OP_SPLICE, .fd = ops->out,
                    .flags = ops->link ? IOSQE_IO_HARDLINK : 0,
                    .splice_fd_in = ops->in, .splice_off_in = -1, .off = -1,
                    .len = ops->len, .splice_flags = SPLICE_F_NONBLOCK, .user_data = ops->id};
            }
            ops++;
            count--;
        }
        __atomic_store_n(r->sq_tail, tail, __ATOMIC_RELEASE);
        int n = syscall(SYS_io_uring_enter, r->fd, tail - head, count ? 0 : 1,
                        IORING_ENTER_GETEVENTS, NULL, 0);
        if (n < 0 && errno != EINTR) return -errno;
    } while (count || tail != __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE));

    unsigned head = *r->cq_head;
    unsigned ready = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE) - head;
    if (ready > capacity) ready = capacity;
    for (unsigned i = 0; i < ready; i++) {
        struct io_uring_cqe *cqe = &r->cqes[head++ & (r->cq_entries - 1)];
        results[i] = (struct w2_result){.id = cqe->user_data, .res = cqe->res};
    }
    __atomic_store_n(r->cq_head, head, __ATOMIC_RELEASE);
    return ready;
}
