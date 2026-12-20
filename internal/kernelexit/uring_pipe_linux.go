//go:build linux && cgo

package kernelexit

import "golang.org/x/sys/unix"

const (
	pipeLimit  = 512
	pipeBudget = 32 << 20
	coldPipe   = 64 << 10
	maxPipe    = 1 << 20
)

type relayPipe struct {
	fd      [2]int
	size    int
	ceiling int
}

// Loop-owned. Cached pipes count against both limits just like active ones.
type pipePool struct {
	free         []*relayPipe
	count, bytes int
}

func (p *pipePool) available() bool {
	return len(p.free) != 0 || p.count < pipeLimit && p.bytes+coldPipe <= pipeBudget
}

func (p *pipePool) get() (*relayPipe, error) {
	if n := len(p.free); n != 0 {
		r := p.free[n-1]
		p.free = p.free[:n-1]
		return r, nil
	}
	r := &relayPipe{ceiling: maxPipe}
	if err := unix.Pipe2(r.fd[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	fd := uintptr(r.fd[0])
	size, err := unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
	if err == nil && size > coldPipe {
		size, err = unix.FcntlInt(fd, unix.F_SETPIPE_SZ, coldPipe)
	}
	if err != nil {
		unix.Close(r.fd[0])
		unix.Close(r.fd[1])
		return nil, err
	}
	r.size = size
	p.count++
	p.bytes += size
	return r, nil
}

// Called only between transfers on an empty pipe. Keep headroom for new
// readers and don't repeat denied resize syscalls on every hot-path CQE.
func (p *pipePool) grow(r *relayPipe) {
	if r.size >= r.ceiling {
		return
	}
	target := max(256<<10, 2*r.size)
	if p.bytes-r.size+target > pipeBudget-maxPipe {
		return
	}
	size, err := unix.FcntlInt(uintptr(r.fd[0]), unix.F_SETPIPE_SZ, target)
	if err != nil {
		r.ceiling = r.size
		return
	}
	p.bytes += size - r.size
	r.size = size
}

func (p *pipePool) put(r *relayPipe, dirty bool) {
	if !dirty && len(p.free) < 32 {
		p.free = append(p.free, r)
		return
	}
	unix.Close(r.fd[0])
	unix.Close(r.fd[1])
	p.count--
	p.bytes -= r.size
}

func (p *pipePool) close() {
	for _, r := range p.free {
		p.put(r, true)
	}
	p.free = nil
}
