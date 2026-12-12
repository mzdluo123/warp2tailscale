package proxy

import (
	"errors"
	"sync"
)

// DefaultMaxBrutalGroups bounds the distinct Brutal rates one device may hold
// open at the same time when Server.MaxBrutalGroupsPerPeer is zero.
const DefaultMaxBrutalGroups = 4

var errBrutalBudget = errors.New("device Brutal budget exhausted")

// brutalLedger counts open proxy connections per device and requested rate.
// Connections at one rate share a pacing group, so only distinct rates add to
// a device's total. Without this check a device could request 999, 998, ...
// Mbit/s and obtain one independent budget per rate.
type brutalLedger struct {
	mu    sync.Mutex
	peers map[string]map[int64]int // device -> rate in bytes/s -> open connections
}

// acquire admits one connection at rate for peer when the sum of the device's
// distinct active rates stays within limit and the number of distinct rates
// stays within groups. The returned function releases it exactly once.
func (l *brutalLedger) acquire(peer string, rate, limit int64, groups int) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rates := l.peers[peer]
	if rates[rate] == 0 {
		total := rate
		for r := range rates {
			total += r
		}
		if total > limit || len(rates) >= groups {
			return nil, errBrutalBudget
		}
	}
	if rates == nil {
		if l.peers == nil {
			l.peers = make(map[string]map[int64]int)
		}
		rates = make(map[int64]int)
		l.peers[peer] = rates
	}
	rates[rate]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if rates[rate]--; rates[rate] == 0 {
				delete(rates, rate)
				if len(rates) == 0 {
					delete(l.peers, peer)
				}
			}
		})
	}, nil
}
