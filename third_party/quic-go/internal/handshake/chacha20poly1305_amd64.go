//go:build amd64 && gc && !purego

package handshake

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"

	ssse3 "github.com/tailscale/wireguard-go/tsasm/amd64/chacha20poly1305"
)

// x/crypto only has an AVX2 kernel and otherwise runs generic Go.
var useSSSE3ChaCha = ssse3.Available() && !(cpu.X86.HasAVX2 && cpu.X86.HasBMI2)

func newChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if useSSSE3ChaCha {
		return ssse3.New(key)
	}
	return chacha20poly1305.New(key)
}
