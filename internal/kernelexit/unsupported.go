//go:build !linux || !cgo

package kernelexit

import (
	"context"
	"errors"
)

func run(context.Context, Config) error {
	return errors.New("kernel mode requires Linux and CGO_ENABLED=1; rebuild with CGO_ENABLED=1 go build ./cmd/exitnode")
}
