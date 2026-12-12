//go:build exitbench

package main

import (
	"log"
	"os"
	"runtime/pprof"
	"strconv"
	"time"
)

// W2_CPUPROFILE=<path> records a CPU profile in benchmark builds, starting
// after W2_CPUPROFILE_DELAY seconds (default 20) for W2_CPUPROFILE_SECONDS
// (default 20), so a download benchmark can skip its warmup.
func init() {
	path := os.Getenv("W2_CPUPROFILE")
	if path == "" {
		return
	}
	seconds := func(name string, def int) time.Duration {
		n, err := strconv.Atoi(os.Getenv(name))
		if err != nil || n < 0 {
			n = def
		}
		return time.Duration(n) * time.Second
	}
	delay, length := seconds("W2_CPUPROFILE_DELAY", 20), seconds("W2_CPUPROFILE_SECONDS", 20)
	go func() {
		time.Sleep(delay)
		f, err := os.Create(path)
		if err != nil {
			log.Print(err)
			return
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			log.Print(err)
			return
		}
		time.Sleep(length)
		pprof.StopCPUProfile()
		f.Close()
		log.Printf("cpu profile written to %s", path)
	}()
}
