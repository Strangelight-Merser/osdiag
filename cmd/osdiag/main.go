package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"osdiag/internal/collect"
	"osdiag/internal/doctor"
	"osdiag/internal/labsvc"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: osdiag doctor | cpu-bench | observe [--windows N] [--top N]")
	}
	switch os.Args[1] {
	case "doctor":
		if len(os.Args) != 2 {
			return fmt.Errorf("usage: osdiag doctor")
		}
		r := doctor.Check()
		if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
			return err
		}
		if !r.OK {
			return fmt.Errorf("kernel preflight failed; see JSON checks")
		}
		return nil
	case "cpu-bench":
		fs := flag.NewFlagSet("cpu-bench", flag.ContinueOnError)
		cpu := fs.Int("cpu", 0, "worker CPU and same-core interferer CPU")
		other := fs.Int("other-cpu", 1, "different interferer CPU")
		rounds := fs.Int("rounds", 250000, "integer rounds per request")
		duration := fs.Duration("duration", 10*time.Second, "duration per phase")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected cpu-bench argument")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return labsvc.Bench(ctx, os.Stdout, *cpu, *other, *rounds, *duration)
	case "observe":
		fs := flag.NewFlagSet("observe", flag.ContinueOnError)
		windows := fs.Int("windows", 0, "number of one-second windows (0 until interrupted)")
		pid := fs.Uint("pid", 0, "kernel process ID (all matching threads)")
		tid := fs.Uint("tid", 0, "kernel thread ID")
		top := fs.Int("top", 5, "number of incoming thread IDs per window")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *windows < 0 || *top < 1 || *pid > 0x7fffffff || *tid > 0x7fffffff {
			return fmt.Errorf("expected nonnegative windows, positive top and kernel IDs in [0, 2147483647]")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return collect.ObserveTarget(ctx, os.Stdout, *windows, *top, uint32(*pid), uint32(*tid))
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}
