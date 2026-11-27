package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"osdiag/internal/collect"
	"osdiag/internal/doctor"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: osdiag doctor | observe [--windows N] [--top N]")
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
	case "observe":
		fs := flag.NewFlagSet("observe", flag.ContinueOnError)
		windows := fs.Int("windows", 0, "number of one-second windows (0 until interrupted)")
		top := fs.Int("top", 5, "number of incoming thread IDs per window")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *windows < 0 || *top < 1 {
			return fmt.Errorf("expected --windows >= 0 and --top >= 1")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return collect.Observe(ctx, os.Stdout, *windows, *top)
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}
