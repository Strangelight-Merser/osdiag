package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"osdiag/internal/collect"
	"osdiag/internal/diagnose"
	"osdiag/internal/doctor"
	"osdiag/internal/explain"
	"osdiag/internal/labsvc"
	"osdiag/internal/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: osdiag doctor | lab-run | cpu-bench | observe [--windows N] [--top N] | replay [--format json|md] <file> | explain [--format md|json] [--provider offline|compatible] <file> | serve [--addr 127.0.0.1:8080] [--blind] [--truth-file path] <file...>")
	}
	switch os.Args[1] {
	case "serve":
		return serve(os.Args[2:])
	case "explain":
		return runExplain(os.Args[2:], os.Stdout)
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
	case "replay":
		return replay(os.Args[2:], os.Stdout)
	case "lab-run":
		fs := flag.NewFlagSet("lab-run", flag.ContinueOnError)
		cpu := fs.Int("cpu", 0, "worker CPU")
		rounds := fs.Int("rounds", 250000, "integer rounds per request")
		dir := fs.String("data-dir", "", "directory for the dedicated direct-read file")
		out := fs.String("out", "build/recordings", "recording directory")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected lab-run argument")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return labsvc.Record(ctx, *cpu, *rounds, *dir, *out)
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

func replay(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	format := fs.String("format", "json", "output format (json or md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (*format != "json" && *format != "md") {
		return fmt.Errorf("usage: osdiag replay [--format json|md] <facts_or_report.json>")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var facts diagnose.Facts
	if err = json.Unmarshal(data, &facts); err != nil {
		return fmt.Errorf("decode recording: %w", err)
	}
	if code := diagnose.ValidateHeader(facts); code != "" {
		return fmt.Errorf("%s (schema_version=%d, ruleset=%q, origin=%q)", code, facts.SchemaVersion, facts.Ruleset, facts.Origin)
	}
	report := diagnose.Decide(facts)
	if *format == "md" {
		_, err = io.WriteString(out, diagnose.RenderMarkdown(report))
		return err
	}
	return json.NewEncoder(out).Encode(report)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	blind := fs.Bool("blind", false, "hide verdict and truth until reveal")
	shuffle := fs.Bool("shuffle", false, "shuffle case order in blind mode")
	truth := fs.String("truth", "", "optional ground truth cause override")
	truthFile := fs.String("truth-file", "", "optional independent JSON map from filename to ground-truth cause")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: osdiag serve [--addr 127.0.0.1:8080] [--blind] [--shuffle] [--truth-file path] <recording.json...>")
	}
	truthMap, err := web.LoadTruthMap(*truthFile)
	if err != nil {
		return err
	}
	cases, err := web.LoadFiles(fs.Args(), *blind, *truth, truthMap, *shuffle)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           web.NewServer(cases, *blind).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		shutCtx, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Fprintf(os.Stderr, "osdiag serve listening on http://%s (cases=%d, blind=%v)\n", *addr, len(cases), *blind)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func runExplain(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	format := fs.String("format", "md", "output format (md or json)")
	provider := fs.String("provider", "offline", "explanation provider (offline or compatible)")
	endpoint := fs.String("endpoint", os.Getenv("OSDIAG_LLM_ENDPOINT"), "OpenAI-compatible chat completions endpoint")
	model := fs.String("model", os.Getenv("OSDIAG_LLM_MODEL"), "model name for compatible provider")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (*format != "md" && *format != "json") || (*provider != "offline" && *provider != "compatible") {
		return fmt.Errorf("usage: osdiag explain [--format md|json] [--provider offline|compatible] <facts_or_report.json>")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var facts diagnose.Facts
	if err = json.Unmarshal(data, &facts); err != nil {
		return fmt.Errorf("decode recording: %w", err)
	}
	if code := diagnose.ValidateHeader(facts); code != "" {
		return fmt.Errorf("%s (schema_version=%d, ruleset=%q, origin=%q)", code, facts.SchemaVersion, facts.Ruleset, facts.Origin)
	}
	report := diagnose.Decide(facts)
	var exp explain.Explanation
	if *provider == "compatible" {
		exp = explain.ExplainWithCompatible(context.Background(), report, explain.CompatibleConfig{
			Endpoint: *endpoint,
			APIKey:   os.Getenv("OSDIAG_LLM_API_KEY"),
			Model:    *model,
		})
	} else {
		exp = explain.Offline(report)
	}
	if *format == "md" {
		_, err = io.WriteString(out, explain.RenderMarkdown(exp))
		return err
	}
	return json.NewEncoder(out).Encode(exp)
}
