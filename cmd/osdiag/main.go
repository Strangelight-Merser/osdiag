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
		return fmt.Errorf("usage: osdiag doctor | lab-run | cpu-bench | observe [--pid P [--tid T]] [--diagnose --format text|jsonl --save file.jsonl] [--windows N] [--top N] | replay [--format json|jsonl|md|text] <file.json[l]> | explain [--format md|json] [--provider offline|compatible] <file> | serve [--addr 127.0.0.1:8080] [--blind] [--truth-file path] <file...>")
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
		other := fs.Int("control-peer-cpu", -1, "record healthy and different-core HTTP controls with a peer on this CPU")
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
		if *other >= 0 {
			return labsvc.RecordControls(ctx, *cpu, *other, *rounds, *out)
		}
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
		diag := fs.Bool("diagnose", false, "emit per-window diagnosis for a selected PID or TID")
		format := fs.String("format", "", "diagnosis output format (text or jsonl)")
		save := fs.String("save", "", "write window reports to a new JSONL file")
		noStack := fs.Bool("no-stack", false, "disable triggered sampling on the selected TID")
		top := fs.Int("top", 5, "number of incoming thread IDs per window")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *windows < 0 || *top < 1 || *pid > 0x7fffffff || *tid > 0x7fffffff {
			return fmt.Errorf("expected nonnegative windows, positive top and kernel IDs in [0, 2147483647]")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if (*diag && *pid == 0 && *tid == 0) || (!*diag && (*save != "" || *format != "")) || (*noStack && *tid == 0) {
			return fmt.Errorf("--diagnose requires --pid or --tid; --format and --save require --diagnose; --no-stack requires --tid")
		}
		if *format != "" && *format != "text" && *format != "jsonl" {
			return fmt.Errorf("--format must be text or jsonl")
		}
		opt := collect.ObserveOptions{Diagnose: *diag, Text: *format != "jsonl", NoStack: *noStack}
		if *save != "" {
			f, err := os.OpenFile(*save, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			opt.Save = f
			err = collect.ObserveWindows(ctx, os.Stdout, *windows, *top, uint32(*pid), uint32(*tid), opt)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			return closeErr
		}
		return collect.ObserveWindows(ctx, os.Stdout, *windows, *top, uint32(*pid), uint32(*tid), opt)
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}

func replay(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	format := fs.String("format", "json", "output format (json, jsonl, text or md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (*format != "json" && *format != "md" && *format != "text" && *format != "jsonl") {
		return fmt.Errorf("usage: osdiag replay [--format json|jsonl|text|md] <recording.json[l]>")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	decoder, encoder := json.NewDecoder(f), json.NewEncoder(out)
	for i := 1; ; i++ {
		var row struct {
			diagnose.Facts
			Reasons         []string        `json:"reasons"`
			RejectionScopes json.RawMessage `json:"rejection_scopes"`
		}
		err = decoder.Decode(&row)
		if err == io.EOF && i > 1 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode recording %d: %w", i, err)
		}
		facts := row.Facts
		if code := diagnose.ValidateHeader(facts); code != "" {
			return fmt.Errorf("record %d: %s (schema_version=%d, ruleset=%q, origin=%q)", i, code, facts.SchemaVersion, facts.Ruleset, facts.Origin)
		}
		report := diagnose.Decide(facts)
		switch *format {
		case "md":
			_, err = io.WriteString(out, diagnose.RenderMarkdown(report))
		case "text":
			_, err = io.WriteString(out, diagnose.RenderWindowText(report))
		default:
			// Older quality-rejected reports predate rejection_scopes. Preserve
			// their JSON shape when replay reaches the same rejection again.
			if row.RejectionScopes == nil && len(row.Reasons) == 1 &&
				len(report.Reasons) == 1 && row.Reasons[0] == report.Reasons[0] {
				report.RejectionScopes = nil
			}
			err = encoder.Encode(report)
		}
		if err != nil {
			return err
		}
	}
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
