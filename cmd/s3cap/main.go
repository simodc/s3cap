package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/demo"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/proxy"
	"github.com/simodc/s3cap/internal/scan"
)

const version = "0.1.0"

func usage() {
	fmt.Fprintf(os.Stderr, `s3cap %s — Drop-in read-only S3 SigV4 proxy with atomic per-identity download byte budgets.

Usage:
  s3cap serve  --config s3cap.yaml
  s3cap scan   [--demo | --endpoint-url URL] [--format table|json] [--fail-on-unbounded]
  s3cap demo   [--concurrency 32] [--object-mb 1] [--budget-mb 10]
  s3cap status [--db ./s3cap.db]
  s3cap version
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "serve":
		err = cmdServe(args)
	case "scan":
		os.Exit(cmdScan(args))
	case "demo":
		err = cmdDemo(args)
	case "status":
		err = cmdStatus(args)
	case "version", "-v", "--version":
		fmt.Println("s3cap", version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "s3cap error: %v\n", err)
		os.Exit(1)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "s3cap.yaml", "path to YAML config file")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	l, err := ledger.Open(cfg.SQLitePath)
	if err != nil {
		return err
	}
	defer l.Close()

	p, err := proxy.New(cfg, l)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           p,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var metricsSrv *http.Server
	if cfg.MetricsListen != "" {
		metricsSrv = &http.Server{
			Addr:              cfg.MetricsListen,
			Handler:           p.MetricsHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			fmt.Printf("s3cap %s metrics/healthz listening on http://%s\n", version, cfg.MetricsListen)
			if mErr := metricsSrv.ListenAndServe(); mErr != nil && !errors.Is(mErr, http.ErrServerClosed) {
				fmt.Fprintf(os.Stderr, "s3cap metrics server error: %v\n", mErr)
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("s3cap %s listening on http://%s (mode=%s, upstream=%s)\n", version, cfg.Listen, cfg.Mode, cfg.Upstream.Endpoint)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		fmt.Printf("s3cap %s received shutdown signal, draining in-flight requests (timeout=%ds)...\n", version, cfg.ShutdownTimeoutSeconds)
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeoutSeconds)*time.Second)
		defer cancel()
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(shutCtx)
		}
		if err := srv.Shutdown(shutCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return nil
	}
}

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	concurrency := fs.Int("concurrency", 32, "number of simultaneous GET requests")
	objectMB := fs.Int("object-mb", 1, "size of each mock object in MB")
	budgetMB := fs.Int64("budget-mb", 10, "budget cap in MB")
	_ = fs.Parse(args)
	return demo.Run(*concurrency, *objectMB, *budgetMB)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dbPath := fs.String("db", "./s3cap.db", "path to SQLite ledger DB")
	_ = fs.Parse(args)

	l, err := ledger.Open(*dbPath)
	if err != nil {
		return err
	}
	defer l.Close()

	rows, err := l.UsageSummary(context.Background())
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Printf("No budget windows recorded yet in %s\n", *dbPath)
		return nil
	}
	fmt.Printf("%-24s %-14s %14s %14s\n", "IDENTITY", "WINDOW_START", "USED_BYTES", "RESERVED")
	for _, r := range rows {
		fmt.Printf("%-24s %-14d %14d %14d\n", r.Identity, r.WindowStart, r.UsedBytes, r.ReservedBytes)
	}
	return nil
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	demoMode := fs.Bool("demo", false, "run offline demo with realistic AI startup buckets and roles")
	endpoint := fs.String("endpoint-url", "", "custom S3-compatible endpoint URL")
	region := fs.String("region", "", "AWS region")
	bucketsCSV := fs.String("buckets", "", "comma-separated bucket names (optional; defaults to ListBuckets)")
	maxKeys := fs.Int("max-keys-per-bucket", 50000, "safety cap on objects listed per bucket")
	skipPolicy := fs.Bool("skip-policy", false, "skip GetBucketPolicy direct-access checks")
	bwGbps := fs.Float64("bandwidth-gbps", 10.0, "assumed egress bandwidth in Gbps")
	format := fs.String("format", "table", "output format: table | json")
	failOnUnbounded := fs.Bool("fail-on-unbounded", false, "exit 2 if any unbounded identity exceeds --max-blast-radius")
	maxBlast := fs.String("max-blast-radius", "50GB", "threshold for --fail-on-unbounded")
	_ = fs.Parse(args)

	var buckets []scan.BucketInventory
	var identities []scan.IdentitySpec
	modeLabel := "offline demo"
	if *demoMode {
		buckets, identities = scan.DemoFixture()
	} else {
		var bList []string
		if strings.TrimSpace(*bucketsCSV) != "" {
			for _, part := range strings.Split(*bucketsCSV, ",") {
				if t := strings.TrimSpace(part); t != "" {
					bList = append(bList, t)
				}
			}
		}
		var err error
		buckets, identities, err = scan.ScanLive(context.Background(), scan.Options{
			EndpointURL:      *endpoint,
			Region:           *region,
			Buckets:          bList,
			MaxKeysPerBucket: *maxKeys,
			SkipPolicy:       *skipPolicy,
			BandwidthGbps:    *bwGbps,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "s3cap scan error: %v\n", err)
			return 1
		}
		modeLabel = *endpoint
		if modeLabel == "" {
			modeLabel = "aws-s3"
		}
	}

	findings := scan.Analyze(buckets, identities, *bwGbps)
	if *format == "json" {
		out, err := scan.RenderJSON(buckets, findings, *bwGbps, modeLabel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "json render error: %v\n", err)
			return 1
		}
		fmt.Println(out)
	} else {
		fmt.Print(scan.RenderTable(buckets, findings, *bwGbps, modeLabel))
	}

	if *failOnUnbounded {
		thresh, err := scan.ParseByteSize(*maxBlast)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --max-blast-radius: %v\n", err)
			return 1
		}
		for _, f := range findings {
			if f.EgressBudgetBytes == nil && f.TotalBytes > thresh {
				return 2
			}
		}
	}
	return 0
}
