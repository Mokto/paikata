package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"sync/atomic"
	"time"

	checks "github.com/aquasecurity/trivy-checks"
	db "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/commands"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	_ "github.com/aquasecurity/trivy/pkg/fanal/analyzer/config/all"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	fs "github.com/aquasecurity/trivy/pkg/fanal/artifact/local"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/misconf"
	"github.com/aquasecurity/trivy/pkg/result"
	"github.com/aquasecurity/trivy/pkg/scan"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"
	"github.com/open-policy-agent/opa/v1/ast"
)

func configContext() context.Context {
	return context.WithValue(context.Background(), types.SkippedChartsKey{}, new([]string))
}

func inspect(path string, skip []string, policies *rego.Scanner) (types.Report, error) {
	ctx := configContext()
	c := cache.NewMemoryCache()
	defer c.Close()
	tree, err := fs.NewArtifact(path, c, walker.NewFS(), artifact.Option{
		// MisconfigScanner filters results, not file analyzers. Match trivy config before walking the tree.
		DisabledAnalyzers: slices.Concat(analyzer.TypeOSes, analyzer.TypeLanguages, []analyzer.Type{
			analyzer.TypeYAML, analyzer.TypeJSON, analyzer.TypeLicenseFile, analyzer.TypeSecret,
			analyzer.TypeExecutable, analyzer.TypeRpmArchive,
		}),
		DisabledHandlers:     []ftypes.HandlerType{ftypes.UnpackagedPostHandler},
		WalkerOption:         walker.Option{SkipFiles: skip},
		Parallel:             5,
		Offline:              true,
		NoProgress:           true,
		MisconfScannerOption: misconf.ScannerOption{RegoScanner: policies},
	})
	if err != nil {
		return types.Report{}, err
	}
	backend := local.NewService(applier.NewApplier(c), nil, nil, vulnerability.Client{})
	report, err := scan.NewService(backend, tree).ScanArtifact(ctx, types.ScanOptions{
		Scanners: types.Scanners{types.MisconfigScanner},
	})
	if err != nil {
		return types.Report{}, err
	}
	err = result.Filter(ctx, report, result.FilterOptions{
		IgnoreFile: os.DevNull,
		Severities: []db.Severity{db.SeverityUnknown, db.SeverityLow, db.SeverityMedium, db.SeverityHigh, db.SeverityCritical},
	})
	// Do not transmit source excerpts, messages or repository metadata to the worker.
	for i, row := range report.Results {
		for j, m := range row.Misconfigurations {
			row.Misconfigurations[j] = types.DetectedMisconfiguration{
				ID: m.ID, Title: m.Title, Resolution: m.Resolution, Severity: m.Severity, Status: m.Status,
				CauseMetadata: ftypes.CauseMetadata{Resource: m.CauseMetadata.Resource, StartLine: m.CauseMetadata.StartLine},
			}
		}
		report.Results[i] = types.Result{Target: row.Target, Misconfigurations: row.Misconfigurations}
	}
	return types.Report{SchemaVersion: report.SchemaVersion, Results: report.Results, SkippedCharts: report.SkippedCharts}, err
}

func metadata() bool {
	modules, err := rego.LoadPoliciesFromDirs(checks.EmbeddedPolicyFileSystem,
		"checks/kubernetes", "checks/docker", "checks/cloud")
	if err != nil {
		return false
	}
	rules := map[string]any{}
	for _, module := range modules {
		meta, err := rego.MetadataFromAnnotations(module)
		if err != nil {
			return false
		}
		if meta != nil && !meta.Deprecated {
			rules[meta.ID] = map[string]string{"ID": meta.ID, "Title": meta.Title, "Resolution": meta.RecommendedActions, "Severity": meta.Severity}
		}
	}
	const tls = "lib/cloud/aws_tls_policies.rego"
	library, err := rego.LoadPoliciesFromDirs(checks.EmbeddedLibraryFileSystem, tls)
	if err != nil {
		return false
	}
	modules[tls] = library[tls]
	// Keep provider enumerations tied to the exact checks embedded in Trivy.
	for path, names := range map[string][]string{
		tls: {"elb_secure_policies", "apigateway_secure_policies"},
		"checks/kubernetes/uses_untrusted_registry.rego":           {"ecr_registries"},
		"checks/cloud/azure/monitor/capture_all_regions.rego":      {"required_regions"},
		"checks/cloud/nifcloud/network/use_secure_tls_policy.rego": {"outdated_sslpolicies"},
	} {
		module := modules[path]
		if module == nil {
			return false
		}
		for _, rule := range module.Rules {
			name := string(rule.Head.Name)
			if !slices.Contains(names, name) {
				continue
			}
			entries, err := ast.JSON(rule.Head.Value.Value)
			values, ok := entries.([]any)
			if err != nil || !ok || len(values) == 0 {
				return false
			}
			rules[name] = values
		}
		for _, name := range names {
			if rules[name] == nil {
				return false
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(rules) == nil
}

func main() {
	if filepath.Base(os.Args[0]) == "trivy" {
		trivyMain()
		return
	}
	disableBufferedLogging()
	if len(os.Args) > 1 && os.Args[1] == "config" {
		err := commands.Run(commands.NotifyContext(configContext()))
		commands.Cleanup()
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "metadata" {
		if !metadata() {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "manifests" {
		if !manifests(os.Args[2], loadPolicies) {
			os.Exit(1)
		}
		return
	}
	policies, err := loadPolicies()
	if err != nil {
		os.Exit(1)
	}
	if !serve(os.Stdin, os.Stdout, func(root string, skip []string) (types.Report, error) {
		return inspect(root, skip, policies)
	}) {
		os.Exit(1)
	}
}

// serve answers one report per request line. A Trivy panic answers "crashed" and keeps serving,
// so the worker can skip the file that caused it instead of restarting and losing the scope.
func serve(r io.Reader, w io.Writer, scan func(string, []string) (types.Report, error)) bool {
	out := json.NewEncoder(w)
	if out.Encode("ready") != nil {
		return true
	}
	in := bufio.NewScanner(r)
	in.Buffer(nil, 256<<10)
	var nextTrim atomic.Uint64
	trimIdle := func() {
		sample := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
		metrics.Read(sample)
		allocated := sample[0].Value.Uint64()
		// Stop does not wait for a running callback. Count new work even during the trim.
		if next := nextTrim.Load(); allocated >= next && nextTrim.CompareAndSwap(next, allocated+(4<<20)) {
			debug.FreeOSMemory()
		}
	}
	for {
		trim := time.AfterFunc(time.Second, trimIdle)
		more := in.Scan()
		trim.Stop()
		if !more {
			return true
		}
		var request struct {
			Root string
			Skip []string
		}
		if json.Unmarshal(in.Bytes(), &request) != nil || !filepath.IsAbs(request.Root) {
			return false
		}
		var answer any
		err := func() (err error) {
			defer func() {
				if recover() != nil {
					answer, err = "crashed", nil
				}
			}()
			answer, err = scan(request.Root, request.Skip)
			return err
		}()
		if err != nil || out.Encode(answer) != nil {
			return false
		}
	}
}

func loadPolicies() (*rego.Scanner, error) {
	opts := misconf.ScannerOption{RegoErrorLimit: rego.DefaultAllowedRegoErrors}
	if root := os.Getenv("TRIVY_CACHE_DIR"); root != "" {
		path := filepath.Join(root, "policy", "content")
		if _, err := os.Stat(path); err == nil {
			opts.DisableEmbeddedPolicies = true
			opts.DisableEmbeddedLibraries = true
			opts.PolicyPaths = []string{path}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return misconf.InitRegoScanner(opts)
}
