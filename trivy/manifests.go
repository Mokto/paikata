package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	"github.com/aquasecurity/trivy/pkg/iac/types"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	yaml "gopkg.in/yaml.v3"
)

type check struct {
	Path, ID, Title, Resolution, Severity string
	Line                                  int
}

type issue struct {
	File string `json:"file"`
	Code string `json:"code"`
	Line int    `json:"line,omitempty"`
}

type review struct {
	Issues     []issue
	Checks     []check
	Private    map[string][]int
	Incomplete bool
	scanner    *rego.Scanner
}

func manifests(dir string) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	r := review{Checks: []check{}, Private: map[string][]int{}, Issues: []issue{}}
	remaining, entries := 128<<20, 500000
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		entries--
		if entries < 0 || err != nil {
			return fs.ErrInvalid
		}
		if d.IsDir() && d.Name() == ".git" {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".yaml", ".yml", ".json", ".tf", ".tofu":
		default:
			return nil
		}
		f, err := root.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, (16<<20)+1))
		remaining -= len(data)
		if remaining < 0 {
			return fs.ErrInvalid
		}
		if err != nil || len(data) > 16<<20 {
			r.Incomplete = true
			return nil
		}
		if ext == ".tf" || ext == ".tofu" || strings.HasSuffix(path, ".tf.json") {
			r.terraform(path, data)
		} else if bytes.Contains(data, []byte("apiVersion")) && bytes.Contains(data, []byte("kind")) {
			r.kubernetes(path, data)
		}
		if len(r.Issues) > 50000 || len(r.Checks) > 250000 {
			return fs.ErrInvalid
		}
		return nil
	})
	r.Incomplete = r.Incomplete || err != nil
	return json.NewEncoder(os.Stdout).Encode(r) == nil
}

var literalValue = regexp.MustCompile(`^(true|false|[0-9]+|"[a-zA-Z0-9.:_/-]*")$`)

func literalResources(path string, data []byte) []any {
	file, diags := hclsyntax.ParseConfig(data, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil
	}
	body := file.Body.(*hclsyntax.Body)
	if len(body.Attributes) != 0 {
		return nil
	}
	var resources []any
	for _, b := range body.Blocks {
		if b.Type != "resource" || len(b.Labels) != 2 || len(b.Body.Blocks) != 0 {
			return nil
		}
		attrs := map[string]any{}
		for name, attr := range b.Body.Attributes {
			raw := attr.Expr.Range().SliceBytes(data)
			if !literalValue.Match(raw) {
				return nil
			}
			attrs[name] = map[string]any{"value": string(raw), "line": attr.SrcRange.Start.Line}
		}
		resources = append(resources, map[string]any{"kind": b.Labels[0], "name": b.Labels[1], "line": b.TypeRange.Start.Line, "attrs": attrs})
	}
	return resources
}

func (r *review) terraform(path string, data []byte) {
	var file *hcl.File
	var diags hcl.Diagnostics
	if strings.HasSuffix(path, ".tf.json") {
		file, diags = hcljson.Parse(data, path)
	} else {
		file, diags = hclsyntax.ParseConfig(data, path, hcl.InitialPos)
	}
	for _, diag := range diags {
		if diag.Severity == hcl.DiagError {
			line := 0
			if diag.Subject != nil {
				line = diag.Subject.Start.Line
			}
			r.Issues = append(r.Issues, issue{path, "invalid_terraform_syntax", line})
			r.Incomplete = true
			return
		}
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return
	}
	for _, block := range body.Blocks {
		if block.Type == "resource" && len(block.Labels) == 2 && block.Labels[0] == "google_storage_bucket" && block.Body.Attributes["versioning"] != nil {
			r.Issues = append(r.Issues, issue{path, "terraform_versioning_block_required", block.TypeRange.Start.Line})
		}
	}
}

func field(n *parser.ManifestNode, keys ...string) *parser.ManifestNode {
	for _, key := range keys {
		if n == nil {
			return nil
		}
		fields, _ := n.Value.(map[string]*parser.ManifestNode)
		n = fields[key]
	}
	return n
}

func podSpec(n *parser.ManifestNode) (*parser.ManifestNode, bool) {
	kind, api := field(n, "kind"), field(n, "apiVersion")
	if kind == nil || api == nil {
		return nil, false
	}
	switch kind.Value {
	case "Pod":
		return field(n, "spec"), api.Value == "v1"
	case "CronJob":
		return field(n, "spec", "jobTemplate", "spec", "template", "spec"), api.Value == "batch/v1" || api.Value == "batch/v1beta1"
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		return field(n, "spec", "template", "spec"), api.Value == "apps/v1"
	case "DeploymentConfig":
		return field(n, "spec", "template", "spec"), api.Value == "apps.openshift.io/v1" || api.Value == "v1"
	case "ReplicationController":
		return field(n, "spec", "template", "spec"), api.Value == "v1"
	case "Job":
		return field(n, "spec", "template", "spec"), api.Value == "batch/v1"
	}
	return nil, false
}

func hasContainers(spec *parser.ManifestNode) bool {
	list := field(spec, "containers")
	if list == nil || list.Type != parser.TagSlice {
		return false
	}
	containers := list.Value.([]*parser.ManifestNode)
	for _, container := range containers {
		if container.Type != parser.TagMap {
			return false
		}
	}
	return len(containers) != 0
}

func (r *review) kubernetes(path string, data []byte) {
	if strings.Contains("/"+path, "/templates/") && bytes.Contains(data, []byte("{{")) {
		return
	}
	if strings.EqualFold(filepath.Ext(path), ".json") && !json.Valid(data) {
		r.Issues = append(r.Issues, issue{path, "invalid_kubernetes_syntax", 0})
		r.Incomplete = true
		return
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	checkPrivate := false
	for {
		var raw yaml.Node
		err := decoder.Decode(&raw)
		if err == io.EOF {
			break
		}
		var fields any
		if err != nil || raw.Decode(&fields) != nil {
			r.Issues = append(r.Issues, issue{path, "invalid_kubernetes_syntax", 0})
			r.Incomplete = true
			return
		}
		if raw.Content[0].Kind != yaml.MappingNode {
			continue
		}
		var node parser.ManifestNode
		if raw.Decode(&node) != nil {
			r.Incomplete = true
			continue
		}
		spec, known := podSpec(&node)
		if !known {
			continue
		}
		if !hasContainers(spec) {
			r.Issues = append(r.Issues, issue{path, "kubernetes_containers_required", node.StartLine})
		}
		host := field(spec, "hostUsers")
		private := host != nil && host.Value == false
		if legacy(&node) {
			r.deployment(path, &node, private)
		} else if private {
			checkPrivate = true
		}
	}
	if !checkPrivate || bytes.Contains(data, []byte("__defsec_metadata")) {
		return
	}
	docs, err := parser.Parse(context.Background(), bytes.NewReader(data), path)
	if err != nil {
		r.Incomplete = true
		return
	}
	for _, doc := range docs {
		if spec, known := podSpec(doc.Content); known && !legacy(doc.Content) {
			r.private(path, spec)
		}
	}
}

func legacy(node *parser.ManifestNode) bool {
	return field(node, "kind").Value == "DeploymentConfig" && field(node, "apiVersion").Value == "v1"
}

func (r *review) private(path string, spec *parser.ManifestNode) {
	if host := field(spec, "hostUsers"); host == nil || host.Value != false {
		return
	}
	for _, name := range []string{"containers", "initContainers"} {
		if list := field(spec, name); list != nil {
			containers, _ := list.Value.([]*parser.ManifestNode)
			for _, c := range containers {
				r.Private[path] = append(r.Private[path], c.StartLine)
			}
		}
	}
}

func (r *review) deployment(path string, node *parser.ManifestNode, private bool) {
	if r.scanner == nil {
		var err error
		r.scanner, err = loadPolicies()
		if err != nil {
			r.Incomplete = true
			return
		}
	}
	doc, err := parser.NewManifest(path, node)
	if err != nil {
		r.Incomplete = true
		return
	}
	// Trivy recognizes only the grouped API. Normalize legacy objects without rewriting the source.
	obj := doc.ToRego().(map[string]any)
	obj["apiVersion"] = "apps.openshift.io/v1"
	results, err := r.scanner.ScanInput(context.Background(), types.SourceKubernetes, rego.Input{Path: path, Contents: obj})
	if err != nil {
		r.Incomplete = true
		return
	}
	for _, result := range results.GetFailed() {
		rule := result.Rule()
		if private && rule.ID == "KSV-0020" {
			continue
		}
		r.Checks = append(r.Checks, check{path, rule.ID, rule.Summary, rule.Resolution, string(result.Severity()), result.Range().GetStartLine()})
	}
}
