package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	"github.com/aquasecurity/trivy/pkg/iac/types"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	yaml "gopkg.in/yaml.v3"
)

func manifests(dir string, load func() (*rego.Scanner, error)) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	r := review{load: load, Checks: []check{}, Private: map[string][]int{}, Issues: []issue{}}
	// ponytail: files without Kubernetes markers are read but not reviewed, so they only count
	// against the larger read budget; a repository with more YAML or JSON than that stays a gap.
	remaining, unread, entries := 128<<20, 1<<30, 500000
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
		case ".yaml", ".yml", ".json", ".tf", ".tofu", ".tfvars":
		default:
			return nil
		}
		f, err := root.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, (16<<20)+1))
		unread -= len(data)
		if unread < 0 {
			return fs.ErrInvalid
		}
		terraform := ext == ".tf" || ext == ".tofu" || ext == ".tfvars" || strings.HasSuffix(path, ".tf.json") || strings.HasSuffix(path, ".tofu.json") || strings.HasSuffix(path, ".tfvars.json")
		if err == nil && !terraform {
			// kubernetes() skips files without both markers, so they are not gaps or reviews.
			found := bytes.Contains(data, []byte("apiVersion")) && bytes.Contains(data, []byte("kind"))
			if len(data) > 16<<20 {
				var read int
				found, read, err = markers(data, f, unread)
				unread -= read
				if unread < 0 {
					return fs.ErrInvalid
				}
			}
			if err == nil && !found {
				return nil
			}
		}
		remaining -= len(data)
		if remaining < 0 {
			return fs.ErrInvalid
		}
		if err != nil || len(data) > 16<<20 {
			r.Incomplete = true
			return nil
		}
		if terraform {
			r.terraform(path, data)
		} else {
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

// markers reports whether a file contains both "apiVersion" and "kind", reading the rest of it
// after head in bounded chunks, and how many more bytes it read.
func markers(head []byte, rest io.Reader, limit int) (bool, int, error) {
	words := [][]byte{[]byte("apiVersion"), []byte("kind")}
	seen := make([]bool, len(words))
	read := 0
	window := head
	buf := make([]byte, 1<<20)
	for {
		all := true
		for i, word := range words {
			seen[i] = seen[i] || bytes.Contains(window, word)
			all = all && seen[i]
		}
		if all {
			return true, read, nil
		}
		keep := window[max(0, len(window)-len("apiVersion")+1):]
		n, err := rest.Read(buf)
		read += n
		if read > limit {
			return true, read, fs.ErrInvalid
		}
		window = append(append([]byte{}, keep...), buf[:n]...)
		if err == io.EOF {
			for i, word := range words {
				seen[i] = seen[i] || bytes.Contains(window, word)
			}
			return seen[0] && seen[1], read, nil
		}
		if err != nil {
			return true, read, err
		}
	}
}

func (r *review) terraform(path string, data []byte) {
	var file *hcl.File
	var diags hcl.Diagnostics
	if strings.HasSuffix(path, ".json") {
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
		if invalidVersioning(block) {
			r.Issues = append(r.Issues, issue{path, "terraform_versioning_block_required", block.TypeRange.Start.Line})
		}
	}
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
	if !bytes.Contains(data, []byte("apiVersion")) || !bytes.Contains(data, []byte("kind")) {
		return
	}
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

func (r *review) deployment(path string, node *parser.ManifestNode, private bool) {
	if r.scanner == nil {
		var err error
		if r.load == nil {
			r.Incomplete = true
			return
		}
		r.scanner, err = r.load()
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
