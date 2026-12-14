package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	checks "github.com/aquasecurity/trivy-checks"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/iac/detection"
	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	yamlv3 "gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/yaml"
)

func unambiguous(n *yamlv3.Node) bool {
	if n.Kind == yamlv3.AliasNode || n.Anchor != "" || n.Style&yamlv3.TaggedStyle != 0 {
		return false
	}
	if n.Tag == "!!str" && n.Style == 0 {
		switch strings.ToLower(n.Value) {
		case "yes", "no", "on", "off", "y", "n":
			return false
		}
	}
	for i, child := range n.Content {
		if n.Kind == yamlv3.MappingNode && i%2 == 0 && (child.Tag != "!!str" || child.Value == "__defsec_metadata") {
			return false
		}
		if child.Tag == "!!null" {
			if n.Kind != yamlv3.MappingNode || i%2 == 0 {
				return false
			}
			switch n.Content[i-1].Value {
			case "sources", "secretRef", "creationTimestamp":
			default:
				return false
			}
		}
		if !unambiguous(child) {
			return false
		}
	}
	return true
}

func strictManifest(data []byte, node *parser.ManifestNode) bool {
	kind, api := field(node, "kind"), field(node, "apiVersion")
	if kind == nil || api == nil || kind.Type != parser.TagStr || api.Type != parser.TagStr {
		return false
	}
	gvk := schema.FromAPIVersionAndKind(api.Value.(string), kind.Value.(string))
	target, err := scheme.Scheme.New(gvk)
	return err == nil && yaml.UnmarshalStrict(data, target) == nil
}

// Runs in the per-job sandbox, never inside the persistent Rego process.
func decodePods(dir string) bool {
	cacheDir := os.Getenv("TRIVY_CACHE_DIR")
	if cacheDir == "" {
		cacheDir = cache.DefaultDir()
	}
	if !filepath.IsAbs(cacheDir) {
		return false
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "policy", "content")); !os.IsNotExist(err) {
		return false
	}
	var paths []string
	if json.NewDecoder(os.Stdin).Decode(&paths) != nil || len(paths) == 0 {
		return false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	r := review{Private: map[string][]int{}}
	var files [][]any
	remaining := 8 << 20
	separator := regexp.MustCompile(`(?m:^---\r?\n)`)
	budget := 8192
	for _, path := range paths {
		info, err := root.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return false
		}
		file, err := root.Open(path)
		if err != nil {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		file.Close()
		remaining -= len(data)
		if err != nil || remaining < 0 || len(data) > 1<<20 || !detection.IsType(filepath.Base(path), bytes.NewReader(data), detection.FileTypeKubernetes) {
			return false
		}
		if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || bytes.Contains(data, []byte("{{")) || bytes.Contains(data, []byte("__defsec_metadata")) {
			return false
		}
		parts := separator.Split(string(data), budget+2)
		if parts[0] == "" {
			parts = parts[1:]
		}
		budget -= len(parts)
		if budget < 0 || len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			var doc yamlv3.Node
			decoder := yamlv3.NewDecoder(strings.NewReader(part))
			if decoder.Decode(&doc) != nil || !unambiguous(&doc) || decoder.Decode(&doc) != io.EOF {
				return false
			}
		}
		docs, err := parser.Parse(context.Background(), bytes.NewReader(data), "")
		if err != nil || len(docs) != len(parts) {
			return false
		}
		manifests := make([]any, len(docs))
		for i, doc := range docs {
			if !strictManifest([]byte(parts[i]), doc.Content) {
				return false
			}
			if spec, known := podSpec(doc.Content); known {
				r.private(path, spec)
			}
			if field(doc.Content, "kind").Value == "Secret" {
				// Annotations can contain a complete last-applied Secret.
				meta := map[string]any{}
				for _, key := range []string{"name", "namespace"} {
					if value := field(doc.Content, "metadata", key); value != nil {
						meta[key] = value.Value
					}
				}
				manifests[i] = map[string]any{"kind": "Secret", "apiVersion": field(doc.Content, "apiVersion").Value, "metadata": meta}
			} else {
				manifests[i] = doc.ToRego()
			}
		}
		files = append(files, manifests)
	}
	modules, err := rego.LoadPoliciesFromDirs(checks.EmbeddedPolicyFileSystem, "checks/kubernetes")
	if err != nil {
		return false
	}
	rules := map[string]any{}
	for _, module := range modules {
		meta, err := rego.MetadataFromAnnotations(module)
		if err != nil {
			return false
		}
		if meta != nil && strings.HasPrefix(meta.ID, "KSV-") {
			rules[meta.ID] = map[string]string{"ID": meta.ID, "Title": meta.Title, "Resolution": meta.RecommendedActions, "Severity": meta.Severity}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"files": files, "rules": rules, "private": r.Private}) == nil
}
