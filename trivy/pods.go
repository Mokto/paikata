package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	checks "github.com/aquasecurity/trivy-checks"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/iac/detection"
	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	yamlv3 "gopkg.in/yaml.v3"
	core "k8s.io/api/core/v1"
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
	var pods []any
	remaining := 8 << 20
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
		var pod core.Pod
		if bytes.Contains(data, []byte("---")) || bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) ||
			bytes.Contains(data, []byte("{{")) ||
			yaml.UnmarshalStrict(data, &pod) != nil || pod.APIVersion != "v1" || pod.Kind != "Pod" || pod.Name == "" || len(pod.Spec.Containers) == 0 || len(pod.Spec.EphemeralContainers) > 0 {
			return false
		}
		var doc yamlv3.Node
		var node parser.ManifestNode
		if yamlv3.Unmarshal(data, &doc) != nil || !unambiguous(&doc) || doc.Decode(&node) != nil {
			return false
		}
		m, err := parser.NewManifest("", &node)
		if err != nil || m.Content == nil {
			return false
		}
		pods = append(pods, m.ToRego())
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
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"pods": pods, "rules": rules}) == nil
}
