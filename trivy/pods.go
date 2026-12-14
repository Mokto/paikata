package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aquasecurity/trivy/pkg/iac/detection"
	docker "github.com/aquasecurity/trivy/pkg/iac/scanners/dockerfile/parser"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	yamlv3 "gopkg.in/yaml.v3"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

type extension[T any] struct {
	metav1.TypeMeta
	metav1.ObjectMeta `json:"metadata"`
	Spec              T `json:"spec"`
}

func strictManifest(data []byte, node *parser.ManifestNode) bool {
	kind, api := field(node, "kind"), field(node, "apiVersion")
	if kind == nil || api == nil || kind.Type != parser.TagStr || api.Type != parser.TagStr {
		return false
	}
	gvk := schema.FromAPIVersionAndKind(api.Value.(string), kind.Value.(string))
	var target any
	switch gvk.Kind {
	case "ServiceMonitor":
		target = new(extension[struct {
			Selector, NamespaceSelector map[string]any
			Endpoints                   []map[string]any
		}])
	case "PrometheusRule":
		target = new(extension[struct{ Groups []map[string]any }])
	case "APIService":
		target = new(extension[struct {
			Service                               map[string]any
			Group, Version                        string
			InsecureSkipTLSVerify                 bool
			GroupPriorityMinimum, VersionPriority int32
		}])
	case "PodSecurityPolicy":
		target = new(extension[struct {
			FSGroup, RunAsUser, SELinux, SupplementalGroups map[string]any
			Privileged, HostPID, HostIPC, HostNetwork       bool
			Volumes, AllowedCapabilities                    []string
			HostPorts                                       []map[string]any
		}])
	case "InitializerConfiguration":
		target = &struct {
			metav1.TypeMeta
			metav1.ObjectMeta `json:"metadata"`
			Initializers      []map[string]any `json:"initializers"`
		}{}
	// Trivy checks the volume source, not the plugin-specific options, which changed across Kubernetes versions.
	case "Pod":
		target = &struct {
			core.Pod
			Spec struct {
				core.PodSpec
				Volumes []struct {
					core.Volume
					FC        map[string]any `json:"fc"`
					RBD       map[string]any `json:"rbd"`
					ScaleIO   map[string]any `json:"scaleIO"`
					StorageOS map[string]any `json:"storageos"`
				} `json:"volumes"`
			} `json:"spec"`
		}{}
	case "PersistentVolume":
		target = &struct {
			core.PersistentVolume
			Spec struct {
				core.PersistentVolumeSpec
				StorageOS map[string]any `json:"storageos"`
			} `json:"spec"`
		}{}
	default:
		var err error
		target, err = scheme.Scheme.New(gvk)
		if err != nil {
			return false
		}
	}
	return yaml.UnmarshalStrict(data, target) == nil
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

func dockerCommands(path string, data []byte) []any {
	if !utf8.Valid(data) || bytes.Contains(data, []byte("<<")) || !detection.IsType(filepath.Base(path), bytes.NewReader(data), detection.FileTypeDockerfile) {
		return nil
	}
	files, err := docker.NewParser(docker.WithStrict()).Parse(context.Background(), bytes.NewReader(data), path)
	if err != nil || len(files) != 1 {
		return nil
	}
	var commands []any
	for _, stage := range files[0].Stages {
		for _, cmd := range stage.Commands {
			switch cmd.Cmd {
			case "arg":
				for i, arg := range cmd.Value {
					if strings.Count(arg, "=") > 1 {
						return nil
					}
					cmd.Value[i], _, _ = strings.Cut(arg, "=")
				}
			case "env":
				if len(cmd.Value) != 3 {
					return nil
				}
				cmd.Value = cmd.Value[:1]
			case "from", "user", "workdir", "expose", "copy", "add", "run":
			default:
				cmd.Value = nil
			}
			commands = append(commands, map[string]any{"cmd": cmd.Cmd, "args": cmd.Value, "flags": cmd.Flags, "line": cmd.StartLine})
		}
	}
	return commands
}

var separator = regexp.MustCompile(`(?m:^---\r?\n)`)

func (r *review) decodeFile(root *os.Root, path string, remaining, budget *int) []any {
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil
	}
	file, err := root.Open(path)
	if err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	file.Close()
	*remaining -= len(data)
	if err != nil || *remaining < 0 || len(data) > 1<<20 {
		return nil
	}
	if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
		if bytes.Contains(bytes.ToLower(data), []byte("ignore")) {
			return nil
		}
		var docs []any
		if strings.HasSuffix(path, ".tf") {
			docs = literalResources(path, data)
		} else {
			docs = dockerCommands(path, data)
		}
		*budget -= len(docs)
		if *budget < 0 {
			return nil
		}
		return docs
	}
	if !detection.IsType(filepath.Base(path), bytes.NewReader(data), detection.FileTypeKubernetes) {
		return nil
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || bytes.Contains(data, []byte("__defsec_metadata")) ||
		(strings.Contains("/"+path, "/templates/") && bytes.Contains(data, []byte("{{"))) {
		return nil
	}
	parts := separator.Split(string(data), *budget+2)
	if parts[0] == "" {
		parts = parts[1:]
	}
	*budget -= len(parts)
	if *budget < 0 || len(parts) == 0 {
		return nil
	}
	for _, part := range parts {
		var doc yamlv3.Node
		decoder := yamlv3.NewDecoder(strings.NewReader(part))
		if decoder.Decode(&doc) != nil || !unambiguous(&doc) || decoder.Decode(&doc) != io.EOF {
			return nil
		}
	}
	docs, err := parser.Parse(context.Background(), bytes.NewReader(data), "")
	if err != nil || len(docs) != len(parts) {
		return nil
	}
	manifests := make([]any, len(docs))
	for i, doc := range docs {
		if !strictManifest([]byte(parts[i]), doc.Content) {
			return nil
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
	return manifests
}

//go:embed rules.json
var rules json.RawMessage

// Runs in the per-job sandbox, never inside the persistent Rego process.
func main() {
	if len(os.Args) != 2 || !decodeConfigs(os.Args[1]) {
		os.Exit(1)
	}
}

func decodeConfigs(dir string) bool {
	cacheDir := os.Getenv("TRIVY_CACHE_DIR")
	if cacheDir == "" {
		// Match Trivy's cache.DefaultDir without linking its filesystem scanners.
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		cacheDir = filepath.Join(base, "trivy")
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
	files := make([][]any, len(paths))
	remaining, budget := 8<<20, 8192
	for i, path := range paths {
		if remaining <= 0 || budget <= 0 {
			break
		}
		files[i] = r.decodeFile(root, path, &remaining, &budget)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"files": files, "rules": rules, "private": r.Private}) == nil
}
