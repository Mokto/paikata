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
	"testing/fstest"
	"unicode/utf8"

	"github.com/aquasecurity/trivy/pkg/iac/detection"
	docker "github.com/aquasecurity/trivy/pkg/iac/scanners/dockerfile/parser"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	xjson "github.com/aquasecurity/trivy/pkg/x/json"
	yamlv3 "gopkg.in/yaml.v3"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/yaml"
)

func unambiguous(n *yamlv3.Node, root bool) bool {
	if n.Kind == yamlv3.AliasNode || n.Anchor != "" || n.Style&yamlv3.TaggedStyle != 0 {
		return false
	}
	if n.Tag == "!!str" && n.Style == 0 {
		switch strings.ToLower(n.Value) {
		case "yes", "no", "on", "off", "y", "n":
			return false
		}
	}
	var configMap, nullData bool
	for i, child := range n.Content {
		if n.Kind == yamlv3.MappingNode && i%2 == 0 {
			if child.Tag != "!!str" || child.Value == "__defsec_metadata" {
				return false
			}
			if root && child.Value == "kind" {
				configMap = n.Content[i+1].Value == "ConfigMap"
			}
		}
		if child.Tag == "!!null" {
			if n.Kind != yamlv3.MappingNode || i%2 == 0 {
				return false
			}
			switch n.Content[i-1].Value {
			case "sources", "secretRef", "creationTimestamp":
			case "data":
				nullData = true
			default:
				return false
			}
		}
		if !unambiguous(child, false) {
			return false
		}
	}
	return !nullData || configMap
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
	// Trivy applies the Ingress policy by kind even when the networking group is omitted.
	if gvk.Kind == "Ingress" && gvk.Group == "" && gvk.Version == "v1" {
		gvk.Group = "networking.k8s.io"
	}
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
			entry := map[string]any{"cmd": cmd.Cmd, "flags": cmd.Flags, "line": cmd.StartLine}
			switch cmd.Cmd {
			case "env":
				// Only the names matter, and the values may be secrets.
				if len(cmd.Value)%3 != 0 {
					return nil
				}
				var names []string
				for i := 0; i < len(cmd.Value); i += 3 {
					names = append(names, cmd.Value[i])
				}
				cmd.Value = names
			case "from":
				entry["name"] = stage.Name
			case "arg", "user", "workdir", "expose", "copy", "add", "run":
			default:
				cmd.Value = nil
			}
			entry["args"] = cmd.Value
			commands = append(commands, entry)
		}
	}
	return commands
}

var separator = regexp.MustCompile(`(?m:^---\r?\n)`)

// playbook reports whether a YAML document could be an Ansible playbook: a list with a play that
// names its hosts. Anything Paikata can't rule out counts.
func playbook(doc *yamlv3.Node) bool {
	if len(doc.Content) == 0 {
		return false
	}
	switch root := doc.Content[0]; root.Kind {
	case yamlv3.MappingNode, yamlv3.ScalarNode:
		return false
	case yamlv3.SequenceNode:
		for _, item := range root.Content {
			if item.Kind == yamlv3.AliasNode {
				return true
			}
			if item.Kind != yamlv3.MappingNode {
				continue
			}
			for i := 0; i < len(item.Content); i += 2 {
				if key := item.Content[i]; key.Kind != yamlv3.ScalarNode || key.Value == "hosts" || key.Value == "<<" {
					return true
				}
			}
		}
		return false
	}
	return true
}

// armResources reports whether an ARM document may declare resources, as Trivy's detector reads it.
// A parameters file or a template without resources gives the Azure checks nothing to evaluate.
func armResources(data []byte) bool {
	var sniff struct {
		Resources any `json:"resources"`
	}
	if json.Unmarshal(xjson.ToRFC8259(data), &sniff) != nil {
		return true
	}
	switch resources := sniff.Resources.(type) {
	case nil:
		return false
	case []any:
		return len(resources) > 0
	}
	return true
}

// classify reports whether `trivy config` with its built-in checks ignores a YAML or JSON file outside
// Ansible projects, and whether a YAML file could start one. The built-in checks cover only Kubernetes,
// Dockerfile and cloud inputs, so generic YAML and JSON produce nothing.
func classify(path string, data []byte) (inert, ansible bool) {
	is := func(t detection.FileType) bool { return detection.IsType(path, bytes.NewReader(data), t) }
	if filepath.Ext(path) == ".json" {
		return !strings.HasSuffix(path, ".tf.json") && !strings.HasSuffix(path, ".tofu.json") &&
			!strings.HasSuffix(path, ".tfvars.json") && filepath.Base(path) != "modules.json" &&
			!is(detection.FileTypeKubernetes) && !is(detection.FileTypeCloudFormation) &&
			!(is(detection.FileTypeAzureARM) && armResources(data)) && !is(detection.FileTypeTerraformPlanJSON), false
	}
	// The Ansible parser reads only the first document, with the same decoder.
	var doc yamlv3.Node
	ansible = yamlv3.Unmarshal(data, &doc) == nil && playbook(&doc)
	return !ansible && !is(detection.FileTypeKubernetes) && !is(detection.FileTypeCloudFormation), ansible
}

func (r *review) decodeFile(root *os.Root, path string, remaining, budget *int, tf fstest.MapFS, reviewed *int, inert, ansible *bool) []any {
	ext := filepath.Ext(path)
	if ext == ".yaml" || ext == ".yml" {
		// Cleared once the file is read and every document is shown not to be a play list.
		*ansible = true
	}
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
	if ext == ".yaml" || ext == ".yml" || ext == ".json" {
		*inert, *ansible = classify(path, data)
	}
	if reviewed != nil && (ext == ".yaml" || ext == ".yml" || ext == ".json") {
		// Only attest a no-op review. Diagnostics, legacy checks and private
		// namespace suppressions still require the complete manifest pass.
		check := review{Private: map[string][]int{}}
		check.kubernetes(path, data)
		if !check.Incomplete && len(check.Issues) == 0 && len(check.Private) == 0 {
			*reviewed++
		}
	}
	if ext == ".json" {
		return nil
	}
	if ext != ".yaml" && ext != ".yml" {
		var docs []any
		if terraformInput(path) {
			tf[path] = &fstest.MapFile{Data: data}
			return nil
		}
		// Trivy reads only these names, and skips a Dockerfile its lenient parser rejects without
		// affecting the others.
		if !detection.IsType(filepath.Base(path), bytes.NewReader(data), detection.FileTypeDockerfile) {
			*inert = true
			return nil
		}
		if _, err := docker.NewParser().Parse(context.Background(), bytes.NewReader(data), path); err != nil {
			*inert = true
			return nil
		}
		// Trivy's inline ignore rules start with these exact prefixes.
		if !bytes.Contains(data, []byte("trivy:")) && !bytes.Contains(data, []byte("tfsec:")) {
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
		if decoder.Decode(&doc) != nil || len(doc.Content) != 1 || !unambiguous(doc.Content[0], true) || decoder.Decode(&doc) != io.EOF {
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
	disableBufferedLogging()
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
	tf := fstest.MapFS{}
	inputs := 0
	for _, path := range paths {
		if terraformInput(path) {
			inputs++
		}
	}
	checked := 0
	inert := make([]bool, len(paths))
	ansible := false
	for i, path := range paths {
		var playbook bool
		if remaining > 0 && budget > 0 {
			files[i] = r.decodeFile(root, path, &remaining, &budget, tf, &checked, &inert[i], &playbook)
		} else if ext := filepath.Ext(path); ext == ".yaml" || ext == ".yml" {
			playbook = true
		}
		// Native Kubernetes documents are strict mappings, not play lists.
		ansible = ansible || (playbook && files[i] == nil)
	}
	var states []configuration
	reviewed := checked
	fallback := map[string]int{}
	if len(tf) == inputs && inputs > 0 {
		if bodies := reviewTerraform(tf); bodies != nil {
			reviewed += inputs
			states = configurations(tf, bodies, &budget, fallback)
		}
	}
	var metadata json.RawMessage
	if states != nil {
		metadata = rules
	} else {
		for _, docs := range files {
			if docs != nil {
				metadata = rules
				break
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"files": files, "inert": inert, "ansible": ansible, "terraform": states, "reviewed_manifests": reviewed, "terraform_fallback": fallback, "rules": metadata, "private": r.Private}) == nil
}
