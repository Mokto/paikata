package main

import (
	"log/slog"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

func disableBufferedLogging() {
	// Trivy's pre-CLI logger buffers records indefinitely and is not safe for concurrent parsers.
	slog.SetDefault(slog.New(slog.DiscardHandler))
}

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
	Incomplete bool // a failure that no syntax issue in Issues accounts for
	scanner    *rego.Scanner
	load       func() (*rego.Scanner, error)
}

func invalidVersioning(block *hclsyntax.Block) bool {
	return block.Type == "resource" && len(block.Labels) == 2 && block.Labels[0] == "google_storage_bucket" && block.Body.Attributes["versioning"] != nil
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
