package main

import (
	"encoding/json"
	"os"
	"strings"

	checks "github.com/aquasecurity/trivy-checks"
	"github.com/aquasecurity/trivy/pkg/iac/rego"
)

func main() {
	modules, err := rego.LoadPoliciesFromDirs(checks.EmbeddedPolicyFileSystem, "checks/cloud", "checks/docker", "checks/kubernetes")
	if err != nil {
		panic(err)
	}
	rules := map[string]any{}
	for _, module := range modules {
		meta, err := rego.MetadataFromAnnotations(module)
		if err != nil {
			panic(err)
		}
		if meta != nil && !meta.Deprecated && !strings.HasPrefix(meta.ID, "KCV-") {
			rules[meta.ID] = map[string]string{"ID": meta.ID, "Title": meta.Title, "Resolution": meta.RecommendedActions, "Severity": meta.Severity}
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(rules); err != nil {
		panic(err)
	}
}
