package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
	strict "sigs.k8s.io/json"
	yamljson "sigs.k8s.io/yaml"
)

type match struct {
	Path, Resource string
	Document, Item int
	Rule           policy.CheckID
}

type report struct {
	Checked    int
	Incomplete bool
	Findings   []match
}

func evaluator() (policy.Evaluator, error) {
	checks := policy.DefaultChecks()
	// The evaluator returns reasons and details, not IDs. Replace them at the check
	// boundary so no manifest values from a diagnostic can enter the report.
	for _, check := range checks {
		for i, version := range check.Versions {
			check.Versions[i].CheckPod = func(m *meta.ObjectMeta, spec *core.PodSpec) policy.CheckResult {
				return policy.CheckResult{Allowed: version.CheckPod(m, spec).Allowed, ForbiddenReason: string(check.ID)}
			}
		}
	}
	return policy.NewEvaluator(checks)
}

type template struct {
	Metadata meta.ObjectMeta
	Spec     json.RawMessage
}

func (r *report) object(ev policy.Evaluator, level api.LevelVersion, path string, raw json.RawMessage, parent string, document, item int) error {
	var header struct {
		Kind, APIVersion string
		Metadata         struct{ Name, Namespace, Continue string }
		Spec             json.RawMessage
		Items            []json.RawMessage
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return err
	}
	if parent == "PodList" {
		if header.Kind == "" {
			header.Kind = "Pod"
		}
		if header.APIVersion == "" {
			header.APIVersion = "v1"
		}
		if header.Kind != "Pod" {
			return errors.New("invalid PodList entry")
		}
	}
	var pod template
	switch header.Kind {
	case "List", "PodList":
		if header.Items == nil || parent != "" {
			return errors.New("invalid list")
		}
		if header.Metadata.Continue != "" {
			r.Incomplete = true
		}
		for i, entry := range header.Items {
			if err := r.object(ev, level, path, entry, header.Kind, document, i+1); err != nil {
				r.Incomplete = true
			}
		}
		return nil
	case "Pod":
		if header.APIVersion != "v1" {
			return errors.New("unknown Pod API")
		}
		if err := json.Unmarshal(raw, &pod); err != nil {
			return err
		}
	case "ReplicaSet", "StatefulSet", "DaemonSet", "Deployment", "Job", "ReplicationController", "CronJob", "DeploymentConfig":
		version := "apps/v1"
		if header.Kind == "Job" || header.Kind == "CronJob" {
			version = "batch/v1"
		}
		if header.Kind == "DeploymentConfig" {
			version = "apps.openshift.io/v1"
			if header.APIVersion == "v1" {
				version = "v1"
			}
		}
		if header.Kind == "ReplicationController" {
			version = "v1"
		}
		if header.APIVersion != version {
			return errors.New("unsupported workload API")
		}
		var spec struct {
			Template    template
			JobTemplate struct{ Spec struct{ Template template } }
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return err
		}
		pod = spec.Template
		if header.Kind == "CronJob" {
			pod = spec.JobTemplate.Spec.Template
		}
	case "":
		return errors.New("missing kind")
	default:
		if ev == nil {
			r.Incomplete = true
		}
		return nil
	}
	var spec core.PodSpec
	warnings, err := strict.UnmarshalStrict(pod.Spec, &spec)
	if err != nil || len(spec.Containers) == 0 {
		return errors.New("invalid Pod spec")
	}
	if len(warnings) > 0 {
		r.Incomplete = true
	}
	if ev == nil {
		r.Checked++
		if !nonroot(&spec) {
			r.Incomplete = true
		}
		return nil
	}
	// The API server defaults an omitted volume source before admission.
	for i, volume := range spec.Volumes {
		if volume.VolumeSource == (core.VolumeSource{}) {
			spec.Volumes[i].EmptyDir = &core.EmptyDirVolumeSource{}
		}
	}
	resource := fmt.Sprintf("%x", sha256.Sum256([]byte(header.Kind+"\x00"+header.Metadata.Namespace+"\x00"+header.Metadata.Name)))
	r.Checked++
	for _, result := range ev.EvaluatePod(level, &pod.Metadata, &spec) {
		if !result.Allowed {
			r.Findings = append(r.Findings, match{path, resource, document, item, policy.CheckID(result.ForbiddenReason)})
		}
	}
	return nil
}

func (r *report) file(ev policy.Evaluator, level api.LevelVersion, f *os.File, path string) error {
	defer f.Close()
	reader := &io.LimitedReader{R: f, N: 16<<20 + 1}
	docs := yaml.NewYAMLReader(bufio.NewReader(reader))
	for n := 1; ; n++ {
		data, err := docs.Read()
		if reader.N == 0 {
			return errors.New("file too large")
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		doc, err := yamljson.YAMLToJSONStrict(data)
		if err != nil {
			r.Incomplete = true
			continue
		}
		if string(doc) != "null" && r.object(ev, level, path, doc, "", n, 0) != nil {
			r.Incomplete = true
		}
	}
}

func nonroot(spec *core.PodSpec) bool {
	safe := func(sc *core.SecurityContext) bool {
		var uid *int64
		var required *bool
		if pod := spec.SecurityContext; pod != nil {
			uid, required = pod.RunAsUser, pod.RunAsNonRoot
		}
		if sc != nil {
			if sc.RunAsUser != nil {
				uid = sc.RunAsUser
			}
			if sc.RunAsNonRoot != nil {
				required = sc.RunAsNonRoot
			}
		}
		if uid != nil {
			return *uid > 0
		}
		return required != nil && *required
	}
	for _, containers := range [][]core.Container{spec.Containers, spec.InitContainers} {
		for _, c := range containers {
			if !safe(c.SecurityContext) {
				return false
			}
		}
	}
	for _, c := range spec.EphemeralContainers {
		if !safe(c.SecurityContext) {
			return false
		}
	}
	return true
}

func nonrootFiles(root string) {
	var paths []string
	if json.NewDecoder(os.Stdin).Decode(&paths) != nil {
		os.Exit(2)
	}
	safe := []string{}
	for _, path := range paths {
		if !fs.ValidPath(path) {
			continue
		}
		file := filepath.Join(root, path)
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil || resolved != file {
			continue
		}
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f, err := os.OpenInRoot(root, path)
		if err != nil {
			continue
		}
		var r report
		if r.file(nil, api.LevelVersion{}, f, path) == nil && !r.Incomplete && r.Checked > 0 {
			safe = append(safe, path)
		}
	}
	if json.NewEncoder(os.Stdout).Encode(safe) != nil {
		os.Exit(2)
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "nonroot" {
		nonrootFiles(os.Args[2])
		return
	}
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	level, err := api.ParseLevel(os.Args[1])
	if err != nil || level == api.LevelPrivileged {
		os.Exit(2)
	}
	version, err := api.ParseVersion(os.Args[2])
	maximum := api.MajorMinorVersion(1, 34)
	if err != nil || maximum.Older(version) {
		os.Exit(2)
	}
	lv := api.LevelVersion{Level: level, Version: version}
	ev, err := evaluator()
	if err != nil {
		os.Exit(2)
	}
	root := os.Args[3]
	r := report{Findings: []match{}}
	err = filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			r.Incomplete = true
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			r.Incomplete = true
			return nil
		}
		switch strings.ToLower(filepath.Ext(file)) {
		case ".yaml", ".yml", ".json":
		default:
			if file != root {
				return nil
			}
		}
		path, _ := filepath.Rel(root, file)
		if file == root {
			path = filepath.Base(file)
		}
		if !d.Type().IsRegular() {
			r.Incomplete = true
			return nil
		}
		f, err := os.Open(file)
		if err != nil || r.file(ev, lv, f, path) != nil {
			r.Incomplete = true
		}
		return nil
	})
	if err != nil || json.NewEncoder(os.Stdout).Encode(r) != nil {
		os.Exit(2)
	}
}
