package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/aquasecurity/trivy/pkg/types"
)

func TestServeSurvivesAPanic(t *testing.T) {
	var out bytes.Buffer
	ok := serve(strings.NewReader("{\"Root\":\"/crash\"}\n{\"Root\":\"/fine\"}\n"), &out,
		func(root string, _ []string) (types.Report, error) {
			if root == "/crash" {
				var missing *types.Result
				_ = missing.Target
			}
			return types.Report{SchemaVersion: 2}, nil
		})
	if want := "\"ready\"\n\"crashed\"\n{\"SchemaVersion\":2}\n"; !ok || out.String() != want {
		t.Fatalf("got %v %q", ok, out.String())
	}
	out.Reset()
	if serve(strings.NewReader("{\"Root\":\"/x\"}\n"), &out, func(string, []string) (types.Report, error) {
		return types.Report{}, errors.New("failed")
	}) {
		t.Fatal("a scan error must stop the helper")
	}
}
