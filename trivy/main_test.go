package main

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aquasecurity/trivy/pkg/types"
)

func TestReleaseStartupMemory(t *testing.T) {
	for _, first := range []string{"idle", "busy"} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, w := io.Pipe()
				defer w.Close()
				go serve(r, io.Discard, func(string, []string) (types.Report, error) {
					return types.Report{}, nil
				})
				synctest.Wait()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				if first == "busy" {
					io.WriteString(w, "{\"Root\":\"/fixture\"}\n")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				runtime.ReadMemStats(&after)
				if (after.NumForcedGC > before.NumForcedGC) != (first == "idle") {
					t.Fatalf("forced collections: %d", after.NumForcedGC-before.NumForcedGC)
				}
			})
		})
	}
}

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
