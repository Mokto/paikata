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

func TestReleaseIdleMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		defer w.Close()
		go serve(r, io.Discard, func(string, []string) (types.Report, error) {
			time.Sleep(2 * time.Second)
			return types.Report{}, nil
		})
		collections := func() uint32 {
			synctest.Wait()
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return stats.NumForcedGC
		}
		before := collections()
		for i := range 3 {
			time.Sleep(2 * time.Second)
			if got := collections() - before; got != uint32(i+1) {
				t.Fatalf("idle: %d forced collections", got)
			}
			for range 2 {
				io.WriteString(w, "{\"Root\":\"/fixture\"}\n")
				time.Sleep(2500 * time.Millisecond)
				if got := collections() - before; got != uint32(i+1) {
					t.Fatalf("busy: %d forced collections", got)
				}
			}
		}
	})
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
