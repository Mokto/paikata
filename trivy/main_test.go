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
		time.Sleep(2 * time.Second)
		if got := collections() - before; got != 1 {
			t.Fatalf("startup: %d forced collections", got)
		}
		want := uint32(1)
		for _, tc := range []struct {
			mib  int
			trim bool
		}{{0, false}, {2, false}, {3, true}, {0, false}, {8, true}} {
			for range 2 {
				io.WriteString(w, "{\"Root\":\"/fixture\"}\n")
				time.Sleep(2500 * time.Millisecond)
				if got := collections() - before; got != want {
					t.Fatalf("busy: %d forced collections, want %d", got, want)
				}
			}
			runtime.KeepAlive(make([]byte, tc.mib<<20))
			time.Sleep(2 * time.Second)
			if tc.trim {
				want++
			}
			if got := collections() - before; got != want {
				t.Fatalf("idle after %d MiB: %d forced collections, want %d", tc.mib, got, want)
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
