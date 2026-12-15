package extract

import (
	"archive/tar"
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func Unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		// ruleid: go-archive-path-traversal
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func UnzipChecked(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal path")
		}
		// ok: go-archive-path-traversal
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func Untar(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			// ruleid: go-archive-path-traversal
			os.MkdirAll(filepath.Join(dest, hdr.Name), 0o755)
		case tar.TypeSymlink:
			if !filepath.IsLocal(hdr.Linkname) {
				return fmt.Errorf("illegal link")
			}
			// ok: go-archive-path-traversal
			os.Symlink(hdr.Linkname, filepath.Join(dest, filepath.Base(hdr.Name)))
		}
	}
}

func extractEntry(f *zip.File, dest string) error {
	// ruleid: go-archive-path-traversal
	out, err := os.Create(filepath.Join(dest, f.Name))
	if err != nil {
		return err
	}
	return out.Close()
}
