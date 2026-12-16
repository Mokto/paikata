package web

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const reports = "/srv/reports"

var sortColumns = map[string]bool{"name": true, "created_at": true}
var tools = []string{"convert", "identify"}

func Sorted(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	sort := r.URL.Query().Get("sort")
	if !sortColumns[sort] {
		http.Error(w, "bad sort", http.StatusBadRequest)
		return
	}
	// ok: go-sql-injection
	db.Query(fmt.Sprintf("SELECT id FROM users ORDER BY %s", sort))
	dir := r.URL.Query().Get("dir")
	if _, ok := sortColumns[dir]; !ok {
		fmt.Println("unknown direction")
	}
	// ruleid: go-sql-injection
	db.Query(fmt.Sprintf("SELECT id FROM users ORDER BY name %s", dir))
}

func Tool(w http.ResponseWriter, r *http.Request) {
	tool := r.URL.Query().Get("tool")
	if slices.Contains(tools, tool) {
		// ok: go-command-injection
		exec.Command("sh", "-c", "run "+tool).Run()
	} else {
		// ruleid: go-command-injection
		exec.Command("sh", "-c", "run "+tool).Run()
	}
}

func Report(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join(reports, r.URL.Query().Get("name"))
	if !strings.HasPrefix(name, reports+string(os.PathSeparator)) {
		http.NotFound(w, r)
		return
	}
	// ok: go-path-traversal
	http.ServeFile(w, r, name)
}

func Draft(w http.ResponseWriter, r *http.Request) {
	name := reports + "/" + r.URL.Query().Get("name")
	if !strings.HasPrefix(name, reports) {
		http.NotFound(w, r)
		return
	}
	// ruleid: go-path-traversal
	http.ServeFile(w, r, name)
}

func Local(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !filepath.IsLocal(name) {
		http.NotFound(w, r)
		return
	}
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(reports, name))
}
