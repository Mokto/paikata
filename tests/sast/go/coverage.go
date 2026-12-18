package web

import (
	"database/sql"
	"net/http"
	"os/exec"

	radix "github.com/example/go-radix"
	toml "github.com/pelletier/go-toml/v2"
)

type Name string

type Cache struct{}

type Index struct{}

func (c *Cache) Get(key string) error { return nil }

func (i *Index) Get(key string) bool { return true }

func (i *Index) Len() int { return 0 }

func Pass[T any](v T) T { return v }

func lookup() bool { return false }

func Convert(w http.ResponseWriter, r *http.Request) {
	name := (Name)(r.URL.Query().Get("name"))
	var unused = (*Name)(nil)
	_ = unused
	// ruleid: go-command-injection
	exec.Command("sh", "-c", "echo "+string(name)).Run()
}

func Generic(w http.ResponseWriter, r *http.Request) {
	tree := radix.New()
	_ = Pass[int](len(tree.Keys()))
	// ruleid: go-command-injection
	exec.Command("sh", "-c", Pass[string](r.URL.Query().Get("cmd"))).Run()
}

func Typed(c *Cache, i *Index, db *sql.DB, r *http.Request) {
	_ = c.Get("a")
	_ = i.Get("b")
	_ = i.Len()
	// ruleid: go-sql-injection
	db.Query("SELECT id FROM users WHERE name = '" + r.URL.Query().Get("name") + "'")
}

func Merge(r *http.Request, db *sql.DB) {
	var found bool
	var err error
	if r.Method == "GET" {
		found = lookup()
	} else {
		err = nil
	}
	if found || err != nil {
		return
	}
	// ruleid: go-sql-injection
	db.Query("DELETE FROM users WHERE name = '" + r.URL.Query().Get("name") + "'")
}

func Config(r *http.Request) {
	var settings map[string]any
	toml.Unmarshal([]byte("a = 1"), &settings)
	// ruleid: go-command-injection
	exec.Command("sh", "-c", r.URL.Query().Get("cmd")).Run()
}
