package web

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/mux"
)

type Server struct {
	db *sql.DB
}

type Filter struct {
	Name string `json:"name"`
}

func (s *Server) Users(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go-sql-injection
	rows, err := s.db.Query("SELECT id FROM users WHERE name = '" + name + "'")
	if err == nil {
		rows.Close()
	}

	order := r.FormValue("order")
	query := fmt.Sprintf(`SELECT id, name FROM users ORDER BY %s`, order)
	// ruleid: go-sql-injection
	s.db.QueryRowContext(r.Context(), query)

	// ok: go-sql-injection
	s.db.Query("SELECT id FROM users WHERE name = $1", name)

	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: go-sql-injection
	s.db.Exec(fmt.Sprintf("DELETE FROM sessions WHERE user_id = %d", id))
}

func (s *Server) Search(w http.ResponseWriter, r *http.Request) {
	var filter Filter
	json.NewDecoder(r.Body).Decode(&filter)
	var sb strings.Builder
	sb.WriteString("SELECT id FROM users WHERE name LIKE '%")
	sb.WriteString(filter.Name)
	sb.WriteString("%'")
	// ruleid: go-sql-injection
	s.db.Query(sb.String())
}

const auditTable = "audit_log"

func Report(table string, db *sql.DB) {
	// ruleid: go-sql-injection
	db.Exec(fmt.Sprintf("TRUNCATE %s WHERE stale = true", table))
	// ok: go-sql-injection
	db.Exec(fmt.Sprintf("DELETE FROM %s WHERE stale = true", auditTable))
	// ok: go-sql-injection
	db.Exec("DELETE FROM sessions LIMIT " + strconv.Itoa(len(table)))

	query := "SELECT id FROM reports WHERE 1=1"
	limited := query
	limited += " LIMIT " + strconv.Itoa(len(table))
	// ok: go-sql-injection
	db.Query(limited)
	query += " AND owner = " + table
	// ruleid: go-sql-injection
	db.Query(query)
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := mux.Vars(r)["host"]
	// ruleid: go-command-injection
	exec.Command("ping", "-c", "1", host).Run()

	archive := os.Getenv("ARCHIVE")
	// ruleid: go-command-injection
	exec.Command("sh", "-c", "tar -xzf "+archive).Run()

	// ok: go-command-injection
	exec.Command("sh", "-c", "uptime").Run()
	// ruleid: go-command-injection
	exec.Command("bash", "-c", fmt.Sprintf("%s %s", "gzip", archive)).Run()
	// ok: go-command-injection
	exec.Command("git", "rev-parse", archive).Run()
}

func Download(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	// ruleid: go-path-traversal
	http.ServeFile(w, r, filepath.Join("/srv/files", name))

	// ruleid: go-path-traversal
	data, _ := os.ReadFile("/srv/files/" + r.PathValue("file"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)

	// ok: go-path-traversal
	os.ReadFile(filepath.Join("/srv/files", filepath.Base(name)))
	// ok: go-path-traversal
	os.Open(filepath.Join("/srv/files", filepath.Clean("/"+name)))
}

func Fetch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: go-ssrf
	resp, err := http.Get(target)
	if err == nil {
		resp.Body.Close()
	}

	u, _ := url.Parse(r.Header.Get("X-Upstream"))
	// ruleid: go-ssrf
	httputil.NewSingleHostReverseProxy(u).ServeHTTP(w, r)

	// ok: go-ssrf
	http.Get("https://api.example.com/v1/items/" + url.PathEscape(target))
	// ok: go-ssrf
	http.Get(fmt.Sprintf("https://api.example.com/v1/search?q=%s", target))
}

func Login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	// ruleid: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)

	// ok: go-open-redirect
	http.Redirect(w, r, "/dashboard?tab="+next, http.StatusFound)

	// ruleid: go-open-redirect
	w.Header().Set("Location", r.Referer())

	// ok: go-open-redirect
	http.Redirect(w, r, "/"+strings.TrimLeft(r.URL.Path, "/"), http.StatusMovedPermanently)
}

func Hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go-reflected-xss
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	// ok: go-reflected-xss
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))

	tmpl := template.Must(template.New("page").Parse(`<p>{{.}}</p>`))
	// ruleid: go-reflected-xss
	tmpl.Execute(w, template.HTML(name))
	// ok: go-reflected-xss
	tmpl.Execute(w, name)
}

func Greeting(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ok: go-reflected-xss
	fmt.Fprintf(w, "Hello %s", name)
	// ok: go-reflected-xss
	w.Write([]byte("Hello " + name))
}

func Card(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go-reflected-xss
	fmt.Fprintf(w, "Hello %s", r.FormValue("name"))
}

func API(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// ok: go-reflected-xss
	w.Write([]byte(`{"echo":"` + r.FormValue("q") + `"}`))
}

func Preview(w http.ResponseWriter, r *http.Request) {
	body := r.FormValue("template")
	// ruleid: go-template-injection
	t, err := template.New("preview").Parse(body)
	if err == nil {
		t.Execute(w, nil)
	}
	// ok: go-template-injection
	template.New("fixed").Parse("<p>{{.Name}}</p>")
}
