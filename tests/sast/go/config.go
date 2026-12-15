package config

import (
	"net/http"
	"os"
	"text/template"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/cors"
)

var jwtKey = []byte("change-me-in-production")

func Sign(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ruleid: go-hardcoded-jwt-secret
	return token.SignedString(jwtKey)
}

func SignFromEnv(claims jwt.MapClaims) (string, error) {
	// ok: go-jwt-none-algorithm
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ok: go-hardcoded-jwt-secret
	return token.SignedString([]byte(os.Getenv("JWT_SECRET")))
}

func Verify(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		// ruleid: go-hardcoded-jwt-secret
		return []byte("verify-secret"), nil
	})
}

func Unsigned(claims jwt.MapClaims) (string, error) {
	// ruleid: go-jwt-none-algorithm
	token := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	// ruleid: go-jwt-none-algorithm
	return token.SignedString(jwt.UnsafeAllowNoneSignatureType)
}

func Serve(h http.Handler) error {
	// ruleid: go-http-server-timeouts
	go http.ListenAndServe(":8081", h)
	// ruleid: go-http-server-timeouts
	plain := &http.Server{Addr: ":8082", Handler: h}
	go plain.ListenAndServe()
	// ruleid: go-http-server-timeouts
	zero := &http.Server{Addr: ":8083", Handler: h, ReadHeaderTimeout: 0}
	go zero.ListenAndServe()
	// ok: go-http-server-timeouts
	later := &http.Server{Addr: ":8084", Handler: h}
	later.ReadHeaderTimeout = 5 * time.Second
	go later.ListenAndServe()
	// ok: go-http-server-timeouts
	srv := &http.Server{Addr: ":8080", Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

func Cookies(w http.ResponseWriter, c *gin.Context) {
	// ruleid: go-cookie-insecure
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", Secure: false, HttpOnly: true})
	// ok: go-cookie-insecure
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", Secure: true, HttpOnly: true})
	// ruleid: go-cookie-insecure
	c.SetCookie("sid", "x", 3600, "/", "example.com", true, false)
	// ok: go-cookie-insecure
	c.SetCookie("sid", "x", 3600, "/", "example.com", true, true)
}

func Modes() {
	// ruleid: go-gin-debug-mode
	gin.SetMode(gin.DebugMode)
	// ok: go-gin-debug-mode
	gin.SetMode(gin.ReleaseMode)
}

func CORS(h http.Handler) http.Handler {
	// ruleid: go-cors-any-origin-credentials
	permissive := cors.New(cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true})
	// ok: go-cors-any-origin-credentials
	strict := cors.New(cors.Options{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true})
	return permissive.Handler(strict.Handler(h))
}

func Reflect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		// ruleid: go-cors-any-origin-credentials
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		next.ServeHTTP(w, r)
	})
}

func Permissions(path string) {
	// ruleid: go-world-writable-permissions
	os.Chmod(path, 0o777)
	// ok: go-world-writable-permissions
	os.Chmod(path, 0o640)
}

var page = template.Must(template.New("page").Parse("<p>{{.}}</p>"))

func Render(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-text-template-html
	page.Execute(w, r.URL.Query().Get("q"))
}
