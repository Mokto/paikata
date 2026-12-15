package web

import (
	"fmt"
	"net/http"
	"os/exec"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type Product struct {
	Name     string
	Category string
}

type ProductQuery struct {
	Sort string `form:"sort"`
	Name string `form:"name"`
}

func RegisterGin(r *gin.Engine, gdb *gorm.DB, xdb *sqlx.DB) {
	r.GET("/products", func(c *gin.Context) {
		var products []Product
		// ruleid: go-sql-injection
		gdb.Order(c.Query("sort")).Find(&products)
		// ok: go-sql-injection
		gdb.Where("category = ?", c.Query("category")).Find(&products)
		// ruleid: go-sql-injection
		gdb.Where(fmt.Sprintf("name = '%s'", c.Param("name"))).Find(&products)
		c.JSON(http.StatusOK, products)
	})

	r.GET("/products/search", func(c *gin.Context) {
		var q ProductQuery
		if err := c.ShouldBindQuery(&q); err != nil {
			return
		}
		var products []Product
		// ok: go-sql-injection
		gdb.Where(&Product{Name: q.Name}).Find(&products)
		// ruleid: go-sql-injection
		xdb.Select(&products, "SELECT * FROM products ORDER BY "+q.Sort)
		c.JSON(http.StatusOK, products)
	})

	r.GET("/convert", func(c *gin.Context) {
		format := c.DefaultQuery("format", "png")
		// ruleid: go-command-injection
		exec.Command("convert", "in.png", "out."+format).Run()
		size, _ := strconv.Atoi(c.Query("size"))
		// ok: go-command-injection
		exec.Command("convert", "-resize", strconv.Itoa(size), "in.png").Run()
	})

	r.GET("/files", func(c *gin.Context) {
		// ruleid: go-path-traversal
		c.File("/srv/uploads/" + c.Query("name"))
	})

	r.GET("/go", func(c *gin.Context) {
		// ruleid: go-open-redirect
		c.Redirect(http.StatusFound, c.GetHeader("X-Return-To"))
		// ok: go-open-redirect
		c.Redirect(http.StatusFound, "/home")
	})

	r.GET("/greet", func(c *gin.Context) {
		// ruleid: go-reflected-xss
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<p>"+c.Query("name")+"</p>"))
		// ok: go-reflected-xss
		c.String(http.StatusOK, "Hello %s", c.Query("name"))
	})
}

func RegisterEcho(e *echo.Echo, db *sqlx.DB) {
	e.GET("/orders", func(c echo.Context) error {
		status := c.QueryParam("status")
		// ruleid: go-sql-injection
		rows, err := db.Queryx("SELECT * FROM orders WHERE status = '" + status + "'")
		if err == nil {
			rows.Close()
		}
		// ruleid: go-reflected-xss
		return c.HTML(http.StatusOK, "<p>Status "+status+"</p>")
	})

	e.GET("/leave", func(c echo.Context) error {
		// ruleid: go-open-redirect
		return c.Redirect(http.StatusSeeOther, c.QueryParam("to"))
	})
}

func RegisterFiber(app *fiber.App, db *sqlx.DB) {
	app.Get("/invoices/:id", func(c *fiber.Ctx) error {
		// ruleid: go-path-traversal
		return c.SendFile("/srv/invoices/" + c.Params("id") + ".pdf")
	})

	app.Post("/invoices", func(c *fiber.Ctx) error {
		var in struct{ Customer string }
		if err := c.BodyParser(&in); err != nil {
			return err
		}
		// ruleid: go-sql-injection
		_, err := db.Exec("INSERT INTO invoices (customer) VALUES ('" + in.Customer + "')")
		return err
	})
}
