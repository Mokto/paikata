using System.Data.SqlClient;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers;

public class UsersController : Controller
{
    private static readonly string[] SortColumns = { "name", "email" };
    private readonly AppDbContext _db;
    private readonly SqlConnection _connection;

    public IActionResult Search(string name, int id, [FromQuery] string sort)
    {
        // ruleid: csharp-sql-injection
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", _connection);
        // ok: csharp-sql-injection
        var safe = new SqlCommand("SELECT * FROM users WHERE name = @name", _connection);
        safe.Parameters.AddWithValue("@name", name);
        // ok: csharp-sql-injection
        var byId = new SqlCommand($"SELECT * FROM users WHERE id = {id}", _connection);
        // ruleid: csharp-sql-injection
        cmd.CommandText = $"SELECT * FROM users ORDER BY {sort}";
        foreach (var tag in name.Split(','))
        {
            // ruleid: csharp-sql-injection
            cmd.CommandText += "UPDATE tags SET hits = hits + 1 WHERE tag = '" + tag + "';";
        }
        if (SortColumns.Contains(sort))
        {
            // ok: csharp-sql-injection
            cmd.CommandText = $"SELECT * FROM users ORDER BY {sort}";
        }
        else
        {
            // ruleid: csharp-sql-injection
            cmd.CommandText = $"SELECT * FROM users ORDER BY {sort} DESC";
        }
        // ruleid: csharp-sql-injection
        var users = _db.Users.FromSqlRaw("SELECT * FROM users WHERE name = '" + name + "'").ToList();
        // ok: csharp-sql-injection
        var interpolated = _db.Users.FromSqlInterpolated($"SELECT * FROM users WHERE name = {name}").ToList();
        // ok: csharp-sql-injection
        var formattable = _db.Users.FromSql($"SELECT * FROM users WHERE name = {name}").ToList();
        // ruleid: csharp-sql-injection
        _db.Database.ExecuteSqlRaw("DELETE FROM sessions WHERE token = '" + Request.Query["token"] + "'");
        // ok: csharp-sql-injection
        _db.Database.ExecuteSqlRaw("DELETE FROM sessions WHERE token = {0}", Request.Query["token"].ToString());
        // ruleid: csharp-sql-injection
        var rows = _connection.Query<User>(string.Format("SELECT * FROM users WHERE email = '{0}'", name));
        // ok: csharp-sql-injection
        var rows2 = _connection.Query<User>("SELECT * FROM users WHERE email = @Email", new { Email = name });
        var sql = new StringBuilder("SELECT * FROM users WHERE ");
        sql.Append("name = '").Append(name).Append("'");
        // ruleid: csharp-sql-injection
        var built = _connection.Query<User>(sql.ToString());
        var where = new StringBuilder();
        where.Append("email = @Email");
        // todook: csharp-sql-injection
        var fixedWhere = _connection.Query<User>("SELECT * FROM users WHERE " + where.ToString(), new { Email = name });
        var count = int.Parse(Request.Query["count"]);
        // ok: csharp-sql-injection
        var top = _connection.Query<User>("SELECT TOP " + count + " * FROM users");
        return View(users);
    }

    public IActionResult Convert(string file, string format)
    {
        // ruleid: csharp-command-injection
        Process.Start("convert", file + " out." + format);
        // ruleid: csharp-command-injection
        var psi = new ProcessStartInfo { FileName = "/usr/bin/convert", Arguments = file };
        // ok: csharp-command-injection
        var fixedArgs = new ProcessStartInfo("/usr/bin/convert");
        fixedArgs.ArgumentList.Add(file);
        // ok: csharp-command-injection
        Process.Start("convert", "input.png output.png");
        // ruleid: csharp-path-traversal
        var bytes = System.IO.File.ReadAllBytes("/var/uploads/" + file);
        // ok: csharp-path-traversal
        var named = System.IO.File.ReadAllBytes(Path.Combine("/var/uploads", Path.GetFileName(file)));
        var full = Path.GetFullPath(Path.Combine("/var/uploads", file));
        if (!full.StartsWith("/var/uploads/", StringComparison.Ordinal))
        {
            return BadRequest();
        }
        // ok: csharp-path-traversal
        var checkedBytes = System.IO.File.ReadAllBytes(full);
        // ruleid: csharp-path-traversal
        using var stream = new FileStream(Path.Combine("/var/uploads", file), FileMode.Open);
        // ok: csharp-path-traversal
        using var body = new StreamReader(Request.Body);
        // ruleid: csharp-path-traversal
        return PhysicalFile(Path.Combine("/var/reports", format), "application/pdf");
    }

    public IActionResult Login(string returnUrl, int page)
    {
        // ruleid: csharp-open-redirect
        return Redirect(returnUrl);
    }

    // ruleid: csharp-open-redirect
    public IActionResult Back(string returnUrl) => Redirect(returnUrl);

    public IActionResult LoginChecked(string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
        {
            // ok: csharp-open-redirect
            return Redirect(returnUrl);
        }
        // ok: csharp-open-redirect
        return LocalRedirect(returnUrl);
    }

    public IActionResult LoginLogged(string returnUrl)
    {
        if (!Url.IsLocalUrl(returnUrl))
        {
            Console.WriteLine("external redirect");
        }
        // ruleid: csharp-open-redirect
        return Redirect(returnUrl);
    }

    public IActionResult Next(string returnUrl, string orderId)
    {
        // ok: csharp-open-redirect
        Response.Redirect("/orders/" + orderId);
        // ok: csharp-open-redirect
        Response.Redirect($"/orders/{orderId}");
        // ruleid: csharp-open-redirect
        Response.Redirect("//" + orderId);
        // ruleid: csharp-open-redirect
        return new RedirectResult(Request.Query["next"]);
    }

    public IActionResult Greet(string name)
    {
        // ruleid: csharp-reflected-xss
        ViewBag.Greeting = new HtmlString("<b>Hello " + name + "</b>");
        // ok: csharp-reflected-xss
        ViewBag.Safe = new HtmlString("<b>Hello " + HtmlEncoder.Default.Encode(name) + "</b>");
        // ok: csharp-reflected-xss
        ViewBag.Text = "Hello " + name;
        // ruleid: csharp-reflected-xss
        return Content("<p>" + name + "</p>", "text/html");
    }

    public IActionResult Plain(string name)
    {
        // ok: csharp-reflected-xss
        return Content("Hello " + name);
    }

    public IActionResult Filter(string pattern, string text)
    {
        // ruleid: csharp-regex-injection
        var matches = Regex.IsMatch(text, pattern);
        // ok: csharp-regex-injection
        var escaped = Regex.IsMatch(text, Regex.Escape(pattern));
        // ok: csharp-regex-injection
        var bounded = new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
        // ok: csharp-regex-injection
        var linear = new Regex(pattern, RegexOptions.NonBacktracking);
        // ruleid: csharp-regex-injection
        var compiled = new Regex("^" + pattern + "$", RegexOptions.IgnoreCase);
        return Ok(matches);
    }

    public IActionResult Archive(string name, string page)
    {
        Export(name);
        Export(page.Length.ToString());
        // ruleid: csharp-open-redirect
        return Redirect(NextPage());
    }

    public IActionResult Report(string id)
    {
        // ruleid: csharp-path-traversal
        return PhysicalFile(ReportPath(id), "application/pdf");
    }

    public IActionResult Summary(string id)
    {
        // ok: csharp-path-traversal
        return PhysicalFile(NumberedReport(id), "application/pdf");
    }

    private void Export(string name)
    {
        // ruleid: csharp-command-injection
        Process.Start("tar", "czf /backups/" + name + ".tgz /data");
    }

    private string NextPage()
    {
        return Request.Query["next"];
    }

    private static string ReportPath(string id)
    {
        return "/var/reports/" + id;
    }

    private static string NumberedReport(string id)
    {
        return "/var/reports/" + int.Parse(id) + ".pdf";
    }

    public IActionResult Thumbnail(string id)
    {
        // todoruleid: csharp-path-traversal
        return PhysicalFile(ThumbnailPath(id), "image/png");
    }

    private static string ThumbnailPath(string id) => "/var/thumbs/" + id;
}
