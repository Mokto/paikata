using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(options =>
{
    options.AddPolicy("partners", policy =>
        // ruleid: csharp-cors-any-origin-credentials
        policy.SetIsOriginAllowed(_ => true).AllowAnyHeader().AllowCredentials());
    options.AddPolicy("public", policy =>
        // ok: csharp-cors-any-origin-credentials
        policy.SetIsOriginAllowed(_ => true).AllowAnyHeader());
    options.AddPolicy("trusted", policy =>
        // ok: csharp-cors-any-origin-credentials
        policy.SetIsOriginAllowed(origin => origin == "https://app.example.com").AllowCredentials());
});
builder.Services.AddSignalR(hub =>
{
    // ruleid: aspnet-developer-exception-page
    hub.EnableDetailedErrors = true;
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    // ok: aspnet-developer-exception-page
    app.UseDeveloperExceptionPage();
    // ok: aspnet-developer-exception-page
    app.UseMigrationsEndPoint();
}
// ruleid: aspnet-developer-exception-page
app.UseDeveloperExceptionPage();

app.MapGet("/search", (string term, AppDb db) =>
    // ruleid: csharp-sql-injection
    db.Products.FromSqlRaw("SELECT * FROM products WHERE name LIKE '%" + term + "%'").ToList());

app.MapGet("/products/{id}", (int id, AppDb db) =>
    // ok: csharp-sql-injection
    db.Products.FromSqlRaw("SELECT * FROM products WHERE id = " + id).ToList());

app.MapGet("/go", ([FromQuery(Name = "to")] string target) =>
    // ruleid: csharp-open-redirect
    Results.Redirect(target));

app.MapGet("/hello", async (HttpContext ctx) =>
{
    ctx.Response.ContentType = "text/html";
    // ruleid: csharp-reflected-xss
    await ctx.Response.WriteAsync("<h1>Hello " + ctx.Request.Query["name"] + "</h1>");
});

app.MapGet("/echo", async (HttpContext ctx) =>
{
    ctx.Response.ContentType = "text/plain";
    // ok: csharp-reflected-xss
    await ctx.Response.WriteAsync("Hello " + ctx.Request.Query["name"]);
});

// ruleid: aspnet-csrf-disabled
app.MapPost("/upload", (IFormFile file) => Results.Ok()).DisableAntiforgery();

// ok: aspnet-csrf-disabled
app.MapGet("/status", () => Results.Ok()).DisableAntiforgery();

app.Run();
