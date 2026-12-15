using System.DirectoryServices;
using System.Reflection;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using MongoDB.Bson;
using MongoDB.Driver;
using RazorEngine;
using RazorEngine.Templating;

namespace Shop.Controllers;

public class AdminController : BaseController
{
    private static readonly Dictionary<string, Type> Handlers = new() { ["csv"] = typeof(CsvExport) };
    private readonly IMongoCollection<BsonDocument> _orders;
    private readonly XmlDocument _catalog;

    public async Task<IActionResult> Plugin(string typeName, string method, string format)
    {
        // ruleid: csharp-unsafe-reflection
        var type = Type.GetType(typeName);
        // ruleid: csharp-unsafe-reflection
        var handler = typeof(Exporter).GetMethod(method);
        // ok: csharp-unsafe-reflection
        var known = Handlers[format];
        // ok: csharp-unsafe-reflection
        var fixedType = Type.GetType("Shop.Exports.CsvExport");
        // ruleid: csharp-unsafe-reflection
        var assembly = Assembly.LoadFrom(Request.Form["path"]);
        return Ok();
    }

    public async Task<IActionResult> Calculate(string expression, string name)
    {
        // ruleid: csharp-code-injection
        var result = await CSharpScript.EvaluateAsync<int>(expression);
        // ok: csharp-code-injection
        var constant = await CSharpScript.EvaluateAsync<int>("1 + 2");
        // ruleid: csharp-template-injection
        var html = Engine.Razor.RunCompile(Request.Form["template"], "key", null, new { Name = name });
        // ok: csharp-template-injection
        var page = Engine.Razor.RunCompile("<p>@Model.Name</p>", "greeting", null, new { Name = name });
        return Ok(result);
    }

    public IActionResult Directory(string user, string sku)
    {
        // ruleid: csharp-ldap-injection
        var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + user + "))");
        // ok: csharp-ldap-injection
        var escaped = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + LdapFilterEncode(user) + "))");
        // ruleid: csharp-ldap-injection
        searcher.Filter = $"(mail={user})";
        // ok: csharp-ldap-injection
        searcher.Filter = "(objectClass=user)";
        // ruleid: csharp-xpath-injection
        var node = _catalog.SelectSingleNode("//product[@sku='" + sku + "']");
        // ok: csharp-xpath-injection
        var all = _catalog.SelectNodes("//product");
        // ok: csharp-xpath-injection
        var escapedNode = _catalog.SelectSingleNode("//product[@sku='" + System.Security.SecurityElement.Escape(sku) + "']");
        var documents = _search.Find(sku).ScoreDocs;
        // ok: csharp-xpath-injection
        var hits = documents.Select(hit => hit.Doc).ToList();
        // ruleid: csharp-nosql-injection
        var filter = BsonDocument.Parse("{ customer: '" + user + "' }");
        // ruleid: csharp-nosql-injection
        var orders = _orders.Find("{ sku: '" + sku + "' }").ToList();
        // ok: csharp-nosql-injection
        var typed = _orders.Find(Builders<BsonDocument>.Filter.Eq("sku", sku)).ToList();
        return Ok();
    }

    [HttpPost]
    public async Task<IActionResult> Edit(int id)
    {
        var user = await _db.Users.FindAsync(id);
        // ruleid: csharp-mass-assignment
        await TryUpdateModelAsync(user);
        // ok: csharp-mass-assignment
        await TryUpdateModelAsync(user, "", u => u.Name, u => u.Email);
        return RedirectToAction("Index");
    }

    // ruleid: aspnet-csrf-disabled
    [IgnoreAntiforgeryToken]
    [HttpPost]
    public IActionResult Import(IFormFile upload)
    {
        // ruleid: csharp-path-traversal
        using var target = System.IO.File.Create(Path.Combine("/srv/imports", upload.FileName));
        // ok: csharp-path-traversal
        using var named = System.IO.File.Create(Path.Combine("/srv/imports", Path.GetFileName(upload.FileName)));
        return Ok();
    }

    // ok: aspnet-csrf-disabled
    [ValidateAntiForgeryToken]
    [HttpPost]
    public IActionResult Delete(int id) => Ok();

    // ruleid: aspnet-request-validation-disabled
    [ValidateInput(false)]
    public ActionResult Comment(string body)
    {
        return View();
    }

    // ok: aspnet-request-validation-disabled
    [ValidateInput(true)]
    public ActionResult Review(string body)
    {
        return View();
    }
}
