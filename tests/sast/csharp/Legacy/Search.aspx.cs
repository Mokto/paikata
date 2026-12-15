using System;
using System.Web;
using System.Web.UI;

public partial class Search : Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        string query = Request.QueryString["q"];
        // ruleid: csharp-reflected-xss
        Response.Write("<p>Results for " + query + "</p>");
        // ok: csharp-reflected-xss
        Response.Write("<p>Results for " + HttpUtility.HtmlEncode(query) + "</p>");
    }
}

public class Download : IHttpHandler
{
    public bool IsReusable => false;

    public void ProcessRequest(HttpContext context)
    {
        var name = context.Request.Params["file"];
        // ruleid: csharp-path-traversal
        context.Response.WriteFile(System.IO.File.ReadAllText(@"C:\files\" + name));
        // ok: csharp-path-traversal
        context.Response.WriteFile(System.IO.File.ReadAllText(@"C:\files\" + System.IO.Path.GetFileName(name)));
    }
}
