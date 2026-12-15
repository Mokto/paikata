public class Startup
{
    public void Configure(CookieAuthenticationOptions options, JwtBearerOptions jwt)
    {
        // ruleid: dotnet-cookie-httponly
        options.Cookie.HttpOnly = false;
        // ok: dotnet-cookie-httponly
        options.Cookie.HttpOnly = true;
        // ruleid: dotnet-cookie-secure
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;
        // ok: dotnet-cookie-secure
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        // ruleid: dotnet-https-metadata
        jwt.RequireHttpsMetadata = false;
        // ok: dotnet-https-metadata
        jwt.RequireHttpsMetadata = true;
    }
}
