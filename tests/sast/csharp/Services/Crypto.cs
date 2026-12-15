using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Shop.Services;

public class Crypto
{
    private readonly Random _random = new Random();
    private readonly IConfiguration _config;

    public byte[] Fingerprint(byte[] data)
    {
        // ruleid: csharp-weak-hash
        using var md5 = MD5.Create();
        // ruleid: csharp-weak-hash
        var sha1 = SHA1.HashData(data);
        // ok: csharp-weak-hash
        var sha256 = SHA256.HashData(data);
        return md5.ComputeHash(data);
    }

    public byte[] Encrypt(byte[] data, byte[] key)
    {
        // ruleid: csharp-weak-cipher
        using var des = DES.Create();
        using var aes = Aes.Create();
        // ruleid: csharp-weak-cipher
        aes.Mode = CipherMode.ECB;
        // ok: csharp-weak-cipher
        aes.Mode = CipherMode.CBC;
        // ruleid: csharp-hardcoded-secret
        var fixedKey = aes.CreateEncryptor(Encoding.UTF8.GetBytes("0123456789abcdef"), aes.IV);
        // ok: csharp-hardcoded-secret
        var givenKey = aes.CreateEncryptor(key, aes.IV);
        // ruleid: csharp-weak-cipher
        using var rsa = new RSACryptoServiceProvider(1024);
        // ok: csharp-weak-cipher
        using var strong = RSA.Create(3072);
        return aes.EncryptCbc(data, key);
    }

    public byte[] DeriveKey(string password, byte[] salt)
    {
        // ruleid: csharp-weak-key-derivation
        var legacy = new Rfc2898DeriveBytes(password, salt);
        // ruleid: csharp-weak-key-derivation
        var few = Rfc2898DeriveBytes.Pbkdf2(password, salt, 10000, HashAlgorithmName.SHA256, 32);
        // ok: csharp-weak-key-derivation
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32);
    }

    public string NewResetToken()
    {
        // ruleid: csharp-insecure-random
        return _random.Next(100000, 999999).ToString();
    }

    public int RollDice()
    {
        // ok: csharp-insecure-random
        return _random.Next(1, 7);
    }

    public void Values()
    {
        // ruleid: csharp-insecure-random
        var sessionToken = new Random().NextInt64();
        // ok: csharp-insecure-random
        var apiKey = RandomNumberGenerator.GetHexString(32);
        // ok: csharp-insecure-random
        var delay = Random.Shared.Next(100, 500);
    }

    public TokenValidationParameters Validation()
    {
        // ruleid: csharp-hardcoded-secret
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("development-signing-key-0123456789"));
        // ok: csharp-hardcoded-secret
        var configured = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]));
        return new TokenValidationParameters
        {
            IssuerSigningKey = configured,
            // ruleid: csharp-jwt-validation-disabled
            RequireSignedTokens = false,
            // ok: csharp-jwt-validation-disabled
            ValidateIssuerSigningKey = true,
        };
    }

    public void ConfigureJwt(TokenValidationParameters parameters)
    {
        // ruleid: csharp-jwt-validation-disabled
        parameters.SignatureValidator = (token, p) => new JwtSecurityToken(token);
        // ok: csharp-jwt-validation-disabled
        parameters.RequireSignedTokens = true;
    }

    public void Connect(HttpClientHandler handler, SqlConnectionStringBuilder builder)
    {
        // ruleid: csharp-tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true;
        // ruleid: csharp-tls-verification-disabled
        ServicePointManager.ServerCertificateValidationCallback += delegate { return true; };
        // ruleid: csharp-tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        // ok: csharp-tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => errors == SslPolicyErrors.None;
        // ruleid: csharp-legacy-tls
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls12;
        // ok: csharp-legacy-tls
        handler.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        // ruleid: csharp-hardcoded-secret
        var connection = new SqlConnection("Server=db;Database=shop;User Id=app;Password=hunter2;");
        // ok: csharp-hardcoded-secret
        var integrated = new SqlConnection("Server=db;Database=shop;Integrated Security=true;");
    }

    public void Cookies(HttpResponse response, string sessionId)
    {
        // ruleid: csharp-cookie-insecure
        response.Cookies.Append("session", sessionId, new CookieOptions { HttpOnly = true, Secure = false });
        // ok: csharp-cookie-insecure
        response.Cookies.Append("session", sessionId, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict });
    }
}
