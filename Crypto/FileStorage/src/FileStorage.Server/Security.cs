using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;

namespace FileStorage.Server;

public static class PasswordHasher
{
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 600_000;

    public static string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);

        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string password, string storedHash)
    {
        string[] parts = storedHash.Split('$');

        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256")
            return false;

        if (!int.TryParse(parts[1], out int iterations) || iterations <= 0)
            return false;

        byte[] salt;
        byte[] expected;

        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        if (salt.Length != SaltSize || expected.Length != KeySize)
            return false;

        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, iterations, HashAlgorithmName.SHA256, KeySize);

        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}

public static class TokenGenerator
{
    public static string Create()
    {
        string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        return token.Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    public static string Hash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

public sealed class AuthFilter : IEndpointFilter
{
    private readonly AppDbContext _db;

    public AuthFilter(AppDbContext db)
    {
        _db = db;
    }

    public async ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next)
    {
        HttpContext http = context.HttpContext;
        string header = http.Request.Headers.Authorization.ToString();

        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return Results.Unauthorized();

        string hash = TokenGenerator.Hash(header["Bearer ".Length..].Trim());

        Token? token = await _db.Tokens
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TokenHash == hash);

        if (token is null || token.ExpiresAt <= DateTimeOffset.UtcNow)
            return Results.Unauthorized();

        http.Items["UserId"] = token.UserId;
        http.Items["TokenId"] = token.Id;

        return await next(context);
    }
}

public static class HttpContextExtensions
{
    public static Guid GetUserId(this HttpContext context) =>
        (Guid)context.Items["UserId"]!;

    public static Guid GetTokenId(this HttpContext context) =>
        (Guid)context.Items["TokenId"]!;
}
