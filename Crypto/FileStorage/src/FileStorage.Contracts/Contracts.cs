namespace FileStorage.Contracts;

public sealed record RegisterRequest(string Username, string Password);

public sealed record LoginRequest(string Username, string Password);

public sealed record UserResponse(Guid UserId, string Username);

public sealed record AuthResponse(string Token, DateTimeOffset ExpiresAt);

public sealed record HealthResponse(string Status);

public sealed record StoredFileResponse(
    Guid Id,
    string Name,
    string Path,
    long SizeBytes,
    DateTimeOffset CreatedAt);

public sealed record ApiProblemDetails(
    string? Type = null,
    string? Title = null,
    int? Status = null,
    string? Detail = null,
    string? Instance = null);

public static class ApiRoutes
{
    public const string Register = "/api/auth/register";
    public const string Login = "/api/auth/login";
    public const string Logout = "/api/auth/logout";
    public const string Files = "/api/files";
    public const string Health = "/api/health";

    public static string File(Guid id) => $"{Files}/{id:D}";
}
