namespace FileStorage.Contracts;

public sealed record RegisterRequest(string Username, string Password);

public sealed record LoginRequest(string Username, string Password);

public sealed record UserResponse(Guid UserId, string Username);

public sealed record AuthResponse(string Token, DateTimeOffset ExpiresAt);

public sealed record HealthResponse(string Status);
