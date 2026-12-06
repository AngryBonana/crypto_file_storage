namespace FileStorage.Server.Configuration;

public sealed class AuthOptions
{
    public int TokenLifetimeHours { get; set; } = 24;

    public int Pbkdf2Iterations { get; set; } = 600_000;
}
