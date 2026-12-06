namespace FileStorage.Contracts;

public static class ApiRoutes
{
    public const string Register = "/api/auth/register";
    public const string Login = "/api/auth/login";
    public const string Logout = "/api/auth/logout";
    public const string Files = "/api/files";
    public const string Health = "/api/health";

    public static string File(Guid id) => $"{Files}/{id:D}";
}
