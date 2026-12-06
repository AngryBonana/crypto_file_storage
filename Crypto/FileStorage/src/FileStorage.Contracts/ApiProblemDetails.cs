namespace FileStorage.Contracts;

public sealed record ApiProblemDetails(
    string? Type = null,
    string? Title = null,
    int? Status = null,
    string? Detail = null,
    string? Instance = null);
