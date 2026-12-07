using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using FileStorage.Contracts;

namespace FileStorage.Client;

public sealed class ApiClient : IDisposable
{
    private readonly HttpClient _http;

    public ApiClient(string baseUrl)
    {
        _http = new HttpClient
        {
            BaseAddress = new Uri(baseUrl),
            Timeout = TimeSpan.FromMinutes(5)
        };
    }

    public void Dispose() => _http.Dispose();

    public async Task<UserResponse> RegisterAsync(string username, string password)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, ApiRoutes.Register)
        {
            Content = JsonContent.Create(new RegisterRequest(username, password))
        };

        using HttpResponseMessage response = await SendAsync(request, null);
        return await ReadAsync<UserResponse>(response);
    }

    public async Task<AuthResponse> LoginAsync(string username, string password)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, ApiRoutes.Login)
        {
            Content = JsonContent.Create(new LoginRequest(username, password))
        };

        using HttpResponseMessage response = await SendAsync(request, null);
        return await ReadAsync<AuthResponse>(response);
    }

    public async Task LogoutAsync(string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, ApiRoutes.Logout);
        using HttpResponseMessage response = await SendAsync(request, token);
    }

    public async Task<StoredFileResponse> UploadAsync(string path, string fileName, string token)
    {
        await using FileStream stream = File.OpenRead(path);

        using var form = new MultipartFormDataContent();
        var fileContent = new StreamContent(stream);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, "file", fileName);

        using var request = new HttpRequestMessage(HttpMethod.Post, ApiRoutes.Files)
        {
            Content = form
        };

        using HttpResponseMessage response = await SendAsync(request, token);
        return await ReadAsync<StoredFileResponse>(response);
    }

    public async Task<List<StoredFileResponse>> GetFilesAsync(string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, ApiRoutes.Files);
        using HttpResponseMessage response = await SendAsync(request, token);
        return await ReadAsync<List<StoredFileResponse>>(response);
    }

    public async Task DownloadAsync(Guid id, string destinationPath, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, ApiRoutes.File(id));
        using HttpResponseMessage response = await SendAsync(request, token);

        await using FileStream output = File.Create(destinationPath);
        await response.Content.CopyToAsync(output);
    }

    public async Task DeleteAsync(Guid id, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, ApiRoutes.File(id));
        using HttpResponseMessage response = await SendAsync(request, token);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, string? token)
    {
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        HttpResponseMessage response = await _http.SendAsync(request);

        if (response.IsSuccessStatusCode)
            return response;

        string message = response.ReasonPhrase ?? "Ошибка запроса.";

        try
        {
            ApiProblemDetails? problem = await response.Content.ReadFromJsonAsync<ApiProblemDetails>();

            if (!string.IsNullOrWhiteSpace(problem?.Detail))
                message = problem.Detail;
        }
        catch (JsonException)
        {
        }

        int statusCode = (int)response.StatusCode;
        response.Dispose();
        throw new ApiException(statusCode, message);
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response)
    {
        T? value = await response.Content.ReadFromJsonAsync<T>();
        return value ?? throw new InvalidOperationException("Сервер вернул пустой ответ.");
    }
}

public sealed class ApiException : Exception
{
    public ApiException(int statusCode, string message) : base(message)
    {
        StatusCode = statusCode;
    }

    public int StatusCode { get; }
}
