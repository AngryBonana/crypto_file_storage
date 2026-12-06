namespace FileStorage.Crypto.Tests;

public sealed class CryptoContainerFileTests
{
    [Fact]
    public async Task EncryptFileAsync_And_DecryptFileAsync_RoundTrip()
    {
        string directory = CreateTempDirectory();
        try
        {
            string sourcePath = Path.Combine(directory, "исходный.bin");
            string containerPath = Path.Combine(directory, "файл.cfs");
            string restoredPath = Path.Combine(directory, "восстановленный.bin");

            byte[] data = TestHelpers.CreateData(123_457, 21);
            await File.WriteAllBytesAsync(sourcePath, data);

            ContainerEncryptOptions options = TestHelpers.CreateOptions(fileName: "исходный.bin");
            await CryptoContainer.EncryptFileAsync(sourcePath, containerPath, options);

            Assert.True(File.Exists(containerPath));
            Assert.True(new FileInfo(containerPath).Length > data.Length);

            ContainerInfo info = await CryptoContainer.DecryptFileAsync(
                containerPath, restoredPath, options.Key);

            Assert.Equal(data.Length, info.PlaintextLength);
            Assert.Equal("исходный.bin", info.FileName);
            Assert.Equal(data, await File.ReadAllBytesAsync(restoredPath));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task DecryptFileAsync_WrongKey_DoesNotCreateDestination()
    {
        string directory = CreateTempDirectory();
        try
        {
            string sourcePath = Path.Combine(directory, "source.bin");
            string containerPath = Path.Combine(directory, "file.cfs");
            string restoredPath = Path.Combine(directory, "restored.bin");

            await File.WriteAllBytesAsync(sourcePath, TestHelpers.CreateData(1000, 22));
            await CryptoContainer.EncryptFileAsync(sourcePath, containerPath, TestHelpers.CreateOptions());

            await Assert.ThrowsAsync<ContainerIntegrityException>(() =>
                CryptoContainer.DecryptFileAsync(containerPath, restoredPath, TestHelpers.SecondKey));

            Assert.False(File.Exists(restoredPath));
            Assert.Empty(Directory.GetFiles(directory, "*.tmp-*"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string CreateTempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "cfs-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
