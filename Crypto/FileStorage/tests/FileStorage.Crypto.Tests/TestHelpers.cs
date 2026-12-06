using FileStorage.Crypto;

namespace FileStorage.Crypto.Tests;

internal static class TestHelpers
{
    public static CryptoKey DefaultKey { get; } = CryptoKey.FromBytes(
        Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"));

    public static CryptoKey SecondKey { get; } = CryptoKey.FromBytes(
        Convert.FromHexString("FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100"));

    public static byte[] CreateData(int length, int seed = 1)
    {
        byte[] data = new byte[length];
        if (length == 0)
            return data;

        new Random(seed).NextBytes(data);
        data[^1] = 0xAB;
        return data;
    }

    public static ContainerEncryptOptions CreateOptions(
        CryptoAlgorithm algorithm = CryptoAlgorithm.Camellia,
        CryptoMode mode = CryptoMode.Cbc,
        CryptoPadding padding = CryptoPadding.Pkcs7,
        CryptoKey? key = null,
        string fileName = "test.bin",
        int iterations = 1000) => new()
    {
        Algorithm = algorithm,
        Mode = mode,
        Padding = padding,
        Key = key ?? DefaultKey,
        FileName = fileName,
        Pbkdf2Iterations = iterations
    };

    public static byte[] EncryptToBytes(byte[] data, ContainerEncryptOptions options)
    {
        using var input = new MemoryStream(data);
        using var container = new MemoryStream();
        CryptoContainer.Encrypt(input, container, options);
        return container.ToArray();
    }

    public static (byte[] Plaintext, ContainerInfo Info) DecryptFromBytes(byte[] containerBytes, CryptoKey key)
    {
        using var container = new MemoryStream(containerBytes);
        using var output = new MemoryStream();
        ContainerInfo info = CryptoContainer.Decrypt(container, output, key);
        return (output.ToArray(), info);
    }

    public static (byte[] Plaintext, ContainerInfo Info, byte[] Container) RoundTrip(
        byte[] data,
        ContainerEncryptOptions options)
    {
        byte[] container = EncryptToBytes(data, options);
        (byte[] plaintext, ContainerInfo info) = DecryptFromBytes(container, options.Key);
        return (plaintext, info, container);
    }
}
