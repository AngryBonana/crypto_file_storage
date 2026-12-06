using System.Security.Cryptography;

namespace FileStorage.Crypto.Tests;

public sealed class ContainerRoundTripTests
{
    public static IEnumerable<object[]> AllModeAndPaddingCombinations()
    {
        foreach (CryptoAlgorithm algorithm in Enum.GetValues<CryptoAlgorithm>())
        foreach (CryptoMode mode in Enum.GetValues<CryptoMode>())
        foreach (CryptoPadding padding in Enum.GetValues<CryptoPadding>())
            yield return new object[] { algorithm, mode, padding };
    }

    [Theory]
    [MemberData(nameof(AllModeAndPaddingCombinations))]
    public void RoundTrip_AllModesAndPaddings(CryptoAlgorithm algorithm, CryptoMode mode, CryptoPadding padding)
    {
        byte[] data = TestHelpers.CreateData(100, 42);
        ContainerEncryptOptions options = TestHelpers.CreateOptions(algorithm, mode, padding);

        (byte[] plaintext, ContainerInfo info, _) = TestHelpers.RoundTrip(data, options);

        Assert.Equal(data, plaintext);
        Assert.Equal(algorithm, info.Algorithm);
        Assert.Equal(mode, info.Mode);
        Assert.Equal(padding, info.Padding);
        Assert.Equal(data.Length, info.PlaintextLength);
        Assert.True(SHA256.HashData(data).SequenceEqual(info.PlaintextSha256));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(33)]
    [InlineData(64)]
    [InlineData(255)]
    [InlineData(1000)]
    [InlineData(65536)]
    public void RoundTrip_VariousLengths(int length)
    {
        byte[] data = TestHelpers.CreateData(length, length + 1);

        foreach (CryptoAlgorithm algorithm in Enum.GetValues<CryptoAlgorithm>())
        {
            ContainerEncryptOptions options = TestHelpers.CreateOptions(algorithm);
            (byte[] plaintext, ContainerInfo info, _) = TestHelpers.RoundTrip(data, options);

            Assert.Equal(data, plaintext);
            Assert.Equal(length, info.PlaintextLength);
        }
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void RoundTrip_KeySizes(int keySize)
    {
        CryptoKey key = CryptoKey.FromBytes(RandomNumberGenerator.GetBytes(keySize));
        byte[] data = TestHelpers.CreateData(333, keySize);

        foreach (CryptoAlgorithm algorithm in Enum.GetValues<CryptoAlgorithm>())
        {
            ContainerEncryptOptions options = TestHelpers.CreateOptions(algorithm, key: key);
            (byte[] plaintext, _, _) = TestHelpers.RoundTrip(data, options);

            Assert.Equal(data, plaintext);
        }
    }

    [Fact]
    public void RoundTrip_Passphrase()
    {
        var key = CryptoKey.FromPassphrase("корректная лошадь батарейка скрепка");
        byte[] data = TestHelpers.CreateData(777, 7);
        ContainerEncryptOptions options = TestHelpers.CreateOptions(key: key);

        (byte[] plaintext, ContainerInfo info, byte[] container) = TestHelpers.RoundTrip(data, options);

        Assert.Equal(data, plaintext);
        Assert.Equal(KeyKind.Passphrase, (KeyKind)container[8]);
        Assert.Equal(1000u, BitConverter.ToUInt32(container, 16));
        Assert.Equal(data.Length, info.PlaintextLength);
    }

    [Fact]
    public void Ecb_HeaderHasNoIv()
    {
        byte[] data = TestHelpers.CreateData(64, 8);
        ContainerEncryptOptions options = TestHelpers.CreateOptions(mode: CryptoMode.Ecb);

        (byte[] plaintext, ContainerInfo info, byte[] container) = TestHelpers.RoundTrip(data, options);

        Assert.Equal(data, plaintext);
        Assert.Equal(CryptoMode.Ecb, info.Mode);
        Assert.Equal(0, BitConverter.ToUInt16(container, 10));
    }

    [Fact]
    public void Cbc_UsesRandomIv()
    {
        byte[] data = TestHelpers.CreateData(100, 9);
        ContainerEncryptOptions options = TestHelpers.CreateOptions(mode: CryptoMode.Cbc);

        byte[] first = TestHelpers.EncryptToBytes(data, options);
        byte[] second = TestHelpers.EncryptToBytes(data, options);

        Assert.False(first.SequenceEqual(second));
    }

    [Fact]
    public void FileName_IsPreserved()
    {
        const string fileName = "отчёт за 2026 год.pdf";
        byte[] data = TestHelpers.CreateData(10, 10);
        ContainerEncryptOptions options = TestHelpers.CreateOptions(fileName: fileName);

        (_, ContainerInfo info, _) = TestHelpers.RoundTrip(data, options);

        Assert.Equal(fileName, info.FileName);
    }

    [Fact]
    public void EmptyPlaintext_ZerosPadding_Throws()
    {
        ContainerEncryptOptions options = TestHelpers.CreateOptions(padding: CryptoPadding.Zeros);

        Assert.Throws<ArgumentException>(() => TestHelpers.EncryptToBytes(Array.Empty<byte>(), options));
    }
}
