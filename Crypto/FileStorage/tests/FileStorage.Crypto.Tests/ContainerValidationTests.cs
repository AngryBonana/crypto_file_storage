namespace FileStorage.Crypto.Tests;

public sealed class ContainerValidationTests
{
    [Fact]
    public void WrongRawKey_ThrowsIntegrityException()
    {
        byte[] data = TestHelpers.CreateData(200, 11);
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions());

        Assert.Throws<ContainerIntegrityException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.SecondKey));
    }

    [Fact]
    public void WrongPassphrase_ThrowsIntegrityException()
    {
        byte[] data = TestHelpers.CreateData(200, 12);
        var key = CryptoKey.FromPassphrase("правильная фраза");
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions(key: key));

        Assert.Throws<ContainerIntegrityException>(() =>
            TestHelpers.DecryptFromBytes(container, CryptoKey.FromPassphrase("неправильная фраза")));
    }

    [Fact]
    public void WrongKeyKind_ThrowsIntegrityException()
    {
        byte[] data = TestHelpers.CreateData(64, 13);
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions());

        Assert.Throws<ContainerIntegrityException>(() =>
            TestHelpers.DecryptFromBytes(container, CryptoKey.FromPassphrase("фраза")));
    }

    [Fact]
    public void TamperedMagic_ThrowsFormatException()
    {
        byte[] container = TestHelpers.EncryptToBytes(TestHelpers.CreateData(64, 14), TestHelpers.CreateOptions());
        container[0] = (byte)'X';

        Assert.Throws<ContainerFormatException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.DefaultKey));
    }

    [Fact]
    public void UnknownVersion_ThrowsFormatException()
    {
        byte[] container = TestHelpers.EncryptToBytes(TestHelpers.CreateData(64, 15), TestHelpers.CreateOptions());
        container[4] = 99;

        Assert.Throws<ContainerFormatException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.DefaultKey));
    }

    [Fact]
    public void UnknownAlgorithm_ThrowsFormatException()
    {
        byte[] container = TestHelpers.EncryptToBytes(TestHelpers.CreateData(64, 16), TestHelpers.CreateOptions());
        container[5] = 99;

        Assert.Throws<ContainerFormatException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.DefaultKey));
    }

    [Fact]
    public void EmptyContainer_ThrowsFormatException()
    {
        Assert.Throws<ContainerFormatException>(() =>
            TestHelpers.DecryptFromBytes(Array.Empty<byte>(), TestHelpers.DefaultKey));
    }

    [Fact]
    public void TruncatedCiphertext_ThrowsFormatException()
    {
        byte[] data = TestHelpers.CreateData(100, 17);
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions());
        byte[] truncated = container[..^1];

        Assert.Throws<ContainerFormatException>(() =>
            TestHelpers.DecryptFromBytes(truncated, TestHelpers.DefaultKey));
    }

    [Fact]
    public void TamperedCiphertext_ThrowsIntegrityException()
    {
        byte[] data = TestHelpers.CreateData(100, 18);
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions());
        container[^1] ^= 0xFF;

        Assert.Throws<ContainerIntegrityException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.DefaultKey));
    }

    [Fact]
    public void TamperedIv_ThrowsIntegrityException()
    {
        byte[] data = TestHelpers.CreateData(100, 19);
        byte[] container = TestHelpers.EncryptToBytes(data, TestHelpers.CreateOptions());
        container[CryptoContainer.HeaderSize] ^= 0xFF;

        Assert.Throws<ContainerIntegrityException>(() =>
            TestHelpers.DecryptFromBytes(container, TestHelpers.DefaultKey));
    }

    [Fact]
    public void Encrypt_NonSeekableContainer_ThrowsArgumentException()
    {
        byte[] data = TestHelpers.CreateData(64, 20);

        using var input = new MemoryStream(data);
        using var output = new NonSeekableStream();

        Assert.Throws<ArgumentException>(() =>
            CryptoContainer.Encrypt(input, output, TestHelpers.CreateOptions()));
    }

    private sealed class NonSeekableStream : MemoryStream
    {
        public override bool CanSeek => false;
    }
}
