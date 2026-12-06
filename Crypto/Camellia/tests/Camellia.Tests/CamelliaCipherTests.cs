using Camellia.Core.Ciphers;

namespace Camellia.Tests;

public class CamelliaCipherTests
{
    private const string PlainText = "0123456789ABCDEFFEDCBA9876543210";
    private const string Key128 = "0123456789ABCDEFFEDCBA9876543210";
    private const string Key192 = "0123456789ABCDEFFEDCBA98765432100011223344556677";
    private const string Key256 = "0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF";

    [Theory]
    [InlineData(Key128, "67673138549669730857065648EABE43")]
    [InlineData(Key192, "B4993401B3E996F84EE5CEE7D79B09B9")]
    [InlineData(Key256, "9ACC237DFF16D76C20EF7C919E3A7509")]
    public void Encrypt_KnownVector_ReturnsExpectedCipherText(string key, string expected)
    {
        var cipher = new CamelliaCipher();
        cipher.SetKey(Convert.FromHexString(key));

        byte[] result = cipher.Encrypt(Convert.FromHexString(PlainText));

        Assert.Equal(expected, Convert.ToHexString(result));
    }

    [Theory]
    [InlineData(Key128, "67673138549669730857065648EABE43")]
    [InlineData(Key192, "B4993401B3E996F84EE5CEE7D79B09B9")]
    [InlineData(Key256, "9ACC237DFF16D76C20EF7C919E3A7509")]
    public void Decrypt_KnownVector_ReturnsExpectedPlainText(string key, string cipherText)
    {
        var cipher = new CamelliaCipher();
        cipher.SetKey(Convert.FromHexString(key));

        byte[] result = cipher.Decrypt(Convert.FromHexString(cipherText));

        Assert.Equal(PlainText, Convert.ToHexString(result));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void EncryptDecrypt_WithDifferentKeySizes_ReturnsOriginalData(int keySize)
    {
        byte[] key = new byte[keySize];
        byte[] plain = new byte[16];

        for (int i = 0; i < key.Length; i++)
            key[i] = (byte)(i * 7 + 1);
        for (int i = 0; i < plain.Length; i++)
            plain[i] = (byte)(i * 13 + 3);

        var cipher = new CamelliaCipher();
        cipher.SetKey(key);

        byte[] encrypted = cipher.Encrypt(plain);
        byte[] decrypted = cipher.Decrypt(encrypted);

        Assert.NotEqual(Convert.ToHexString(plain), Convert.ToHexString(encrypted));
        Assert.Equal(Convert.ToHexString(plain), Convert.ToHexString(decrypted));
    }

    [Fact]
    public void BlockSizeBytes_Returns16()
    {
        var cipher = new CamelliaCipher();

        Assert.Equal(16, cipher.BlockSizeBytes);
    }

    [Fact]
    public void Encrypt_WithoutKey_ThrowsInvalidOperationException()
    {
        var cipher = new CamelliaCipher();

        Assert.Throws<InvalidOperationException>(() => cipher.Encrypt(new byte[16]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void Encrypt_WithInvalidBlockLength_ThrowsArgumentException(int blockLength)
    {
        var cipher = new CamelliaCipher();
        cipher.SetKey(Convert.FromHexString(Key128));

        Assert.Throws<ArgumentException>(() => cipher.Encrypt(new byte[blockLength]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void Decrypt_WithInvalidBlockLength_ThrowsArgumentException(int blockLength)
    {
        var cipher = new CamelliaCipher();
        cipher.SetKey(Convert.FromHexString(Key128));

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(new byte[blockLength]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(20)]
    [InlineData(23)]
    [InlineData(25)]
    [InlineData(31)]
    [InlineData(33)]
    public void SetKey_WithInvalidKeyLength_ThrowsArgumentException(int keyLength)
    {
        var cipher = new CamelliaCipher();

        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[keyLength]));
    }
}
