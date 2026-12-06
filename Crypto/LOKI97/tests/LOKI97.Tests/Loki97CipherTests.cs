using LOKI97.Core.Ciphers;

namespace LOKI97.Tests;

public class Loki97CipherTests
{
    private const string Key256 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
    private const string PlainText = "000102030405060708090A0B0C0D0E0F";
    private const string CipherText = "75080E359F10FE640144B35C57128DAD";

    [Fact]
    public void Encrypt_KnownVector_ReturnsExpectedCipherText()
    {
        var cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(Key256));

        byte[] result = cipher.Encrypt(Convert.FromHexString(PlainText));

        Assert.Equal(CipherText, Convert.ToHexString(result));
    }

    [Fact]
    public void Decrypt_KnownVector_ReturnsExpectedPlainText()
    {
        var cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(Key256));

        byte[] result = cipher.Decrypt(Convert.FromHexString(CipherText));

        Assert.Equal(PlainText, Convert.ToHexString(result));
    }

    [Theory]
    [InlineData("000102030405060708090A0B0C0D0E0F", "F65CF3B53C5C7D3A44E4190CB2057622")]
    [InlineData("000102030405060708090A0B0C0D0E0F1011121314151617", "5EE6B9460D539E8D63C6D47DA2AAE2B4")]
    public void Encrypt_With128And192BitKeys_ReturnsExpectedCipherText(string key, string expected)
    {
        var cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(key));

        byte[] result = cipher.Encrypt(Convert.FromHexString(PlainText));

        Assert.Equal(expected, Convert.ToHexString(result));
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

        var cipher = new Loki97Cipher();
        cipher.SetKey(key);

        byte[] encrypted = cipher.Encrypt(plain);
        byte[] decrypted = cipher.Decrypt(encrypted);

        Assert.NotEqual(Convert.ToHexString(plain), Convert.ToHexString(encrypted));
        Assert.Equal(Convert.ToHexString(plain), Convert.ToHexString(decrypted));
    }

    [Fact]
    public void Encrypt_WithoutKey_ThrowsInvalidOperationException()
    {
        var cipher = new Loki97Cipher();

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
        var cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(Key256));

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
        var cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(Key256));

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(new byte[blockLength]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(20)]
    [InlineData(31)]
    [InlineData(33)]
    public void SetKey_WithInvalidKeyLength_ThrowsArgumentException(int keyLength)
    {
        var cipher = new Loki97Cipher();

        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[keyLength]));
    }
}
