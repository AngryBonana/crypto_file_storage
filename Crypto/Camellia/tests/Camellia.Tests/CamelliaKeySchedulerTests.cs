using Camellia.Core.KeySchedule;

namespace Camellia.Tests;

public class CamelliaKeySchedulerTests
{
    private const string Key128 = "0123456789ABCDEFFEDCBA9876543210";
    private const string Key192 = "0123456789ABCDEFFEDCBA98765432100011223344556677";
    private const string Key256 = "0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF";

    [Theory]
    [InlineData(Key128, 0, "0123456789ABCDEF")]
    [InlineData(Key128, 1, "FEDCBA9876543210")]
    [InlineData(Key128, 2, "AE71C3D55BA6BF1D")]
    [InlineData(Key128, 10, "D7E3A2D24814F2BF")]
    [InlineData(Key128, 11, "00123456789ABCDE")]
    [InlineData(Key128, 20, "56E9AFC745A49029")]
    [InlineData(Key128, 21, "E57E2495AB9C70F5")]
    [InlineData(Key128, 24, "492B5738E1EAADD3")]
    [InlineData(Key128, 25, "5F8E8B492053CAFC")]
    [InlineData(Key192, 2, "8F3AFAC1CC974396")]
    [InlineData(Key192, 32, "A6F9479D7D60E64B")]
    [InlineData(Key256, 2, "3815214280A4D3C0")]
    [InlineData(Key256, 24, "19080091A2B3C4D5")]
    [InlineData(Key256, 26, "D115599DE2266AAE")]
    [InlineData(Key256, 30, "72296FE326FDC2FA")]
    [InlineData(Key256, 32, "FF301C0A90A14052")]
    [InlineData(Key256, 33, "69E00C247ECD63D8")]
    public void GenerateRoundKeys_KnownKey_ReturnsExpectedSubKey(
        string key, int index, string expected)
    {
        var scheduler = new CamelliaKeyScheduler();

        byte[][] keys = scheduler.GenerateRoundKeys(Convert.FromHexString(key));

        Assert.Equal(expected, Convert.ToHexString(keys[index]));
    }

    [Theory]
    [InlineData(16, 26)]
    [InlineData(24, 34)]
    [InlineData(32, 34)]
    public void GenerateRoundKeys_ValidKey_ReturnsExpectedKeyCount(int keyLength, int expectedCount)
    {
        var scheduler = new CamelliaKeyScheduler();

        byte[][] keys = scheduler.GenerateRoundKeys(new byte[keyLength]);

        Assert.Equal(expectedCount, keys.Length);
        Assert.All(keys, key => Assert.Equal(8, key.Length));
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
    public void GenerateRoundKeys_InvalidKeyLength_ThrowsArgumentException(int keyLength)
    {
        var scheduler = new CamelliaKeyScheduler();

        Assert.Throws<ArgumentException>(() => scheduler.GenerateRoundKeys(new byte[keyLength]));
    }
}
