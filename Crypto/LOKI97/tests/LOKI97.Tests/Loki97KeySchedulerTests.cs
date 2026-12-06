using LOKI97.Core.KeySchedule;

namespace LOKI97.Tests;

public class Loki97KeySchedulerTests
{
    private const string Key256 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

    [Theory]
    [InlineData(0, "ECB82110452BF90A")]
    [InlineData(1, "592CD965E4168E33")]
    [InlineData(2, "1A8E5818A655138C")]
    [InlineData(47, "F9539B20F3944405")]
    public void GenerateRoundKeys_KnownKey_ReturnsExpectedSubKey(int index, string expected)
    {
        var scheduler = new Loki97KeyScheduler();

        byte[][] roundKeys = scheduler.GenerateRoundKeys(Convert.FromHexString(Key256));

        Assert.Equal(expected, Convert.ToHexString(roundKeys[index]));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void GenerateRoundKeys_ValidKey_Returns48KeysOf8Bytes(int keyLength)
    {
        var scheduler = new Loki97KeyScheduler();

        byte[][] roundKeys = scheduler.GenerateRoundKeys(new byte[keyLength]);

        Assert.Equal(48, roundKeys.Length);
        Assert.All(roundKeys, key => Assert.Equal(8, key.Length));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(20)]
    [InlineData(31)]
    [InlineData(33)]
    public void GenerateRoundKeys_InvalidKeyLength_ThrowsArgumentException(int keyLength)
    {
        var scheduler = new Loki97KeyScheduler();

        Assert.Throws<ArgumentException>(() => scheduler.GenerateRoundKeys(new byte[keyLength]));
    }
}
