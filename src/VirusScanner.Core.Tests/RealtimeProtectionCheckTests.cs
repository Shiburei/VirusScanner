using VirusScanner.Core.SystemInfo;

namespace VirusScanner.Core.Tests;

public class RealtimeProtectionCheckTests
{
    [Fact]
    public void RealtimeCheck_ReturnsDetail()
    {
        var (_, detail) = RealtimeProtectionCheck.Get();
        Assert.False(string.IsNullOrWhiteSpace(detail));
    }

    [Theory]
    [InlineData(0x061100, true)]   // on, up to date
    [InlineData(0x060100, false)]  // off
    [InlineData(0x041000, true)]
    public void ProductState_RealtimeBit(int state, bool expected) => Assert.Equal(expected, RealtimeProtectionCheck.IsRealtimeOn(state));

    [Fact]
    public void Defender_WithoutService_IsNotActive() =>
        Assert.False(RealtimeProtectionCheck.Evaluate([("Windows Defender", 0x061100)], defenderServiceRunning: false).Active);

    [Fact]
    public void ThirdPartyOn_IsActive() =>
        Assert.True(RealtimeProtectionCheck.Evaluate([("Windows Defender", 0x061100), ("ESET Security", 0x041000)], defenderServiceRunning: false).Active);
}
