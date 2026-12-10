using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class SolutionScannerCancellationTests : System.IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public async Task ScanAsync_PreCancelledToken_ThrowsOperationCanceledException()
    {
        _temp.WriteFile("appsettings.json", "{ \"Name\": \"value\" }");

        var scanner = new SolutionScanner(BuiltInRules.All);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => scanner.ScanAsync(_temp.Path, cts.Token));
    }
}
