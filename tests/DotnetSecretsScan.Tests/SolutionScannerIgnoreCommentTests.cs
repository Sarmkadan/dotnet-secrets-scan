using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class SolutionScannerIgnoreCommentTests : System.IDisposable
{
    // Fabricated key: "AKIA" followed by 16 uppercase alphanumerics, matches SS001.
    private const string AwsKeyLine = "var key = \"AKIAQ7W3E9R2T5Y8U1I6\";";

    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Theory]
    [InlineData("", true)]
    [InlineData("// secrets-scan:ignore", false)]
    [InlineData("// secrets-scan:ignore-next-line", false)]
    public async Task Scan_IgnoreComment_OnlyUncommentedKeyIsReported(string comment, bool expectFinding)
    {
        var content = comment.Length == 0 ? AwsKeyLine : comment + "\n" + AwsKeyLine;
        var keyLine = comment.Length == 0 ? 1 : 2;
        _temp.WriteFile("Sample.cs", content);

        var scanner = new SolutionScanner(BuiltInRules.All);

        var syncResult = scanner.Scan(_temp.Path);
        var asyncResult = await scanner.ScanAsync(_temp.Path);

        foreach (var result in new[] { syncResult, asyncResult })
        {
            if (expectFinding)
            {
                Assert.Contains(result.Findings, f => f.Rule == "SS001" && f.LineNumber == keyLine);
                Assert.All(result.Findings, f => Assert.Equal(keyLine, f.LineNumber));
            }
            else
            {
                Assert.Empty(result.Findings);
            }
        }
    }
}
