using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Xunit;

namespace DotnetSecretsScan.Tests;

// Redirects the process-wide Console.In, so these tests must not run in parallel with each other.
[Collection("ProcessConsole")]
public class StdinLineNumberTests : System.IDisposable
{
    // Fabricated key: "AKIA" followed by 16 uppercase alphanumerics, matches SS001.
    private const string AwsKeyLine = "var key = \"AKIAQ7W3E9R2T5Y8U1I6\";";
    private const string FillerLine = "int value = 0;";

    private readonly TextReader _originalIn = System.Console.In;

    public void Dispose() => System.Console.SetIn(_originalIn);

    [Theory]
    [InlineData("\n", 1, false)]
    [InlineData("\r\n", 1, false)]
    [InlineData("\r", 1, false)]
    [InlineData("\n", 50, false)]
    [InlineData("\r\n", 50, false)]
    [InlineData("\r", 50, false)]
    [InlineData("\n", 10, true)]
    [InlineData("\r\n", 10, true)]
    [InlineData("\r", 10, true)]
    public async Task Scan_Stdin_ReportsExactLineNumber(string eol, int secretLine, bool afterEmptyLine)
    {
        var content = BuildContent(eol, secretLine, afterEmptyLine);
        var scanner = new SolutionScanner(BuiltInRules.All);

        System.Console.SetIn(new StringReader(content));
        var syncResult = scanner.Scan("-");

        System.Console.SetIn(new StringReader(content));
        var asyncResult = await scanner.ScanAsync("-");

        foreach (var result in new[] { syncResult, asyncResult })
        {
            var finding = Assert.Single(result.Findings, f => f.Rule == "SS001");
            Assert.Equal(secretLine, finding.LineNumber);
        }
    }

    /// <summary>
    /// Builds content with filler lines and one secret line. When <paramref name="afterEmptyLine"/> is
    /// true, the line before the secret is empty, so the secret directly follows a blank line.
    /// </summary>
    private static string BuildContent(string eol, int secretLine, bool afterEmptyLine)
    {
        var lines = Enumerable.Range(1, secretLine + 2)
            .Select(n => n == secretLine ? AwsKeyLine : FillerLine)
            .ToArray();

        if (afterEmptyLine)
        {
            lines[secretLine - 2] = string.Empty;
        }

        var builder = new StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line).Append(eol);
        }

        return builder.ToString();
    }
}
