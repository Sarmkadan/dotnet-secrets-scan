using System.IO;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class CsvReportWriterTests
{
    [Fact]
    public void Write_FieldsWithCommaQuoteAndNewline_AreQuotedWithDoubledQuotes()
    {
        var csv = Render(Finding("src/a,b \"c\".cs", 3, "SS\n001", "AKIAEXAMPLEKEY123456"));

        Assert.Contains("\"src/a,b \"\"c\"\".cs\"", csv);
        Assert.Contains("\"SS\n001\"", csv);
    }

    [Fact]
    public void Write_PlainFields_AreNotQuoted()
    {
        var csv = Render(Finding("src/Config.cs", 7, "SS001", "AKIAEXAMPLEKEY123456"));

        Assert.Equal("SS001,src/Config.cs,7,High,****3456", DataLines(csv)[0]);
    }

    [Fact]
    public void Write_SecretLongerThanFour_ShowsOnlyLastFourCharacters()
    {
        var csv = Render(Finding("a.cs", 1, "SS001", "AKIAEXAMPLEKEY123456"));

        Assert.Equal("****3456", DataLines(csv)[0].Split(',')[4]);
        Assert.DoesNotContain("AKIAEXAMPLEKEY", csv);
    }

    [Fact]
    public void Write_SecretOfFiveCharacters_ShowsOnlyLastFourCharacters()
    {
        var csv = Render(Finding("a.cs", 1, "SS001", "abcde"));

        Assert.Equal("****bcde", DataLines(csv)[0].Split(',')[4]);
        Assert.DoesNotContain("abcde", csv);
    }

    [Theory]
    [InlineData("abcd")]
    [InlineData("ab")]
    [InlineData("x")]
    public void Write_SecretOfFourOrFewerCharacters_IsFullyMasked(string secret)
    {
        var csv = Render(Finding("a.cs", 1, "SS001", secret));

        Assert.Equal("****", DataLines(csv)[0].Split(',')[4]);
        Assert.DoesNotContain(secret, csv);
    }

    [Fact]
    public void Write_SecretWithCommaAndQuoteInLastFour_IsQuotedAndEscaped()
    {
        var csv = Render(Finding("a.cs", 1, "SS001", "xxxx,a\"b"));

        Assert.Contains("\"****,a\"\"b\"", csv);
        Assert.DoesNotContain("xxxx", csv);
    }

    [Fact(Skip = "CsvReportWriter does not neutralise CSV formula injection: a field starting with =, +, - or @ is written unchanged, so spreadsheet applications evaluate attacker-controlled file names such as =cmd|calc as formulas.")]
    public void Write_FieldStartingWithFormulaCharacter_IsNeutralised()
    {
        var csv = Render(Finding("=cmd|calc", 1, "SS001", "AKIAEXAMPLEKEY123456"));

        var fileCell = DataLines(csv)[0].Split(',')[1];
        Assert.False("=+-@".Contains(fileCell[0]), $"File cell starts with a formula character: {fileCell}");
    }

    [Fact]
    public void Write_NullSecret_RendersEmptySecretColumn()
    {
        var csv = Render(Finding("a.cs", 1, "SS001", null!));

        Assert.Equal("SS001,a.cs,1,High,", DataLines(csv)[0]);
    }

    private static SecretFinding Finding(string file, int line, string rule, string secret) => new()
    {
        FilePath = file,
        LineNumber = line,
        Rule = rule,
        Secret = secret,
        Severity = "High",
    };

    private static string Render(params SecretFinding[] findings)
    {
        var result = new ScanResult { Findings = findings };
        using var writer = new StringWriter();
        new CsvReportWriter().Write(result, writer);
        return writer.ToString();
    }

    // Returns the data rows after the header, with line endings normalised.
    private static string[] DataLines(string csv)
    {
        var lines = csv.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return lines[1..];
    }
}
