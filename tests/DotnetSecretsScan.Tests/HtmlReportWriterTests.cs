using System.IO;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class HtmlReportWriterTests
{
    private const string Secret = "AKIAEXAMPLEKEY123456";

    [Fact]
    public void Write_FilePathWithScriptTagAndQuote_IsHtmlEncodedInElementText()
    {
        var html = Render(Finding("<script>alert(1)</script>\"x.cs", "SS001", "High", Secret));

        Assert.Contains("<td>&lt;script&gt;alert(1)&lt;/script&gt;&quot;x.cs</td>", html);
        Assert.Equal(1, CountOccurrences(html, "<script>"));
    }

    [Fact]
    public void Write_RuleWithScriptTagAndQuote_IsHtmlEncodedInElementText()
    {
        var html = Render(Finding("a.cs", "SS\"<script>alert(1)</script>", "High", Secret));

        Assert.Contains("<td>SS&quot;&lt;script&gt;alert(1)&lt;/script&gt;</td>", html);
        Assert.Equal(1, CountOccurrences(html, "<script>"));
    }

    [Fact]
    public void Write_SeverityWithAttributeBreakout_DoesNotEscapeDataSeverityAttribute()
    {
        // data-severity holds the fixed CSS class derived from the severity, never the raw severity text.
        var html = Render(Finding("a.cs", "SS001", "High\" onmouseover=\"alert(1)", Secret));

        Assert.Contains("data-severity=\"severity-medium\"", html);
        Assert.DoesNotContain("\" onmouseover=\"", html);
        Assert.Contains("High&quot; onmouseover=&quot;alert(1)", html);
        Assert.Equal(1, CountOccurrences(html, "<script>"));
    }

    [Fact]
    public void Write_SecretLongerThanFour_IsMaskedAndNotPresentUnredacted()
    {
        var html = Render(Finding("a.cs", "SS001", "High", Secret));

        Assert.Contains("<td>AKIA****************</td>", html);
        Assert.DoesNotContain(Secret, html);
        Assert.DoesNotContain(Secret.Substring(4), html);
    }

    [Fact]
    public void Write_SecretContainingMarkup_IsMaskedAndEncoded()
    {
        var secret = "<script>alert(1)</script>";
        var html = Render(Finding("a.cs", "SS001", "High", secret));

        Assert.Contains("<td>&lt;scr" + new string('*', secret.Length - 4) + "</td>", html);
        Assert.DoesNotContain(secret, html);
        Assert.DoesNotContain("alert(1)", html);
        Assert.Equal(1, CountOccurrences(html, "<script>"));
    }

    [Fact]
    public void Write_SecretOfFourOrFewerCharacters_IsShownAsIs()
    {
        // MaskSecret leaves values of four characters or fewer unmasked; this test pins that behaviour.
        var html = Render(Finding("a.cs", "SS001", "High", "abcd"));

        Assert.Contains("<td>abcd</td>", html);
    }

    private static SecretFinding Finding(string file, string rule, string severity, string secret) => new()
    {
        FilePath = file,
        LineNumber = 1,
        Rule = rule,
        Secret = secret,
        Severity = severity,
    };

    private static string Render(params SecretFinding[] findings)
    {
        var result = new ScanResult { Findings = findings };
        using var writer = new StringWriter();
        new HtmlReportWriter().Write(result, writer);
        return writer.ToString();
    }

    private static int CountOccurrences(string text, string value)
    {
        var count = 0;
        var index = 0;
        while ((index = text.IndexOf(value, index, System.StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += value.Length;
        }

        return count;
    }
}
