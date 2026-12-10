using System.Collections.Generic;
using System.IO;
using System.Linq;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class IgnoreCommentParserTests
{
    private const string SecretLine = "var key = \"AKIAQ7W3E9R2T5Y8U1I6\";";

    [Theory]
    [InlineData("// secrets-scan:ignore")]
    [InlineData("# secrets-scan:ignore")]
    [InlineData("<!-- secrets-scan:ignore -->")]
    public void IsLineIgnored_SupportedCommentStyles_ReturnsTrue(string comment)
    {
        Assert.True(IgnoreCommentParser.IsLineIgnored(comment));
        Assert.True(IgnoreCommentParser.IsLineIgnored(new[] { comment, SecretLine }, 2));
    }

    [Fact]
    public void IsLineIgnored_IgnoreNextLineOnPreviousLine_ReturnsTrue()
    {
        var lines = new[] { "// secrets-scan:ignore-next-line", SecretLine };

        Assert.True(IgnoreCommentParser.IsLineIgnored(lines, 2));
    }

    [Fact]
    public void IsLineIgnored_HtmlCommentWithoutClosingMarker_ReturnsFalse()
    {
        var lines = new[] { "<!-- secrets-scan:ignore", SecretLine };

        Assert.False(IgnoreCommentParser.IsLineIgnored("<!-- secrets-scan:ignore"));
        Assert.False(IgnoreCommentParser.IsLineIgnored(lines, 2));
    }

    [Fact]
    public void IsLineIgnored_IgnoreCommentTwoLinesAbove_ReturnsFalse()
    {
        var lines = new[] { "// secrets-scan:ignore", "", SecretLine };

        Assert.False(IgnoreCommentParser.IsLineIgnored(lines, 3));
    }

    [Fact]
    public void IsLineIgnored_BlankPreviousLine_DoesNotThrowAndReturnsFalse()
    {
        var lines = new[] { "", SecretLine };

        Assert.False(IgnoreCommentParser.IsLineIgnored(lines, 2));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void IsLineIgnored_EmptyOrWhitespaceCurrentLine_ReturnsFalse(string line)
    {
        Assert.False(IgnoreCommentParser.IsLineIgnored(line));
        Assert.False(IgnoreCommentParser.IsLineIgnored(new[] { "x", line }, 2));
        Assert.False(IgnoreCommentParser.IsJsonLineIgnored(line));
        Assert.False(IgnoreCommentParser.IsYamlLineIgnored(line));
    }

    [Fact]
    public void IsLineIgnored_NullLine_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => IgnoreCommentParser.IsLineIgnored((string)null!));
    }

    [Fact]
    public void Filter_SecretAfterBlankLine_KeepsFinding()
    {
        var finding = CreateFinding("a.cs", 2, "SS001");
        var findings = new List<SecretFinding> { finding };

        var result = IgnoreCommentParser.Filter(findings, _ => new[] { "", SecretLine });

        Assert.Equal(new[] { finding }, result);
    }

    [Fact]
    public void Filter_ReaderIOException_KeepsFinding()
    {
        var finding = CreateFinding("a.cs", 1, "SS001");
        var findings = new List<SecretFinding> { finding };

        var result = IgnoreCommentParser.Filter(findings, _ => throw new IOException("locked"));

        Assert.Equal(new[] { finding }, result);
    }

    [Fact]
    public void Filter_ReaderNonIOException_Propagates()
    {
        var findings = new List<SecretFinding> { CreateFinding("a.cs", 1, "SS001") };

        Assert.Throws<InvalidOperationException>(() =>
            IgnoreCommentParser.Filter(findings, _ => throw new InvalidOperationException("bug")));
    }

    [Fact]
    public void FilterByRuleId_FindingsFromOtherRules_AreKept()
    {
        var files = new Dictionary<string, string[]>
        {
            ["a.cs"] = new[] { "// secrets-scan:ignore", SecretLine },
            ["b.cs"] = new[] { "", SecretLine },
        };
        var ignoredRule = CreateFinding("a.cs", 2, "SS001");
        var otherRuleSameLine = CreateFinding("a.cs", 2, "SS002");
        var notIgnored = CreateFinding("b.cs", 2, "SS001");

        var result = IgnoreCommentParser.FilterByRuleId(
            new List<SecretFinding> { ignoredRule, otherRuleSameLine, notIgnored },
            path => files[path],
            "SS001");

        Assert.Equal(new[] { otherRuleSameLine, notIgnored }, result);
    }

    private static SecretFinding CreateFinding(string filePath, int lineNumber, string rule) => new()
    {
        FilePath = filePath,
        LineNumber = lineNumber,
        Rule = rule,
        Secret = "AKIAQ7W3E9R2T5Y8U1I6",
        Severity = "High",
    };
}
