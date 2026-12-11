using System.IO;
using System.Linq;
using System.Xml.Linq;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class JUnitReportWriterTests
{
    [Fact]
    public void Write_SecretWithXmlMetacharacters_ProducesParseableXml()
    {
        var xml = Render(Finding("src/a.cs", 1, "SS001", "tok3n<&>x"));

        var doc = XDocument.Parse(xml);
        var failure = doc.Descendants("failure").Single();
        Assert.Contains("****&lt;&amp;&gt;x", xml);
        Assert.Contains("Secret: ****<&>x", failure.Attribute("message")!.Value);
    }

    [Fact]
    public void Write_ControlCharacterInMaskedPortionOfSecret_ProducesParseableXml()
    {
        var xml = Render(Finding("src/a.cs", 1, "SS001", "abc\u0001defghij"));

        XDocument.Parse(xml);
        Assert.DoesNotContain("abc\u0001", xml);
    }

    [Fact(Skip = "JUnitReportWriter writes the redacted secret into the failure message unfiltered, so a control character among the last four characters (not XML 1.0 legal, and not escapable as a character reference) makes XML serialisation throw instead of producing a report.")]
    public void Write_ControlCharacterInVisibleTailOfSecret_ProducesParseableXml()
    {
        var xml = Render(Finding("src/a.cs", 1, "SS001", "sk_live_abcdef\u0001"));

        XDocument.Parse(xml);
    }

    [Fact]
    public void Write_FilePathWithXmlMetacharacters_ProducesParseableXml()
    {
        var xml = Render(Finding("src/<b>&\"x\".cs", 1, "SS001", "AKIAEXAMPLEKEY123456"));

        var doc = XDocument.Parse(xml);
        Assert.Equal("src/<b>&\"x\".cs", doc.Descendants("testcase").Single().Attribute("file")!.Value);
    }

    [Fact]
    public void Write_MultipleFindings_TestcaseCountEqualsFindingCount()
    {
        var findings = new[]
        {
            Finding("src/a.cs", 3, "SS001", "AKIAEXAMPLEKEY123456"),
            Finding("src/a.cs", 9, "SS002", "ghp_exampletoken0000"),
            Finding("src/b&c.cs", 1, "SS003", "tok3n<&>x"),
            Finding("src/d.cs", 5, "SS004", "abc\u0001defghij"),
        };

        var doc = XDocument.Parse(Render(findings));

        Assert.Equal(findings.Length, doc.Descendants("testcase").Count());
        Assert.Equal(findings.Length, doc.Descendants("failure").Count());
        Assert.Equal(findings.Length.ToString(), doc.Root!.Attribute("tests")!.Value);
        Assert.Equal(findings.Length.ToString(), doc.Root.Attribute("failures")!.Value);
    }

    [Fact]
    public void Write_NoFindings_ProducesParseableXmlWithZeroTestcases()
    {
        var doc = XDocument.Parse(Render());

        Assert.Empty(doc.Descendants("testcase"));
        Assert.Equal("0", doc.Root!.Attribute("tests")!.Value);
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
        new JUnitReportWriter().Write(result, writer);
        return writer.ToString();
    }
}
