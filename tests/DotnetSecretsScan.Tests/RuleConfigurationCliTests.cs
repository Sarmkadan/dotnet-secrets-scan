using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace DotnetSecretsScan.Tests;

// Redirects the process-wide Console.Out and Console.Error, so these tests must not run in parallel with each other.
[Collection("ProcessConsole")]
public class RuleConfigurationCliTests : System.IDisposable
{
    // Matches SS001 (AWS access key id) and nothing else in the shipped rules.
    private const string PlantedAwsKey = "AKIAIOSFODNN7EXAMPLE";

    private readonly TempDirectory _temp = new();
    private readonly TextWriter _originalOut = System.Console.Out;
    private readonly TextWriter _originalError = System.Console.Error;

    public void Dispose()
    {
        System.Console.SetOut(_originalOut);
        System.Console.SetError(_originalError);
        _temp.Dispose();
    }

    [Fact]
    public async Task Main_ConfigWithInvalidRegex_ReturnsScanErrorAndNamesTheRule()
    {
        var scanRoot = _temp.WriteFile("src/Settings.cs", "var x = 1;");
        var configPath = _temp.WriteFile("rules.json", """
            {
              "customRules": [
                { "id": "SS100", "name": "Broken", "pattern": "([a-z", "description": "", "severity": "High" }
              ]
            }
            """);
        var stderr = new StringWriter();
        System.Console.SetError(stderr);
        System.Console.SetOut(new StringWriter());

        var exitCode = await Program.Main(new[] { Path.GetDirectoryName(scanRoot)!, "--config", configPath });

        Assert.Equal(ExitCodes.ScanError, exitCode);
        var output = stderr.ToString();
        Assert.Contains("invalid rule configuration", output);
        Assert.Contains("Custom rule 'SS100'", output);
        Assert.Contains("not a valid regular expression", output);
    }

    [Fact]
    public async Task Main_DisabledRuleInConfig_ProducesNoFindingsForThatRule()
    {
        _temp.WriteFile("src/Keys.cs", $"var key = \"{PlantedAwsKey}\";");
        var scanRoot = Path.Combine(_temp.Path, "src");

        var withRule = await RunScanCapturingStdout(new[] { scanRoot, "-v" });
        Assert.Equal(ExitCodes.Findings, withRule.ExitCode);
        Assert.Contains("SS001", withRule.Stdout);

        var configPath = _temp.WriteFile("rules.json", """{ "disabledRuleIds": [ "SS001" ] }""");
        var withoutRule = await RunScanCapturingStdout(new[] { scanRoot, "-v", "--config", configPath });

        Assert.DoesNotContain("SS001", withoutRule.Stdout);
    }

    [Fact]
    public async Task Main_CustomRuleInConfig_FindsPlantedToken()
    {
        _temp.WriteFile("src/Client.cs", "var token = \"contoso_0123456789abcdefghijklmnopqrstuv\";");
        var configPath = _temp.WriteFile("rules.json", """
            {
              "customRules": [
                {
                  "id": "SS100",
                  "name": "Contoso service token",
                  "pattern": "contoso_[a-z0-9]{32}",
                  "description": "Contoso internal service token",
                  "severity": "High"
                }
              ]
            }
            """);

        var result = await RunScanCapturingStdout(new[] { Path.Combine(_temp.Path, "src"), "-v", "--config", configPath });

        Assert.Equal(ExitCodes.Findings, result.ExitCode);
        Assert.Contains("SS100", result.Stdout);
    }

    private static async Task<(int ExitCode, string Stdout)> RunScanCapturingStdout(string[] args)
    {
        var stdout = new StringWriter();
        var originalOut = System.Console.Out;
        var originalError = System.Console.Error;
        try
        {
            System.Console.SetOut(stdout);
            System.Console.SetError(new StringWriter());
            var exitCode = await Program.Main(args);
            return (exitCode, stdout.ToString());
        }
        finally
        {
            System.Console.SetOut(originalOut);
            System.Console.SetError(originalError);
        }
    }
}
