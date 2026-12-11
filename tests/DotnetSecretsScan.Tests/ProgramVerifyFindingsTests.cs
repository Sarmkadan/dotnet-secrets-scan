using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DotnetSecretsScan.Verification;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class ProgramVerifyFindingsTests : IDisposable
{
    private const string GitHubToken = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";

    private readonly HttpClient _httpClient;
    private readonly SecretVerifier _verifier;
    private readonly CountingHandler _handler;

    public ProgramVerifyFindingsTests()
    {
        _handler = new CountingHandler();
        _httpClient = new HttpClient(_handler);
        _verifier = new SecretVerifier(_httpClient);
    }

    public void Dispose()
    {
        _verifier.Dispose();
        _httpClient.Dispose();
    }

    [Fact]
    public async Task VerifyFindingsAsync_SameTokenInManyFiles_SendsOneRequestAndSharesStatus()
    {
        var findings = Enumerable.Range(1, 5)
            .Select(i => Finding($"src/file{i}.cs", "SS006", GitHubToken))
            .ToList();

        await Program.VerifyFindingsAsync(findings, _verifier, concurrency: 4, CancellationToken.None);

        Assert.Equal(1, _handler.CallCount);
        Assert.All(findings, finding => Assert.Equal("Active", finding.Verified));
    }

    [Fact]
    public async Task VerifyFindingsAsync_SameSecretUnderDifferentGitHubRules_SendsOneRequest()
    {
        var findings = new List<SecretFinding>
        {
            Finding("a.cs", "SS006", GitHubToken),
            Finding("b.cs", "SS019", GitHubToken)
        };

        await Program.VerifyFindingsAsync(findings, _verifier, concurrency: 4, CancellationToken.None);

        Assert.Equal(1, _handler.CallCount);
        Assert.All(findings, finding => Assert.Equal("Active", finding.Verified));
    }

    [Fact]
    public async Task VerifyFindingsAsync_DistinctSecrets_SendOneRequestEach()
    {
        var findings = new List<SecretFinding>
        {
            Finding("a.cs", "SS006", GitHubToken),
            Finding("b.cs", "SS006", GitHubToken + "x"),
            Finding("c.cs", "SS006", GitHubToken),
            Finding("d.cs", "SS006", GitHubToken + "y")
        };

        await Program.VerifyFindingsAsync(findings, _verifier, concurrency: 4, CancellationToken.None);

        Assert.Equal(3, _handler.CallCount);
    }

    [Fact]
    public async Task VerifyFindingsAsync_UnverifiableRule_IsLeftUnstampedAndNotSent()
    {
        var finding = Finding("a.cs", "SS003", "some-value-here-1234567890");

        await Program.VerifyFindingsAsync(new[] { finding }, _verifier, concurrency: 4, CancellationToken.None);

        Assert.Equal(0, _handler.CallCount);
        Assert.Null(finding.Verified);
    }

    private static SecretFinding Finding(string filePath, string rule, string secret) => new()
    {
        FilePath = filePath,
        LineNumber = 1,
        Rule = rule,
        Secret = secret,
        Severity = "High"
    };

    /// <summary>
    /// Counts requests and answers every one with 200 OK, which the GitHub verifier maps to Active.
    /// </summary>
    private sealed class CountingHandler : HttpMessageHandler
    {
        private int _callCount;

        public int CallCount => Volatile.Read(ref _callCount);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
