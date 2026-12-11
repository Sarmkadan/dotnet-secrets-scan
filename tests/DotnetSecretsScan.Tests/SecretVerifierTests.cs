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

public class SecretVerifierTests : IDisposable
{
    private const string AwsKeyId = "AKIAIOSFODNN7EXAMPLE";
    private const string GitHubToken = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    private const string SlackToken = "xoxb-000000000000-000000000000-fakeTestToken";

    private readonly List<IDisposable> _disposables = new();

    public void Dispose()
    {
        foreach (var disposable in _disposables)
        {
            disposable.Dispose();
        }
    }

    [Theory]
    [InlineData("SS001", "aws")]
    [InlineData("SS002", "aws")]
    [InlineData("SS006", "github")]
    [InlineData("SS007", "github")]
    [InlineData("SS019", "github")]
    [InlineData("SS008", "slack")]
    [InlineData("SS003", null)]
    [InlineData("SS018", null)]
    [InlineData("JWT001", null)]
    public void ResolveProvider_MapsRuleToProvider(string ruleId, string? expectedProvider)
    {
        Assert.Equal(expectedProvider, SecretVerifier.ResolveProvider(ruleId));
    }

    [Fact]
    public async Task VerifyAsync_UnverifiableRule_ReturnsUnknownWithoutSendingRequest()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.OK));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS003", "some-value-here-1234567890"));

        Assert.Equal(VerificationStatus.Unknown, status);
        Assert.Equal(0, handler.CallCount);
    }

    [Theory]
    [InlineData("InvalidClientTokenId", VerificationStatus.Inactive)]
    [InlineData("<Code>SignatureDoesNotMatch</Code>", VerificationStatus.Active)]
    [InlineData("<Code>AccessDenied</Code>", VerificationStatus.Unknown)]
    [InlineData("", VerificationStatus.Unknown)]
    public async Task VerifyAsync_AwsBody_MapsErrorCodeToStatus(string body, VerificationStatus expected)
    {
        var handler = new StubHandler(_ => Text(HttpStatusCode.Forbidden, body));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS001", AwsKeyId));

        Assert.Equal(expected, status);
        Assert.Equal("sts.amazonaws.com", handler.LastRequest?.RequestUri?.Host);
    }

    [Fact]
    public async Task VerifyAsync_GitHubOk_ReturnsActive()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.OK));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS006", GitHubToken));

        Assert.Equal(VerificationStatus.Active, status);
        Assert.Equal("api.github.com", handler.LastRequest?.RequestUri?.Host);
    }

    [Fact]
    public async Task VerifyAsync_GitHubUnauthorized_ReturnsInactive()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.Unauthorized));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS006", GitHubToken));

        Assert.Equal(VerificationStatus.Inactive, status);
    }

    [Fact]
    public async Task VerifyAsync_SlackOkTrue_ReturnsActive()
    {
        var handler = new StubHandler(_ => Text(HttpStatusCode.OK, "{\"ok\":true}"));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS008", SlackToken));

        Assert.Equal(VerificationStatus.Active, status);
        Assert.Equal("slack.com", handler.LastRequest?.RequestUri?.Host);
    }

    [Fact]
    public async Task VerifyAsync_SlackInvalidAuth_ReturnsInactive()
    {
        var handler = new StubHandler(_ => Text(HttpStatusCode.OK, "{\"ok\":false,\"error\":\"invalid_auth\"}"));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS008", SlackToken));

        Assert.Equal(VerificationStatus.Inactive, status);
    }

    [Fact]
    public async Task VerifyAsync_ServerErrorAlwaysFails_RetriesMaxRetriesTimesThenUnknown()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.InternalServerError));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS006", GitHubToken));

        Assert.Equal(VerificationStatus.Unknown, status);
        // One initial attempt plus MaxRetries retries.
        Assert.Equal(SecretVerifier.MaxRetries + 1, handler.CallCount);
    }

    [Fact]
    public async Task CircuitBreaker_OpensAfterThresholdFailures_SkipsProviderButNotOthers()
    {
        var handler = new StubHandler(request => request.RequestUri?.Host == "slack.com"
            ? Text(HttpStatusCode.OK, "{\"ok\":true}")
            : Status(HttpStatusCode.InternalServerError));
        var verifier = Create(handler);

        for (var i = 0; i < SecretVerifier.CircuitBreakerThreshold; i++)
        {
            Assert.Equal(VerificationStatus.Unknown, await verifier.VerifyAsync(Finding("SS006", GitHubToken)));
        }

        Assert.True(verifier.IsCircuitOpen("github"));
        Assert.False(verifier.IsCircuitOpen("slack"));

        var callsBeforeShortCircuit = handler.CallCount;
        Assert.Equal(VerificationStatus.Unknown, await verifier.VerifyAsync(Finding("SS006", GitHubToken)));
        Assert.Equal(callsBeforeShortCircuit, handler.CallCount);

        Assert.Equal(VerificationStatus.Active, await verifier.VerifyAsync(Finding("SS008", SlackToken)));
        Assert.Equal(callsBeforeShortCircuit + 1, handler.CallCount);
    }

    [Fact]
    public async Task CircuitBreaker_ConcurrentFailures_OpenCircuitAtThreshold()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.InternalServerError));
        var verifier = Create(handler);

        // Distinct tokens so no call is short-circuited before it reaches the provider.
        var verifications = Enumerable.Range(0, SecretVerifier.CircuitBreakerThreshold)
            .Select(i => verifier.VerifyAsync(Finding("SS006", $"{GitHubToken}{i}")));

        var statuses = await Task.WhenAll(verifications);

        Assert.All(statuses, status => Assert.Equal(VerificationStatus.Unknown, status));
        Assert.True(verifier.IsCircuitOpen("github"));

        var callsBefore = handler.CallCount;
        Assert.Equal(VerificationStatus.Unknown, await verifier.VerifyAsync(Finding("SS006", GitHubToken)));
        Assert.Equal(callsBefore, handler.CallCount);
    }

    [Fact]
    public async Task CircuitBreaker_ConclusiveUnauthorized_DoesNotTripBreaker()
    {
        var handler = new StubHandler(_ => Status(HttpStatusCode.Unauthorized));
        var verifier = Create(handler);

        for (var i = 0; i <= SecretVerifier.CircuitBreakerThreshold; i++)
        {
            Assert.Equal(VerificationStatus.Inactive, await verifier.VerifyAsync(Finding("SS006", GitHubToken)));
        }

        Assert.False(verifier.IsCircuitOpen("github"));

        var callsBefore = handler.CallCount;
        Assert.Equal(VerificationStatus.Inactive, await verifier.VerifyAsync(Finding("SS006", GitHubToken)));
        Assert.Equal(callsBefore + 1, handler.CallCount);
    }

    [Fact]
    public async Task VerifyAsync_HttpRequestException_ReturnsUnknownWithoutPropagating()
    {
        var handler = new StubHandler(_ => throw new HttpRequestException("connection refused"));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS001", AwsKeyId));

        Assert.Equal(VerificationStatus.Unknown, status);
        Assert.Equal(SecretVerifier.MaxRetries + 1, handler.CallCount);
    }

    [Fact]
    public async Task VerifyAsync_TaskCanceledException_ReturnsUnknownWithoutPropagating()
    {
        var handler = new StubHandler(_ => throw new TaskCanceledException("request timed out"));
        var verifier = Create(handler);

        var status = await verifier.VerifyAsync(Finding("SS008", SlackToken));

        Assert.Equal(VerificationStatus.Unknown, status);
        Assert.Equal(SecretVerifier.MaxRetries + 1, handler.CallCount);
    }

    private SecretVerifier Create(StubHandler handler)
    {
        var httpClient = new HttpClient(handler);
        _disposables.Add(httpClient);

        var verifier = new SecretVerifier(httpClient);
        _disposables.Add(verifier);
        return verifier;
    }

    private static SecretFinding Finding(string rule, string secret) => new()
    {
        FilePath = "appsettings.json",
        LineNumber = 1,
        Rule = rule,
        Secret = secret,
        Severity = "High"
    };

    private static HttpResponseMessage Status(HttpStatusCode statusCode) => new(statusCode);

    private static HttpResponseMessage Text(HttpStatusCode statusCode, string body) => new(statusCode)
    {
        Content = new StringContent(body, Encoding.UTF8, "text/plain")
    };

    /// <summary>
    /// Test double that counts requests and answers them through a delegate. Exceptions thrown by
    /// the delegate surface to the caller exactly as a transport failure would.
    /// </summary>
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        private int _callCount;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount => Volatile.Read(ref _callCount);

        public HttpRequestMessage? LastRequest { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _callCount);
            LastRequest = request;
            return Task.FromResult(_respond(request));
        }
    }
}
