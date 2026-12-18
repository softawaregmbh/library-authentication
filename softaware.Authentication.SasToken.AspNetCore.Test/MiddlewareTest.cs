using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using softaware.Authentication.SasToken.AspNetCore.Test;
using softaware.Authentication.SasToken.Generators;
using softaware.Authentication.SasToken.KeyProvider;
using softaware.Authentication.SasToken.Models;
using softaware.Authentication.SasToken.Validators;

namespace softaware.Authentication.Basic.AspNetCore.Test
{
    public class MiddlewareTest
    {
        private TestWebApplicationFactory webAppFactory;
        private HttpClient httpClient;
        private SasTokenUrlGenerator urlGenerator;

        public MiddlewareTest()
        {
            var keyProvider = new MemoryKeyProvider("key");
            this.webAppFactory = new TestWebApplicationFactory(keyProvider, claimsQueryParameters: []);

            this.urlGenerator = this.webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            this.httpClient = this.webAppFactory.CreateDefaultClient();
        }

        [Fact]
        public async Task Request_Authorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                QueryParameterHandlingType.DenyAdditionalQueryParameters,
                CancellationToken.None);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.NoContent);
        }

        [Fact]
        public async Task Request_EndDateReached_NotAuthorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow.AddMinutes(-10),
                DateTime.UtcNow.AddMinutes(-5),
                QueryParameterHandlingType.DenyAdditionalQueryParameters,
                CancellationToken.None);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.Unauthorized);
        }

        [Fact]
        public async Task Request_InvalidSignature_NotAuthorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                QueryParameterHandlingType.DenyAdditionalQueryParameters,
                CancellationToken.None);

            var queryDict = QueryHelpers.ParseQuery(new Uri("https://" + relativeUrl).Query);
            queryDict["sig"] = queryDict["sig"] + "invalid";

            relativeUrl = QueryHelpers.AddQueryString("api/test", queryDict);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.Unauthorized);
        }

        [Fact]
        public async Task Request_AdditionalParameterInSignature_NotProvidedInUrl_NotAuthorized()
        {
            var relativeUrl = "api/test" +
                await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test",
                    new Dictionary<string, StringValues> { ["parameter"] = new StringValues("1") },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.DenyAdditionalQueryParameters,
                    appendQueryParameters: false,
                    CancellationToken.None);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.Unauthorized);
        }

        [Fact]
        public async Task Request_AdditionalParameterInSignature_AutomaticallyAppended_Authorized()
        {
            var relativeUrl = "api/test" +
                await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test",
                    new Dictionary<string, StringValues> { ["parameter"] = new StringValues("1") },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.DenyAdditionalQueryParameters,
                    appendQueryParameters: true,
                    CancellationToken.None);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.OK);
        }

        [Fact]
        public async Task Request_AdditionalParameterInSignature_WithUrlEncodingOfAdditionalParameters_Authorized()
        {
            var relativeUrl = "api/test" +
                await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test",
                    new Dictionary<string, StringValues> { ["parameter"] = new StringValues("1 & 1") },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.DenyAdditionalQueryParameters,
                    appendQueryParameters: true,
                    CancellationToken.None);

            await this.TestRequestAsync(
                relativeUrl,
                HttpStatusCode.OK);

            // Make sure that provided query parameters are URL encoded.
            Assert.Contains("&parameter=1+%26+1", relativeUrl);
        }

        [Theory]
        [InlineData("1", "1", HttpStatusCode.OK)]
        [InlineData("1", "2", HttpStatusCode.Unauthorized)]
        [InlineData("2", "1", HttpStatusCode.Unauthorized)]
        public async Task Request_AdditionalParameterInUrl_ProvidedInSignature(string parameterValueInSignature, string parameterValueInUrl, HttpStatusCode expectedStatusCode)
        {
            var relativeUrl = "api/test" +
                await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test",
                    new Dictionary<string, StringValues> { ["parameter"] = new StringValues(parameterValueInSignature) },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.DenyAdditionalQueryParameters,
                    appendQueryParameters: false,
                    CancellationToken.None) +
                $"&parameter={parameterValueInUrl}";

            await this.TestRequestAsync(
                relativeUrl,
                expectedStatusCode);
        }

        [Theory]
        [InlineData(QueryParameterHandlingType.DenyAdditionalQueryParameters, HttpStatusCode.Unauthorized)]
        [InlineData(QueryParameterHandlingType.AllowAdditionalQueryParameters, HttpStatusCode.NoContent)]
        public async Task Request_AdditionalParameterInUrl_NotProvidedInSignature(QueryParameterHandlingType queryParameterHandlingType, HttpStatusCode expectedStatusCode)
        {
            var relativeUrl = "api/test" +
                await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test",
                    new Dictionary<string, StringValues> { ["parameter1"] = new StringValues("1") },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    queryParameterHandlingType,
                    appendQueryParameters: false,
                    CancellationToken.None) +
                "&parameter1=1&parameter2=2";

            await this.TestRequestAsync(
                relativeUrl,
                expectedStatusCode);
        }

        [Theory]
        [InlineData(ClaimTypes.NameIdentifier, "name", "value", "value")]
        [InlineData(null, null, null, "")]
        public async Task Request_NameIdentifierOption(
            string? claimType, string? nameIdentifierQueryParameterKey, string? nameIdentifierQueryParameterValue, string expectedNameClaimValue)
        {
            var claimsQueryParameters = new Dictionary<string, string>();

            if (claimType != null && nameIdentifierQueryParameterKey != null)
            {
                claimsQueryParameters.Add(claimType, nameIdentifierQueryParameterKey);
            }

            using var webAppFactory = new TestWebApplicationFactory(new MemoryKeyProvider("key"), claimsQueryParameters);
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var queryParameters = new Dictionary<string, StringValues>();
            if (nameIdentifierQueryParameterKey != null)
            {
                queryParameters.Add(nameIdentifierQueryParameterKey, nameIdentifierQueryParameterValue);
            }

            var relativeUrl = "api/test/name" +
                await urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test/name",
                    queryParameters,
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5));

            var response = await TestRequestAsync(
                httpClient,
                relativeUrl,
                expectedNameClaimValue != string.Empty ? HttpStatusCode.OK : HttpStatusCode.NoContent);

            var body = await response.Content.ReadAsStringAsync();
            Assert.Equal(expectedNameClaimValue, body);
        }

        // Regression tests for leads from a security audit (claims from unsigned parameters in Allow mode,
        // and an ambiguous string-to-sign in SAS token version 1).

        /// <summary>
        /// In Allow mode only the parameters listed in 'sp' are signed, but claims are read from the whole query string.
        /// Appending an unsigned claim parameter must not produce an identity chosen by the URL holder.
        /// </summary>
        [Fact]
        public async Task Request_AllowMode_UnsignedClaimParameter_NotAccepted()
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var relativeUrl = "api/test/name" +
                await urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test/name",
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.AllowAdditionalQueryParameters) +
                "&name=admin";

            var response = await httpClient.GetAsync(relativeUrl);
            var body = await response.Content.ReadAsStringAsync();

            Assert.NotEqual("admin", body);
        }

        /// <summary>
        /// Same as above, but the URL signs another parameter, so 'sp' is not empty.
        /// </summary>
        [Fact]
        public async Task Request_AllowMode_UnsignedClaimParameterNextToSignedParameter_NotAccepted()
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var relativeUrl = "api/test/name" +
                await urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test/name",
                    new Dictionary<string, StringValues> { ["other"] = "1" },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.AllowAdditionalQueryParameters,
                    appendQueryParameters: true) +
                "&name=admin";

            var response = await httpClient.GetAsync(relativeUrl);
            var body = await response.Content.ReadAsStringAsync();

            Assert.NotEqual("admin", body);
        }

        /// <summary>
        /// Keys and values are joined with '/' and '=' without escaping. If a signed value contains "/name=admin/...",
        /// the URL holder can split it into separate parameters and override the claim parameter.
        /// </summary>
        [Fact]
        public async Task Request_CanonicalizationCollision_ClaimNotForged()
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var signedQueryString = await urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test/name",
                new Dictionary<string, StringValues>
                {
                    ["file"] = "x/name=admin/file2=y",
                    ["name"] = "alice",
                },
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                QueryParameterHandlingType.DenyAdditionalQueryParameters,
                appendQueryParameters: false);

            // Signed string on the issuer side: ".../file=x/name=admin/file2=y/name=alice/n"
            var relativeUrl = "api/test/name" + signedQueryString +
                "&file=x&name=admin&file2=" + Uri.EscapeDataString("y/name=alice");

            var response = await httpClient.GetAsync(relativeUrl);
            var body = await response.Content.ReadAsStringAsync();

            Assert.NotEqual("admin", body);
        }

        /// <summary>
        /// The endpoint is not terminated in the string-to-sign, so a token for "/api/test?a=1&amp;b=2"
        /// must not also be valid for the path "/api/test/a=1" with only "?b=2".
        /// </summary>
        [Fact]
        public async Task Validator_PathParameterShift_Rejected()
        {
            var validator = this.webAppFactory.Services.GetRequiredService<SasTokenSignatureValidator>();

            var signedQueryString = await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                new Dictionary<string, StringValues>
                {
                    ["a"] = "1",
                    ["b"] = "2",
                },
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                QueryParameterHandlingType.DenyAdditionalQueryParameters,
                appendQueryParameters: false);

            var isValid = await validator.ValidateAsync(
                "/api/test/a=1",
                QueryHelpers.ParseQuery(signedQueryString + "&b=2"),
                CancellationToken.None);

            Assert.False(isValid);
        }

        [Fact]
        public async Task UrlGenerator_IssuesVersion2Tokens()
        {
            var queryString = await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5));

            Assert.StartsWith("?sv=2&", queryString);
        }

        /// <summary>
        /// Tokens issued by earlier library versions (sv=1) must keep working until they expire.
        /// </summary>
        [Theory]
        [InlineData(QueryParameterHandlingType.DenyAdditionalQueryParameters, "")]
        [InlineData(QueryParameterHandlingType.AllowAdditionalQueryParameters, "&extra=1")]
        public async Task Request_Version1Token_StillAuthorized(QueryParameterHandlingType queryParameterHandlingType, string appendix)
        {
            var relativeUrl = "api/test/name" + await this.GenerateVersion1QueryStringAsync(
                "/api/test/name",
                new Dictionary<string, StringValues> { ["name"] = "alice" },
                queryParameterHandlingType) + appendix;

            await this.TestRequestAsync(relativeUrl, HttpStatusCode.NoContent);
        }

        /// <summary>
        /// With a version 1 token in Allow mode, an appended unsigned claim parameter must still not be used as claim.
        /// </summary>
        [Fact]
        public async Task Request_Version1Token_AllowMode_UnsignedClaimParameter_NotAccepted()
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            using var httpClient = webAppFactory.CreateDefaultClient();

            var relativeUrl = "api/test/name" + await this.GenerateVersion1QueryStringAsync(
                "/api/test/name",
                new Dictionary<string, StringValues>(),
                QueryParameterHandlingType.AllowAdditionalQueryParameters) + "&name=admin";

            var response = await httpClient.GetAsync(relativeUrl);

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
        }

        /// <summary>
        /// Signed claim parameters still produce claims in Allow mode, also when unsigned parameters are appended.
        /// </summary>
        [Fact]
        public async Task Request_AllowMode_SignedClaimParameter_Accepted()
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var relativeUrl = "api/test/name" +
                await urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test/name",
                    new Dictionary<string, StringValues> { ["name"] = "alice" },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    QueryParameterHandlingType.AllowAdditionalQueryParameters) +
                "&extra=1";

            var response = await TestRequestAsync(httpClient, relativeUrl, HttpStatusCode.OK);
            Assert.Equal("alice", await response.Content.ReadAsStringAsync());
        }

        /// <summary>
        /// Values that contain the characters used by the signed format ('/', '=', ',', line feed) still validate.
        /// </summary>
        [Fact]
        public async Task Request_ParameterValuesWithSpecialCharacters_Authorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                new Dictionary<string, StringValues> { ["file"] = "a/b=c,d\ne", ["other"] = "ä &+%" },
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5));

            await this.TestRequestAsync(relativeUrl, HttpStatusCode.NoContent);
        }

        /// <summary>
        /// Invalid signature values must fail authentication (401) instead of throwing (500).
        /// </summary>
        [Theory]
        [InlineData("!!!notbase64!!!")]
        [InlineData("AAAA")]
        [InlineData("")]
        public async Task Request_MalformedSignature_NotAuthorized(string signature)
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5));

            var queryDict = QueryHelpers.ParseQuery(new Uri("https://localhost/" + relativeUrl).Query);
            queryDict["sig"] = signature;

            await this.TestRequestAsync(QueryHelpers.AddQueryString("api/test", queryDict), HttpStatusCode.Unauthorized);
        }

        /// <summary>
        /// The signature is compared as bytes in fixed time. A signature that differs only in its last byte must be rejected.
        /// </summary>
        [Fact]
        public async Task Request_SignatureDiffersInLastByte_NotAuthorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5));

            var queryDict = QueryHelpers.ParseQuery(new Uri("https://localhost/" + relativeUrl).Query);
            var signature = Convert.FromBase64String(queryDict["sig"].ToString());
            signature[^1] ^= 0x01;
            queryDict["sig"] = Convert.ToBase64String(signature);

            await this.TestRequestAsync(QueryHelpers.AddQueryString("api/test", queryDict), HttpStatusCode.Unauthorized);
        }

        /// <summary>
        /// Claim parameters are looked up without regard to case, like Request.Query, but still only among signed parameters.
        /// </summary>
        [Theory]
        [InlineData(QueryParameterHandlingType.DenyAdditionalQueryParameters)]
        [InlineData(QueryParameterHandlingType.AllowAdditionalQueryParameters)]
        public async Task Request_SignedClaimParameterWithDifferentCase_Accepted(QueryParameterHandlingType queryParameterHandlingType)
        {
            using var webAppFactory = new TestWebApplicationFactory(
                new MemoryKeyProvider("key"),
                new Dictionary<string, string> { [ClaimTypes.NameIdentifier] = "name" });
            var urlGenerator = webAppFactory.Services.GetRequiredService<SasTokenUrlGenerator>();
            using var httpClient = webAppFactory.CreateDefaultClient();

            var relativeUrl = "api/test/name" +
                await urlGenerator.GenerateSasTokenQueryStringAsync(
                    "/api/test/name",
                    new Dictionary<string, StringValues> { ["Name"] = "alice" },
                    DateTime.UtcNow,
                    DateTime.UtcNow.AddMinutes(5),
                    queryParameterHandlingType);

            var response = await TestRequestAsync(httpClient, relativeUrl, HttpStatusCode.OK);
            Assert.Equal("alice", await response.Content.ReadAsStringAsync());
        }

        /// <summary>
        /// Parameters with several values are written as separate occurrences, so the URL carries the values that were signed.
        /// </summary>
        [Theory]
        [InlineData(QueryParameterHandlingType.DenyAdditionalQueryParameters)]
        [InlineData(QueryParameterHandlingType.AllowAdditionalQueryParameters)]
        public async Task Request_MultiValueParameter_Authorized(QueryParameterHandlingType queryParameterHandlingType)
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                new Dictionary<string, StringValues> { ["tag"] = new StringValues(["a", "b,c"]) },
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                queryParameterHandlingType);

            Assert.Contains("&tag=a&tag=b%2cc", relativeUrl);
            await this.TestRequestAsync(relativeUrl, HttpStatusCode.NoContent);
        }

        /// <summary>
        /// In Allow mode, signed keys may contain ','; they are encoded separately in 'sp'.
        /// </summary>
        [Fact]
        public async Task Request_AllowMode_KeyWithComma_Authorized()
        {
            var relativeUrl = "api/test" + await this.urlGenerator.GenerateSasTokenQueryStringAsync(
                "/api/test",
                new Dictionary<string, StringValues> { ["a,b"] = "1", ["c"] = "2" },
                DateTime.UtcNow,
                DateTime.UtcNow.AddMinutes(5),
                QueryParameterHandlingType.AllowAdditionalQueryParameters);

            await this.TestRequestAsync(relativeUrl + "&extra=1", HttpStatusCode.NoContent);
        }

        /// <summary>
        /// Version 1 links in Allow mode could sign a SAS parameter (e.g. "sv" listed in "sp"). Their signature must still validate.
        /// </summary>
        [Fact]
        public async Task Request_Version1Token_AllowMode_SignedSasParameter_Authorized()
        {
            var signatureGenerator = this.webAppFactory.Services.GetRequiredService<SasTokenSignatureGenerator>();
            var startTime = DateTime.UtcNow.AddMinutes(-1);
            var endTime = DateTime.UtcNow.AddMinutes(5);
            var signature = await signatureGenerator.GenerateAsync(
                "/api/test",
                startTime,
                endTime,
                QueryParameterHandlingType.AllowAdditionalQueryParameters,
                new Dictionary<string, StringValues> { ["sv"] = "1" },
                SasTokenVersion.Version1,
                CancellationToken.None);

            var relativeUrl = $"api/test?sv=1&st={startTime:s}&se={endTime:s}&sq=a&sp=sv&sig={Uri.EscapeDataString(signature)}";

            await this.TestRequestAsync(relativeUrl, HttpStatusCode.NoContent);
        }

        /// <summary>
        /// Builds a query string the way library version 1.x did (sv=1).
        /// </summary>
        private async Task<string> GenerateVersion1QueryStringAsync(
            string endpoint,
            Dictionary<string, StringValues> queryParameters,
            QueryParameterHandlingType queryParameterHandlingType)
        {
            var signatureGenerator = this.webAppFactory.Services.GetRequiredService<SasTokenSignatureGenerator>();
            var startTime = DateTime.UtcNow.AddMinutes(-1);
            var endTime = DateTime.UtcNow.AddMinutes(5);
            var signature = await signatureGenerator.GenerateAsync(
                endpoint, startTime, endTime, queryParameterHandlingType, queryParameters, SasTokenVersion.Version1, CancellationToken.None);

            var queryString =
                $"?sv=1&st={startTime:s}&se={endTime:s}" +
                $"&sq={QueryParameterHandlingTypeExtensions.GetQueryParameterValue(queryParameterHandlingType)}";

            if (queryParameterHandlingType == QueryParameterHandlingType.AllowAdditionalQueryParameters)
            {
                queryString += $"&sp={string.Join(",", queryParameters.Keys)}";
            }

            queryString += $"&sig={signature}";

            foreach (var parameter in queryParameters)
            {
                queryString += $"&{parameter.Key}={Uri.EscapeDataString(parameter.Value.ToString())}";
            }

            return queryString;
        }

        private Task<HttpResponseMessage> TestRequestAsync(
            string relativeUrl,
            HttpStatusCode expectedStatusCode) => TestRequestAsync(this.httpClient, relativeUrl, expectedStatusCode);

        private static async Task<HttpResponseMessage> TestRequestAsync(
            HttpClient httpClient,
            string relativeUrl,
            HttpStatusCode expectedStatusCode)
        {
            var response = await httpClient.GetAsync(relativeUrl);
            Assert.Equal(expectedStatusCode, response.StatusCode);

            return response;
        }
    }
}
