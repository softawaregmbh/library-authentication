using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json.Linq;
using softaware.Authentication.Hmac.AuthorizationProvider;
using softaware.Authentication.Hmac.Client;
using Xunit;

namespace softaware.Authentication.Hmac.AspNetCore.Test
{
    public class MiddlewareTest
    {
        public static IEnumerable<HmacHashingMethod> GetHmacHashingMethods() => Enum.GetValues<HmacHashingMethod>();
        public static IEnumerable<RequestBodyHashingMethod> GetRequestBodyHashingMethods() => Enum.GetValues<RequestBodyHashingMethod>();

        [Theory]
        [CombinatorialData]
        public Task Request_Authorized(
            [CombinatorialMemberData(nameof(GetHmacHashingMethods))] HmacHashingMethod hmacHashingMethod,
            [CombinatorialMemberData(nameof(GetRequestBodyHashingMethods))] RequestBodyHashingMethod requestBodyHashingMethod)
        {
            return TestRequestAsync(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                hmacHashingMethod,
                requestBodyHashingMethod,
                HttpStatusCode.OK);
        }

        [Fact]
        public Task Request_WithoutHashingMethodsInHeader_MD5AndHMACSHA256Used_Authorized()
        {
            return TestRequestAsync(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                hmacHashingMethod: HmacHashingMethod.HMACSHA256,
                requestBodyHashingMethod: RequestBodyHashingMethod.MD5,
                HttpStatusCode.OK,
                removeHashingAlgorithmFromHeader: true);
        }

        /// <summary>
        /// If no hashing algorithm is sent in header, the default values HMAC256 and MD5 are assumed.
        /// (Default values from previous library version.)
        /// If different method is specified in <see cref="ApiKeyDelegatingHandler"/>, the server assumes invalid signature.
        /// </summary>
        /// <remarks>
        /// This test ensures that older versions of the <see cref="ApiKeyDelegatingHandler"/>, which doesn't send hashing algorithm header,
        /// still works with the default values.
        /// </remarks>
        [Theory]
        [InlineData(HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.MD5, HttpStatusCode.OK)]
        [InlineData(HmacHashingMethod.HMACSHA512, RequestBodyHashingMethod.MD5, HttpStatusCode.Unauthorized)]
        [InlineData(HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HttpStatusCode.Unauthorized)]
        [InlineData(HmacHashingMethod.HMACSHA512, RequestBodyHashingMethod.SHA256, HttpStatusCode.Unauthorized)]
        public Task Request_WithoutHashingMethodsInHeader(
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            HttpStatusCode httpStatusCode)
        {
            return TestRequestAsync(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                hmacHashingMethod,
                requestBodyHashingMethod,
                httpStatusCode,
                removeHashingAlgorithmFromHeader: true);
        }

        [Fact]
        public async Task Request_WithDeprecatedHmacAuthorizedAppsOption_Authorized()
        {
            using var client = GetHttpClientWithHmacAutenticatedAppsOption(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=");

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_WithDefaultAuthorizationProvider_Authorized()
        {
            using var client = GetHttpClientWithDefaultAuthorizationProvider(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=");

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_Authorized_WithEmptyPostBody()
        {
            using var client = GetHttpClient(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                "appId",
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.SHA256,
                removeHashingAlgorithmFromHeader: false);

            var response = await client.PostAsync("api/test", new StringContent(string.Empty));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_Authorized_WithTrustProxy()
        {
            using var client = GetHttpClientWithTrustProxyOption(
                       new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                       "appId",
                       "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=");

            client.DefaultRequestHeaders.Add("X-Forwarded-Proto", "http");

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_Unauthorized_WithTrustProxy()
        {
            using var client = GetHttpClientWithTrustProxyOption(
                       new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                       "appId",
                       "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=");

            client.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        [Theory]
        [InlineData("appId", "YXJld3JzZHJkc2FhcndlZQ==")]
        [InlineData("wrongAppId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=")]
        public Task Request_Unauthorized(string appId, string apiKey)
        {
            return TestRequestAsync(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                appId,
                apiKey,
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.MD5,
                HttpStatusCode.Unauthorized);
        }

        [Theory]
        [InlineData("appId", "MNpx/353+rW+sdf/RFDAv/615u5w=")]
        [InlineData("wrongAppId", "MNpx/353+rW+sdf/RFDAv/615u5w=")]
        public Task Request_ApiKeyBadFormat_ThrowsException(string appId, string apiKey)
        {
            return Assert.ThrowsAsync<ArgumentException>(() => TestRequestAsync(
                new Dictionary<string, string>() { { "appId", "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                appId,
                apiKey,
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.MD5,
                HttpStatusCode.Unauthorized));
        }

        [Fact]
        public async Task Request_Authorized_UsernameAppIdSet()
        {
            var appId = "appId";

            var result = await TestRequestAsync(
                new Dictionary<string, string>() { { appId, "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                appId,
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.MD5,
                HttpStatusCode.OK,
                "api/test/name");

            var content = await result.Content.ReadAsStringAsync();

            Assert.Equal(appId, content);
        }

        [Fact]
        public async Task Request_Authorized_Claims()
        {
            var appId = "appId";

            var result = await TestRequestAsync(
                new Dictionary<string, string>() { { appId, "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=" } },
                appId,
                "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=",
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.MD5,
                HttpStatusCode.OK,
                "api/test/claims");

            var contentAsString = await result.Content.ReadAsStringAsync();
            dynamic content = JArray.Parse(contentAsString);

            Assert.Equal(1, content.Count);
            Assert.Equal(ClaimTypes.NameIdentifier, content[0].name.Value);
            Assert.Equal(appId, content[0].value.Value);
        }

        private static async Task<HttpResponseMessage> TestRequestAsync(
            IDictionary<string, string> authenticatedApps,
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            HttpStatusCode expectedStatusCode,
            string endpoint = "api/test",
            bool removeHashingAlgorithmFromHeader = false)
        {
            using var client = GetHttpClient(
                authenticatedApps,
                appId,
                apiKey,
                hmacHashingMethod,
                requestBodyHashingMethod,
                removeHashingAlgorithmFromHeader);

            var response = await client.PostAsync(endpoint, new StringContent("test-content"));
            Assert.Equal(expectedStatusCode, response.StatusCode);

            return response;
        }

        private static HttpClient GetHttpClient(
            IDictionary<string, string> hmacAuthenticatedApps,
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            bool removeHashingAlgorithmFromHeader,
            Action<HmacAuthenticationSchemeOptions> configureOptions = null)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps);
                configureOptions?.Invoke(o);
            });

            var handlers = new List<DelegatingHandler>
            {
                new ApiKeyDelegatingHandler(appId, apiKey, hmacHashingMethod, requestBodyHashingMethod)
            };

            if (removeHashingAlgorithmFromHeader)
            {
                handlers.Add(new RemoveHashingMethodDelegatingHandler());
            }

            return factory.CreateDefaultClient([.. handlers]);
        }

        private static HttpClient GetHttpClientWithHmacAutenticatedAppsOption(IDictionary<string, string> hmacAuthenticatedApps, string appId, string apiKey)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps);
            });

            return factory.CreateDefaultClient(new ApiKeyDelegatingHandler(appId, apiKey));
        }

        private static HttpClient GetHttpClientWithDefaultAuthorizationProvider(IDictionary<string, string> hmacAuthenticatedApps, string appId, string apiKey)
        {
            var factory = new TestWebApplicationFactoryWithDefaultAuthorizationProvider(hmacAuthenticatedApps);
            return factory.CreateDefaultClient(new ApiKeyDelegatingHandler(appId, apiKey));
        }

        private static HttpClient GetHttpClientWithTrustProxyOption(IDictionary<string, string> hmacAuthenticatedApps, string appId, string apiKey)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps);
                o.TrustProxy = true;
            });
            return factory.CreateDefaultClient(new ApiKeyDelegatingHandler(appId, apiKey));
        }

        private static HttpClient GetHttpClientWithMultipleKeys(
            IDictionary<string, IList<string>> hmacAuthenticatedApps,
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod = HmacHashingMethod.HMACSHA256,
            RequestBodyHashingMethod requestBodyHashingMethod = RequestBodyHashingMethod.SHA256)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps);
            });

            return factory.CreateDefaultClient(new ApiKeyDelegatingHandler(appId, apiKey, hmacHashingMethod, requestBodyHashingMethod));
        }

        #region Nonce Replay Protection Tests

        [Fact]
        public async Task Request_SameNonce_SecondRequest_Rejected()
        {
            var replayHandler = new ReplayAuthorizationDelegatingHandler();

            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey),
                replayHandler);

            // First request should succeed; nonce is stored in the server's replay cache.
            var firstResponse = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);

            // Second request replays the identical Authorization header (same nonce).
            // The server must reject it as a replay attack.
            replayHandler.ReplayNextRequest = true;
            var secondResponse = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.Unauthorized, secondResponse.StatusCode);
        }

        /// <summary>
        /// A delegating handler that, when <see cref="ReplayNextRequest"/> is set, replaces the outgoing
        /// Authorization header with the one captured from the first request (same nonce and timestamp).
        /// </summary>
        private class ReplayAuthorizationDelegatingHandler : DelegatingHandler
        {
            private AuthenticationHeaderValue capturedAuthorizationHeader;

            public bool ReplayNextRequest { get; set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (this.ReplayNextRequest && this.capturedAuthorizationHeader != null)
                {
                    request.Headers.Authorization = this.capturedAuthorizationHeader;
                }

                var response = await base.SendAsync(request, cancellationToken);

                this.capturedAuthorizationHeader ??= request.Headers.Authorization;

                return response;
            }
        }

        // Regression tests for leads from a security audit (field shifting between the unsigned delimiters,
        // leading zeros in the timestamp, and nonces stored before the signature was verified).

        /// <summary>
        /// The string-to-sign concatenates nonce and body hash without a delimiter, and an empty body hashes to "".
        /// Moving the body hash into the nonce field and dropping the body yields the same signed bytes with a
        /// nonce the replay cache has never seen, so a captured request is accepted a second time.
        /// </summary>
        [Fact]
        public async Task Request_NonceExtendedWithBodyHash_EmptyBodyReplay_Rejected()
        {
            var bodyHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes("test-content")));
            var shiftHandler = new FieldShiftReplayDelegatingHandler();

            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey),
                shiftHandler);

            var firstResponse = await client.PostAsync("api/test", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);

            // Replay the captured signature: nonce := nonce + bodyHash, no request body.
            shiftHandler.TransformFields = fields => fields[4] += bodyHash;
            var replayResponse = await client.PostAsync("api/test", null);
            Assert.Equal(HttpStatusCode.Unauthorized, replayResponse.StatusCode);
        }

        /// <summary>
        /// Same boundary problem between URI and timestamp: a trailing '0' of the URI can be moved into the timestamp
        /// as a leading zero (Convert.ToInt64 ignores it), so "?amount=10" can be replayed as "?amount=1".
        /// Combined with the nonce/body-hash shift the replay also gets a fresh nonce.
        /// </summary>
        [Fact]
        public async Task Request_TrailingZeroMovedIntoTimestamp_ModifiedUriReplay_Rejected()
        {
            var bodyHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes("test-content")));
            var shiftHandler = new FieldShiftReplayDelegatingHandler();

            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey),
                shiftHandler);

            var firstResponse = await client.PostAsync("api/test?amount=10", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);

            shiftHandler.TransformFields = fields =>
            {
                fields[4] += bodyHash;
                fields[5] = "0" + fields[5];
            };
            var replayResponse = await client.PostAsync("api/test?amount=1", null);
            Assert.Equal(HttpStatusCode.Unauthorized, replayResponse.StatusCode);
        }

        /// <summary>
        /// The nonce was written to the shared IMemoryCache before the signature was verified, so any caller that knows
        /// an appId could insert entries. Requests with a well-formed but wrong signature (short nonce, correct length)
        /// pass parsing and the time window check, and must not leave cache entries.
        /// </summary>
        [Fact]
        public async Task Request_InvalidSignature_NonceNotStored()
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var cache = Assert.IsType<MemoryCache>(factory.Services.GetRequiredService<IMemoryCache>());
            var client = factory.CreateClient();

            for (var i = 0; i < 10; i++)
            {
                var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                using var request = new HttpRequestMessage(HttpMethod.Get, "api/test");
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    HmacAuthenticationDefaults.AuthenticationScheme,
                    $"HMACSHA256:SHA256:appId:{Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))}:n{i}:{timestamp}");

                var response = await client.SendAsync(request);
                Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            }

            Assert.Equal(0, cache.Count);
        }

        /// <summary>
        /// Captures the Authorization header of the first request. When <see cref="TransformFields"/> is set, later requests
        /// are sent with the captured header whose ':'-separated fields were transformed, and without a request body.
        /// </summary>
        private class FieldShiftReplayDelegatingHandler : DelegatingHandler
        {
            private AuthenticationHeaderValue capturedAuthorizationHeader;

            public Action<string[]> TransformFields { get; set; }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (this.capturedAuthorizationHeader == null)
                {
                    this.capturedAuthorizationHeader = request.Headers.Authorization;
                }
                else if (this.TransformFields != null)
                {
                    var fields = this.capturedAuthorizationHeader.Parameter.Split(':');
                    this.TransformFields(fields);
                    request.Headers.Authorization = new AuthenticationHeaderValue(
                        this.capturedAuthorizationHeader.Scheme,
                        string.Join(":", fields));
                    request.Content = null;
                }

                return base.SendAsync(request, cancellationToken);
            }
        }

        #endregion

        #region Key Rotation Tests

        private const string PrimaryKey = "MNpx/353+rW+pqv8UbRTAtO1yoabl8/RFDAv/615u5w=";
        private const string SecondaryKey = "YXJld3JzZHJkc2FhcndlZQ==";
        private const string UnknownKey = "dGhpcyBpcyBhIHRlc3Qga2V5IQ==";

        [Fact]
        public async Task Request_KeyRotation_AuthorizedWithPrimaryKey()
        {
            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "appId",
                PrimaryKey);

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_KeyRotation_AuthorizedWithSecondaryKey()
        {
            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "appId",
                SecondaryKey);

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_KeyRotation_AuthorizedWithSecondaryKey_WithPostBody()
        {
            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "appId",
                SecondaryKey);

            var response = await client.PostAsync("api/test", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task Request_KeyRotation_UnauthorizedWithUnknownKey()
        {
            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "appId",
                UnknownKey);

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        [Fact]
        public async Task Request_KeyRotation_UnauthorizedWithWrongAppId()
        {
            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "wrongAppId",
                PrimaryKey);

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        [Theory]
        [CombinatorialData]
        public async Task Request_KeyRotation_Authorized_AllHashingMethods(
            [CombinatorialMemberData(nameof(GetHmacHashingMethods))] HmacHashingMethod hmacHashingMethod,
            [CombinatorialMemberData(nameof(GetRequestBodyHashingMethods))] RequestBodyHashingMethod requestBodyHashingMethod,
            [CombinatorialValues(true, false)] bool useSecondaryKey)
        {
            var clientKey = useSecondaryKey ? SecondaryKey : PrimaryKey;

            using var client = GetHttpClientWithMultipleKeys(
                new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } },
                "appId",
                clientKey,
                hmacHashingMethod,
                requestBodyHashingMethod);

            var response = await client.PostAsync("api/test", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        #endregion

        #region Malformed Header Tests

        /// <summary>
        /// Malformed Authorization headers must fail authentication (401) instead of throwing (500).
        /// "{ts}" is replaced with the current Unix time so the time window is not the reason for the rejection.
        /// </summary>
        [Theory]
        [InlineData("Hmac")]
        [InlineData("Hmac onlyonefield")]
        [InlineData("Hmac a:b:c")]
        [InlineData("Hmac a:b:c:d:e")]
        [InlineData("Hmac a:b:c:d:e:f:g:h")]
        [InlineData("Hmac HMACSHA256:SHA256:appId:!!!notbase64!!!:nonce:{ts}")]
        [InlineData("Hmac HMACSHA256:SHA256:appId:AAAA:nonce:notanumber")]
        [InlineData("Hmac HMACSHA256:SHA256:appId:AAAA:nonce:99999999999999999999999")]
        [InlineData("Hmac HMACSHA256:SHA256:appId:AAAA:nonce:-1")]
        [InlineData("Hmac HMACSHA256:SHA256:appId:AAAA:nonce:")]
        [InlineData("Hmac UNKNOWN:SHA256:appId:AAAA:nonce:{ts}")]
        [InlineData("Hmac HMACSHA256:UNKNOWN:appId:AAAA:nonce:{ts}")]
        [InlineData("Hmac 2:4:appId:AAAA:nonce:{ts}")]
        [InlineData("Hmac 99:99:appId:AAAA:nonce:{ts}")]
        [InlineData("Hmac V3:HMACSHA256:SHA256:appId:AAAA:nonce:{ts}")]
        [InlineData("Hmac :AAAA:nonce:{ts}")]
        [InlineData("Hmac appId:AAAA::{ts}")]
        [InlineData("Hmac appId:AAAA:nonce:{ts}:")]
        [InlineData("Hmac a b c")]
        [InlineData("Bearer token")]
        [InlineData("")]
        public async Task Request_MalformedAuthorizationHeader_Unauthorized(string authorizationHeader)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateClient();

            using var request = new HttpRequestMessage(HttpMethod.Get, "api/test");
            request.Headers.TryAddWithoutValidation(
                "Authorization",
                authorizationHeader.Replace("{ts}", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()));

            var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        #endregion

        #region Signature Version 2 Tests

        [Theory]
        [CombinatorialData]
        public async Task Request_SignatureVersion2_Authorized(
            [CombinatorialMemberData(nameof(GetHmacHashingMethods))] HmacHashingMethod hmacHashingMethod,
            [CombinatorialMemberData(nameof(GetRequestBodyHashingMethods))] RequestBodyHashingMethod requestBodyHashingMethod)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, hmacHashingMethod, requestBodyHashingMethod, HmacSignatureVersion.V2));

            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("api/test?a=1&b=%2F&File=Secret")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("api/test", new StringContent("test-content"))).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("api/test", null)).StatusCode);
        }

        [Fact]
        public async Task Request_SignatureVersion2_SendsVersionPrefix()
        {
            var captureHandler = new FieldShiftReplayDelegatingHandler();
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2),
                captureHandler);

            var response = await client.GetAsync("api/test");

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.StartsWith("V2:HMACSHA256:SHA256:appId:", response.RequestMessage.Headers.Authorization.Parameter);
        }

        [Fact]
        public async Task Request_SignatureVersion2_Authorized_WithKeyRotation()
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, IList<string>> { { "appId", new List<string> { PrimaryKey, SecondaryKey } } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", SecondaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2));

            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("api/test", new StringContent("test-content"))).StatusCode);
        }

        /// <summary>
        /// The same field shift that worked with version 1 (body hash moved into the nonce, body dropped) must fail for version 2,
        /// because the fields are separated in the signed data.
        /// </summary>
        [Fact]
        public async Task Request_SignatureVersion2_NonceExtendedWithBodyHash_Rejected()
        {
            var bodyHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes("test-content")));

            static TestWebApplicationFactory CreateServer() => new(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = CreateServer().CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2));

            var response = await client.PostAsync("api/test", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            // Fields: V2, HMAC method, body method, appId, signature, nonce, timestamp.
            var fields = response.RequestMessage.Headers.Authorization.Parameter.Split(':');
            fields[5] += bodyHash;

            // A second server (own replay cache) receives the shifted request, so only the field separation
            // of version 2 can be the reason for the rejection.
            using var request = new HttpRequestMessage(HttpMethod.Post, "api/test");
            request.Headers.Authorization = new AuthenticationHeaderValue(HmacAuthenticationDefaults.AuthenticationScheme, string.Join(":", fields));

            var shiftedResponse = await CreateServer().CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, shiftedResponse.StatusCode);
        }

        /// <summary>
        /// A version 2 signature must not be accepted as version 1, so a downgrade cannot reuse it.
        /// </summary>
        [Fact]
        public async Task Request_SignatureVersion2_SentAsVersion1_Rejected()
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2));

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            // Drop the "V2" field; everything else stays as signed. A second server (own replay cache) receives it,
            // so only the signature version can be the reason for the rejection.
            var fields = response.RequestMessage.Headers.Authorization.Parameter.Split(':');
            using var request = new HttpRequestMessage(HttpMethod.Get, "api/test");
            request.Headers.TryAddWithoutValidation("Authorization", $"Hmac {string.Join(":", fields[1..])}");

            var otherServer = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var downgradedResponse = await otherServer.CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, downgradedResponse.StatusCode);
        }

        [Fact]
        public async Task Request_SignatureVersion2_SameNonce_SecondRequest_Rejected()
        {
            var replayHandler = new ReplayAuthorizationDelegatingHandler();
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2),
                replayHandler);

            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("api/test")).StatusCode);

            replayHandler.ReplayNextRequest = true;
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("api/test")).StatusCode);
        }

        #endregion

        #region Review Follow-up Tests

        /// <summary>
        /// Version 2 keeps the case of path and query, so a signature for "?file=Secret" is not valid for "?file=secret".
        /// The altered request goes to a second server (own replay cache), so only the signed URI can be the reason for the rejection.
        /// </summary>
        [Fact]
        public async Task Request_SignatureVersion2_QueryCaseChanged_Rejected()
        {
            static TestWebApplicationFactory CreateServer() => new(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = CreateServer().CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2));

            var response = await client.GetAsync("api/test?file=Secret");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            using var request = new HttpRequestMessage(HttpMethod.Get, "api/test?file=secret");
            request.Headers.Authorization = response.RequestMessage.Headers.Authorization;

            var alteredResponse = await CreateServer().CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, alteredResponse.StatusCode);
        }

        /// <summary>
        /// With version 1, AppIds "app" and "appG" that share a key sign the same bytes for "app" + "GET" and "appG" + "ET".
        /// The replay cache must recognize the signature regardless of the AppId.
        /// </summary>
        [Fact]
        public async Task Request_SignatureReplayedWithBytesShiftedBetweenAppIdAndMethod_Rejected()
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "app", PrimaryKey }, { "appG", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(new ApiKeyDelegatingHandler("app", PrimaryKey));

            var response = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            // Fields: HMAC method, body method, appId, signature, nonce, timestamp.
            var fields = response.RequestMessage.Headers.Authorization.Parameter.Split(':');
            fields[2] = "appG";

            using var request = new HttpRequestMessage(new HttpMethod("ET"), "api/test");
            request.Headers.Authorization = new AuthenticationHeaderValue(HmacAuthenticationDefaults.AuthenticationScheme, string.Join(":", fields));

            var replayResponse = await factory.CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, replayResponse.StatusCode);
        }

        /// <summary>
        /// The replay entries must live as long as the timestamp is accepted. With a window of 0 seconds the timestamp is
        /// accepted for the rest of the current second, so an immediate replay must still be rejected.
        /// </summary>
        [Fact]
        public async Task Request_ZeroSecondWindow_ImmediateReplay_Rejected()
        {
            var replayHandler = new ReplayAuthorizationDelegatingHandler();
            var factory = new TestWebApplicationFactory(o =>
            {
                o.MaxRequestAgeInSeconds = 0;
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(new ApiKeyDelegatingHandler("appId", PrimaryKey), replayHandler);

            // Start early in a second, so both requests normally fall into the same second.
            while (DateTimeOffset.UtcNow.Millisecond > 300)
            {
                await Task.Delay(20);
            }

            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("api/test")).StatusCode);

            replayHandler.ReplayNextRequest = true;
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("api/test")).StatusCode);
        }

        /// <summary>
        /// The time window is checked again after the body was read. A request whose body arrives only after the
        /// window ended must be rejected, otherwise a delayed copy could register after the first copy's entries expired.
        /// </summary>
        [Fact]
        public async Task Request_BodyArrivesAfterTimeWindow_Rejected()
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.MaxRequestAgeInSeconds = 1;
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey),
                new SlowBodyDelegatingHandler(TimeSpan.FromSeconds(2.5)));

            var response = await client.PostAsync("api/test", new StringContent("test-content"));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        /// <summary>
        /// Sends the (already signed) request body only after a delay.
        /// </summary>
        private class SlowBodyDelegatingHandler(TimeSpan delay) : DelegatingHandler
        {
            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
                var contentHeaders = request.Content.Headers;
                request.Content = new SlowContent(body, delay);
                foreach (var header in contentHeaders)
                {
                    request.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }

                return await base.SendAsync(request, cancellationToken);
            }

            private class SlowContent(byte[] body, TimeSpan delay) : HttpContent
            {
                protected override async Task SerializeToStreamAsync(System.IO.Stream stream, TransportContext context)
                {
                    await stream.WriteAsync(body.AsMemory(0, 1));
                    await stream.FlushAsync();
                    await Task.Delay(delay);
                    await stream.WriteAsync(body.AsMemory(1));
                }

                protected override bool TryComputeLength(out long length)
                {
                    length = body.Length;
                    return true;
                }
            }
        }

        #endregion

        #region Compatibility Tests

        /// <summary>
        /// Earlier versions accepted defined numeric enum values in a version 1 header (e.g. "2:2" for HMACSHA256/SHA256).
        /// The hashing algorithms are not signed in version 1, so the header stays valid with numeric values.
        /// </summary>
        [Theory]
        [InlineData("2", "2")]
        [InlineData("HMACSHA256", "2")]
        [InlineData("2", "SHA256")]
        public async Task Request_Version1_NumericHashingMethods_Authorized(string hmacHashingMethod, string requestBodyHashingMethod)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(new ApiKeyDelegatingHandler("appId", PrimaryKey));

            // Capture a signed header, change only the hashing method fields, and send it to a second server
            // (own replay cache), so the nonce of the captured request is not known there.
            var capture = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, capture.StatusCode);

            var fields = capture.RequestMessage.Headers.Authorization.Parameter.Split(':');
            fields[0] = hmacHashingMethod;
            fields[1] = requestBodyHashingMethod;

            var otherServer = new TestWebApplicationFactory(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            using var request = new HttpRequestMessage(HttpMethod.Get, "api/test");
            request.Headers.Authorization = new AuthenticationHeaderValue(HmacAuthenticationDefaults.AuthenticationScheme, string.Join(":", fields));

            var response = await otherServer.CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        /// <summary>
        /// Version 2 only accepts the member names of the hashing algorithms.
        /// </summary>
        [Fact]
        public async Task Request_Version2_NumericHashingMethods_Rejected()
        {
            static TestWebApplicationFactory CreateServer() => new(o =>
            {
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });

            var client = CreateServer().CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, HmacSignatureVersion.V2));
            var capture = await client.GetAsync("api/test");
            Assert.Equal(HttpStatusCode.OK, capture.StatusCode);

            var fields = capture.RequestMessage.Headers.Authorization.Parameter.Split(':');
            fields[1] = "2";
            fields[2] = "2";

            using var request = new HttpRequestMessage(HttpMethod.Get, "api/test");
            request.Headers.Authorization = new AuthenticationHeaderValue(HmacAuthenticationDefaults.AuthenticationScheme, string.Join(":", fields));

            var response = await CreateServer().CreateClient().SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        [Theory]
        [InlineData(HmacSignatureVersion.V1, HttpStatusCode.Unauthorized)]
        [InlineData(HmacSignatureVersion.V2, HttpStatusCode.OK)]
        public async Task Request_SignatureVersion1Disabled(HmacSignatureVersion signatureVersion, HttpStatusCode expectedStatusCode)
        {
            var factory = new TestWebApplicationFactory(o =>
            {
                o.AllowSignatureVersion1 = false;
                o.AuthorizationProvider = new MemoryHmacAuthenticationProvider(
                    new Dictionary<string, string> { { "appId", PrimaryKey } });
            });
            var client = factory.CreateDefaultClient(
                new ApiKeyDelegatingHandler("appId", PrimaryKey, HmacHashingMethod.HMACSHA256, RequestBodyHashingMethod.SHA256, signatureVersion));

            Assert.Equal(expectedStatusCode, (await client.PostAsync("api/test", new StringContent("test-content"))).StatusCode);
        }

        /// <summary>
        /// Headers in the 4-field format of the oldest clients are version 1 and are rejected when version 1 is disabled.
        /// </summary>
        [Fact]
        public async Task Request_SignatureVersion1Disabled_LegacyHeaderWithoutHashingMethods_Rejected()
        {
            using var client = GetHttpClient(
                new Dictionary<string, string> { { "appId", PrimaryKey } },
                "appId",
                PrimaryKey,
                HmacHashingMethod.HMACSHA256,
                RequestBodyHashingMethod.MD5,
                removeHashingAlgorithmFromHeader: true,
                configureOptions: o => o.AllowSignatureVersion1 = false);

            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("api/test")).StatusCode);
        }

        #endregion
    }
}
