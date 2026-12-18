using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using softaware.Authentication.Hmac.Client;

namespace softaware.Authentication.Hmac.AspNetCore
{
    internal class HmacAuthenticationHandler(
        IOptionsMonitor<HmacAuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, IMemoryCache memoryCache)
        : AuthenticationHandler<HmacAuthenticationSchemeOptions>(options, logger, encoder)
    {
        /// <summary>
        /// Upper bound for the client-chosen nonce. The shipped client sends 32 characters.
        /// </summary>
        private const int MaxNonceLength = 256;

        /// <summary>
        /// Makes the replay check and the registration of nonce and signature one atomic step.
        /// </summary>
        private static readonly object ReplayLock = new();

        protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (this.Options.AuthorizationProvider == null)
            {
                throw new ArgumentException($"{nameof(this.Options.AuthorizationProvider)} in the options is absolutely necessary.");
            }

            if (!this.Request.Headers.TryGetValue("Authorization", out var header))
            {
                return AuthenticateResult.Fail("Missing 'Authorization' header.");
            }

            // Malformed headers must result in a failed authentication, not in an exception (HTTP 500).
            if (!AuthenticationHeaderValue.TryParse(header.ToString(), out var authenticationHeader) ||
                !this.Options.AuthenticationScheme.Equals(authenticationHeader.Scheme, StringComparison.OrdinalIgnoreCase) ||
                !TryGetAuthenticationValues(authenticationHeader.Parameter, out var values))
            {
                return AuthenticateResult.Fail("Authentication failed");
            }

            if (values.SignatureVersion == HmacSignatureVersion.V1 && !this.Options.AllowSignatureVersion1)
            {
                return AuthenticateResult.Fail("Authentication failed");
            }

            if (!await this.ValidateAsync(this.Request, values))
            {
                return AuthenticateResult.Fail("Authentication failed");
            }

            var claimsToSet = new Claim[] { new(ClaimTypes.NameIdentifier, values.AppId) };

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claimsToSet, HmacAuthenticationDefaults.AuthenticationType, ClaimTypes.NameIdentifier, ClaimTypes.Role));
            var ticket = new AuthenticationTicket(principal, new AuthenticationProperties(), this.Options.AuthenticationScheme);
            return AuthenticateResult.Success(ticket);
        }

        private async Task<bool> ValidateAsync(HttpRequest request, HmacAuthenticationHeaderValues values)
        {
            // Enable buffering so the body stream becomes seekable and can be read by subsequent handlers.
            // For small bodies the data is kept in memory; large bodies spill to a temporary file.
            request.EnableBuffering();

            try
            {
                return await this.IsValidRequestAsync(request, values);
            }
            finally
            {
                // We need to reset the stream so that subsequent handlers have a fresh stream which they can consume.
                request.Body.Seek(0, SeekOrigin.Begin);
            }
        }

        private async Task<bool> IsValidRequestAsync(HttpRequest req, HmacAuthenticationHeaderValues values)
        {
            var absoluteUri = string.Concat(
                        this.GetRequestScheme(req),
                        "://",
                        req.Host.ToUriComponent(),
                        req.PathBase.ToUriComponent(),
                        req.Path.ToUriComponent(),
                        req.QueryString.ToUriComponent());
            var requestUri = HmacSignatureData.GetSignedRequestUri(absoluteUri, values.SignatureVersion);
            var requestHttpMethod = req.Method;

            var authorizationProviderResult = await this.Options.AuthorizationProvider.TryGetApiKeyAsync(values.AppId);

            if (!authorizationProviderResult.Found)
            {
                return false;
            }

            // Reject expired and already accepted requests before the body is buffered and hashed.
            // This check only reads the cache; the atomic registration happens after the signature was verified.
            if (!this.IsWithinAllowedTimeWindow(values.RequestTimeStampSeconds) || IsKnownRequest(values))
            {
                return false;
            }

            var requestContentBase64String = await ComputeRequestBodyBase64HashAsync(req.Body, values.RequestBodyHashingMethod, req.HttpContext.RequestAborted);

            var data = HmacSignatureData.Create(
                values.SignatureVersion,
                values.HmacHashingMethod,
                values.RequestBodyHashingMethod,
                values.AppId,
                requestHttpMethod,
                requestUri,
                values.RequestTimeStamp,
                values.Nonce,
                requestContentBase64String);
            var dataBytes = Encoding.UTF8.GetBytes(data);

            foreach (var apiKey in authorizationProviderResult.ApiKeys)
            {
                byte[] apiKeyBytes;
                try
                {
                    apiKeyBytes = Convert.FromBase64String(apiKey);
                }
                catch (FormatException)
                {
                    // Skip invalid Base64 API keys and continue with the next key.
                    continue;
                }

                using var hmac = values.HmacHashingMethod.CreateHmac(apiKeyBytes);
                var computedSignature = hmac.ComputeHash(dataBytes);

                if (CryptographicOperations.FixedTimeEquals(values.IncomingSignature, computedSignature))
                {
                    // Only authenticated requests are recorded, so unauthenticated callers cannot fill the cache.
                    return this.TryRegisterRequest(values);
                }
            }

            return false;
        }

        private bool IsWithinAllowedTimeWindow(long requestTimeStampSeconds)
        {
            var serverTotalSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var diff = Math.Abs(serverTotalSeconds - requestTimeStampSeconds);

            return diff <= this.Options.MaxRequestAgeInSeconds;
        }

        /// <summary>
        /// Returns <see langword="true"/> if nonce or signature were already accepted. Only reads the cache.
        /// </summary>
        private bool IsKnownRequest(HmacAuthenticationHeaderValues values)
            => memoryCache.TryGetValue(NonceCacheKey(values.AppId, values.Nonce), out _) ||
               memoryCache.TryGetValue(SignatureCacheKey(values.IncomingSignature), out _);

        /// <summary>
        /// Records nonce and signature of an authenticated request. Returns <see langword="false"/> if either was seen before
        /// or if the request is no longer within the allowed time window.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The signature is recorded in addition to the nonce: a request whose signed bytes were already accepted is a replay,
        /// even if its header fields were split differently. The signature key does not contain the AppId, because with
        /// signature version 1 bytes can also be shifted between AppId and HTTP method.
        /// </para>
        /// <para>
        /// The time window is checked again inside the lock, because reading the body can take arbitrarily long: a delayed copy
        /// must not register after the entries of the first copy expired. Entries are kept until the last second in which the
        /// timestamp is accepted has ended, so they cannot expire while a replay would still pass the time window check.
        /// </para>
        /// </remarks>
        private bool TryRegisterRequest(HmacAuthenticationHeaderValues values)
        {
            var nonceKey = NonceCacheKey(values.AppId, values.Nonce);
            var signatureKey = SignatureCacheKey(values.IncomingSignature);

            // The timestamp is accepted while |now - timestamp| <= MaxRequestAgeInSeconds (whole seconds),
            // i.e. until the end of second (timestamp + MaxRequestAgeInSeconds). One extra second covers rounding.
            var expiration = DateTimeOffset.FromUnixTimeSeconds(values.RequestTimeStampSeconds)
                .AddSeconds(this.Options.MaxRequestAgeInSeconds + 2);

            lock (ReplayLock)
            {
                if (!this.IsWithinAllowedTimeWindow(values.RequestTimeStampSeconds))
                {
                    return false;
                }

                if (memoryCache.TryGetValue(nonceKey, out _) || memoryCache.TryGetValue(signatureKey, out _))
                {
                    return false;
                }

                memoryCache.Set(nonceKey, values.RequestTimeStamp, expiration);
                memoryCache.Set(signatureKey, values.RequestTimeStamp, expiration);
                return true;
            }
        }

        private static bool TryGetAuthenticationValues(string rawAuthenticationHeader, out HmacAuthenticationHeaderValues values)
        {
            values = null;

            if (string.IsNullOrEmpty(rawAuthenticationHeader))
            {
                return false;
            }

            var fields = rawAuthenticationHeader.Split(':');

            HmacSignatureVersion signatureVersion;
            HmacHashingMethod hmacHashingMethod;
            RequestBodyHashingMethod requestBodyHashingMethod;
            int offset;

            switch (fields.Length)
            {
                case 4:
                    // Default values in previous library versions before changing header to include hashing algorithm.
                    signatureVersion = HmacSignatureVersion.V1;
                    hmacHashingMethod = HmacHashingMethod.HMACSHA256;
                    requestBodyHashingMethod = RequestBodyHashingMethod.MD5;
                    offset = 0;
                    break;

                case 6:
                    signatureVersion = HmacSignatureVersion.V1;
                    if (!TryParseDefinedEnum(fields[0], out hmacHashingMethod) ||
                        !TryParseDefinedEnum(fields[1], out requestBodyHashingMethod))
                    {
                        return false;
                    }

                    offset = 2;
                    break;

                case 7:
                    signatureVersion = HmacSignatureVersion.V2;
                    if (fields[0] != HmacSignatureData.Version2HeaderPrefix ||
                        !TryParseEnumName(fields[1], out hmacHashingMethod) ||
                        !TryParseEnumName(fields[2], out requestBodyHashingMethod))
                    {
                        return false;
                    }

                    offset = 3;
                    break;

                default:
                    return false;
            }

            var appId = fields[offset];
            var incomingBase64Signature = fields[offset + 1];
            var nonce = fields[offset + 2];
            var requestTimeStamp = fields[offset + 3];

            if (appId.Length == 0 ||
                nonce.Length == 0 ||
                nonce.Length > MaxNonceLength ||
                !TryParseCanonicalUnixTimeStamp(requestTimeStamp, out var requestTimeStampSeconds) ||
                !TryFromBase64String(incomingBase64Signature, out var incomingSignature))
            {
                return false;
            }

            values = new HmacAuthenticationHeaderValues(
                signatureVersion,
                hmacHashingMethod,
                requestBodyHashingMethod,
                appId,
                incomingSignature,
                nonce,
                requestTimeStamp,
                requestTimeStampSeconds);

            return true;
        }

        /// <summary>
        /// Parses like earlier versions of this library did for signature version 1 (names or numeric values),
        /// but rejects values that are not defined.
        /// </summary>
        private static bool TryParseDefinedEnum<TEnum>(string value, out TEnum result)
            where TEnum : struct, Enum
            => Enum.TryParse(value, out result) && Enum.IsDefined(result);

        /// <summary>
        /// Accepts only the exact enum member names (no numeric values, no different casing).
        /// </summary>
        private static bool TryParseEnumName<TEnum>(string value, out TEnum result)
            where TEnum : struct, Enum
        {
            if (Enum.GetNames<TEnum>().Contains(value, StringComparer.Ordinal))
            {
                result = Enum.Parse<TEnum>(value);
                return true;
            }

            result = default;
            return false;
        }

        /// <summary>
        /// Accepts only plain decimal digits without leading zeros, so every timestamp has exactly one representation.
        /// </summary>
        private static bool TryParseCanonicalUnixTimeStamp(string value, out long seconds)
        {
            seconds = 0;

            if (value.Length == 0 || (value.Length > 1 && value[0] == '0') || !value.All(c => c >= '0' && c <= '9'))
            {
                return false;
            }

            return long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out seconds);
        }

        private static bool TryFromBase64String(string value, out byte[] bytes)
        {
            try
            {
                bytes = Convert.FromBase64String(value);
                return true;
            }
            catch (FormatException)
            {
                bytes = null;
                return false;
            }
        }

        private string GetRequestScheme(HttpRequest req)
        {
            if (this.Options.TrustProxy && req.Headers.TryGetValue("X-Forwarded-Proto", out var scheme))
            {
                return scheme;
            }

            return req.Scheme;
        }

        private static async Task<string> ComputeRequestBodyBase64HashAsync(Stream body, RequestBodyHashingMethod requestBodyHashingMethod, CancellationToken cancellationToken)
        {
            using var hashAlgorithm = requestBodyHashingMethod.CreateHashAlgorithm();
            var startPosition = body.Position;
            var hash = await hashAlgorithm.ComputeHashAsync(body, cancellationToken);

            // If no bytes were read (empty body), return empty string to match the behavior expected by the signature.
            return body.Position > startPosition ? Convert.ToBase64String(hash) : string.Empty;
        }

        private class HmacAuthenticationHeaderValues(
            HmacSignatureVersion signatureVersion,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            string appId,
            byte[] incomingSignature,
            string nonce,
            string requestTimeStamp,
            long requestTimeStampSeconds)
        {
            public HmacSignatureVersion SignatureVersion { get; } = signatureVersion;

            public HmacHashingMethod HmacHashingMethod { get; } = hmacHashingMethod;

            public RequestBodyHashingMethod RequestBodyHashingMethod { get; } = requestBodyHashingMethod;

            public string AppId { get; } = appId;

            public byte[] IncomingSignature { get; } = incomingSignature;

            public string Nonce { get; } = nonce;

            public string RequestTimeStamp { get; } = requestTimeStamp;

            public long RequestTimeStampSeconds { get; } = requestTimeStampSeconds;
        }

        private static string NonceCacheKey(string appId, string nonce) => $"HmacAuthHandler_Nonce_{appId}:{nonce}";

        private static string SignatureCacheKey(byte[] signature) => $"HmacAuthHandler_Signature_{Convert.ToBase64String(signature)}";
    }
}
