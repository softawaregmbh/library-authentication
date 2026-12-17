using System;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace softaware.Authentication.Hmac.Client
{
    public class ApiKeyDelegatingHandler : DelegatingHandler
    {
        private readonly string appId;
        private readonly string apiKey;
        private readonly HmacHashingMethod hmacHashingMethod;
        private readonly RequestBodyHashingMethod requestBodyHashingMethod;
        private readonly HmacSignatureVersion signatureVersion;

        public ApiKeyDelegatingHandler(
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod = HmacHashingMethod.HMACSHA256,
            RequestBodyHashingMethod requestBodyHashingMethod = RequestBodyHashingMethod.SHA256)
            : this(appId, apiKey, hmacHashingMethod, requestBodyHashingMethod, HmacSignatureVersion.V1)
        {
        }

        /// <param name="signatureVersion">
        /// <see cref="HmacSignatureVersion.V2"/> signs a delimited representation of the request and is recommended,
        /// but requires a server that supports it.
        /// </param>
        public ApiKeyDelegatingHandler(
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            HmacSignatureVersion signatureVersion)
        {
            this.appId = appId ?? throw new ArgumentNullException(nameof(appId));
            this.apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
            this.hmacHashingMethod = hmacHashingMethod;
            this.requestBodyHashingMethod = requestBodyHashingMethod;
            this.signatureVersion = signatureVersion;

            this.EnsureValidApiKey();
        }

        public ApiKeyDelegatingHandler(
            HttpMessageHandler innerHandler,
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod = HmacHashingMethod.HMACSHA256,
            RequestBodyHashingMethod requestBodyHashingMethod = RequestBodyHashingMethod.SHA256)
            : this(innerHandler, appId, apiKey, hmacHashingMethod, requestBodyHashingMethod, HmacSignatureVersion.V1)
        {
        }

        /// <param name="signatureVersion">
        /// <see cref="HmacSignatureVersion.V2"/> signs a delimited representation of the request and is recommended,
        /// but requires a server that supports it.
        /// </param>
        public ApiKeyDelegatingHandler(
            HttpMessageHandler innerHandler,
            string appId,
            string apiKey,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            HmacSignatureVersion signatureVersion)
            : base(innerHandler)
        {
            this.appId = appId ?? throw new ArgumentNullException(nameof(appId));
            this.apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
            this.hmacHashingMethod = hmacHashingMethod;
            this.requestBodyHashingMethod = requestBodyHashingMethod;
            this.signatureVersion = signatureVersion;

            this.EnsureValidApiKey();
        }

        private void EnsureValidApiKey()
        {
            try
            {
                Convert.FromBase64String(this.apiKey);
            }
            catch (FormatException)
            {
                throw new ArgumentException($"{nameof(apiKey)} must be a valid base64 string.");
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var requestContentBase64String = string.Empty;

            var requestUri = HmacSignatureData.GetSignedRequestUri(request.RequestUri.AbsoluteUri, this.signatureVersion);

            var requestHttpMethod = request.Method.Method;

            // UNIX time
            var requestTimeStamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            // create random nonce for each request
            var nonce = Guid.NewGuid().ToString("N");

            // Checking if the request contains body, usually will be null with HTTP GET and DELETE
            if (request.Content != null)
            {
                var content = await request.Content.ReadAsByteArrayAsync();

                // Only calculate hash if content is not empty.
                if (content.Length > 0)
                {
                    using (var hashAlgorithm = this.requestBodyHashingMethod.CreateHashAlgorithm())
                    {
                        // Hashing the request body, any change in request body will result in different hash, we'll incure message integrity
                        var requestContentHash = hashAlgorithm.ComputeHash(content);
                        requestContentBase64String = Convert.ToBase64String(requestContentHash);
                    }
                }
            }

            // Creating the raw signature string
            var signatureRawData = HmacSignatureData.Create(
                this.signatureVersion,
                this.hmacHashingMethod,
                this.requestBodyHashingMethod,
                this.appId,
                requestHttpMethod,
                requestUri,
                requestTimeStamp.ToString(CultureInfo.InvariantCulture),
                nonce,
                requestContentBase64String);

            var apiKeyBytes = Convert.FromBase64String(this.apiKey);
            var signature = Encoding.UTF8.GetBytes(signatureRawData);

            using (var hmac = this.hmacHashingMethod.CreateHmac(apiKeyBytes))
            {
                var signatureBytes = hmac.ComputeHash(signature);
                var requestSignatureBase64String = Convert.ToBase64String(signatureBytes);

                var headerValue = $"{this.hmacHashingMethod}:{this.requestBodyHashingMethod}:{this.appId}:{requestSignatureBase64String}:{nonce}:{requestTimeStamp}";
                if (this.signatureVersion == HmacSignatureVersion.V2)
                {
                    headerValue = $"{HmacSignatureData.Version2HeaderPrefix}:{headerValue}";
                }

                // Setting the values in the Authorization header using custom scheme (Hmac)
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    HmacAuthenticationDefaults.AuthenticationScheme,
                    headerValue);
            }

            var response = await base.SendAsync(request, cancellationToken);

            return response;
        }
    }
}
