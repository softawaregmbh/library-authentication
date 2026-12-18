using Microsoft.AspNetCore.Authentication;
using softaware.Authentication.Hmac.AuthorizationProvider;

namespace softaware.Authentication.Hmac.AspNetCore
{
    /// <remarks>
    /// Replay protection (nonces and signatures already accepted) is kept in the <see cref="Microsoft.Extensions.Caching.Memory.IMemoryCache"/>
    /// of the process. It does not span several instances behind a load balancer: a request accepted by one instance can
    /// be accepted once more by another instance within the time window.
    /// </remarks>
    public class HmacAuthenticationSchemeOptions : AuthenticationSchemeOptions
    {
        public long MaxRequestAgeInSeconds { get; set; }

        public string AuthenticationScheme { get; set; }

        /// <summary>
        /// If <see langword="true"/>, the request scheme from the 'X-Forwarded-Proto' header is used to validate the request.
        /// </summary>
        public bool TrustProxy { get; set; }

        public IHmacAuthorizationProvider AuthorizationProvider { get; set; }

        /// <summary>
        /// If <see langword="false"/>, only requests signed with signature version 2 are accepted. Default: <see langword="true"/>.
        /// </summary>
        /// <remarks>
        /// Signature version 1 concatenates the signed values without delimiters. The replay protection catches a request
        /// whose signed bytes were already accepted, but only while its cache entries exist (one time window after its timestamp).
        /// If a signed URI ends in digits, a captured request can be altered to carry a later timestamp and be accepted again
        /// after that. Set this to <see langword="false"/> once all clients send version 2.
        /// </remarks>
        public bool AllowSignatureVersion1 { get; set; } = true;

        public HmacAuthenticationSchemeOptions()
        {
            this.MaxRequestAgeInSeconds = HmacAuthenticationDefaults.MaxRequestAgeInSeconds;
            this.AuthenticationScheme = HmacAuthenticationDefaults.AuthenticationScheme;
        }
    }
}
