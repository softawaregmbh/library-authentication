using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using softaware.Authentication.SasToken.Validators;

namespace softaware.Authentication.SasToken.AspNetCore
{
    public class SasTokenAuthenticationHandler(
        IOptionsMonitor<SasTokenAuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        SasTokenSignatureValidator sasTokenSignatureValidator)
        : AuthenticationHandler<SasTokenAuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected async override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var validationResult = await sasTokenSignatureValidator.ValidateWithResultAsync(this.Request.Path, this.Request.Query, this.Context.RequestAborted);

            if (validationResult.IsValid)
            {
                var identity = new ClaimsIdentity(SasTokenAuthenticationDefaults.AuthenticationType, ClaimTypes.NameIdentifier, ClaimTypes.Role);

                foreach (var kvp in this.Options.ClaimsQueryParameters)
                {
                    // Claims are only taken from signed query parameters. With AllowAdditionalQueryParameters,
                    // anyone holding the link could otherwise add unsigned parameters and choose the claim value.
                    // The lookup ignores case like Request.Query does.
                    var signedParameter = validationResult.SignedQueryParameters
                        .FirstOrDefault(p => string.Equals(p.Key, kvp.Value, StringComparison.OrdinalIgnoreCase));

                    if (signedParameter.Key != null)
                    {
                        identity.AddClaim(new Claim(kvp.Key, signedParameter.Value.ToString()));
                    }
                }

                var principal = new ClaimsPrincipal(identity);
                var ticket = new AuthenticationTicket(principal, new AuthenticationProperties(), this.Options.AuthenticationScheme);
                return AuthenticateResult.Success(ticket);
            }

            return AuthenticateResult.Fail("Authentication failed");
        }
    }
}
