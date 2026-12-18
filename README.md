# softaware.Authentication

<!-- TOC -->

- [softaware.Authentication](#softawareauthentication)
  - [softaware.Authentication.Hmac](#softawareauthenticationhmac)
    - [softaware.Authentication.Hmac.AspNetCore](#softawareauthenticationhmacaspnetcore)
      - [Key Rotation](#key-rotation)
    - [softaware.Authentication.Hmac.Client](#softawareauthenticationhmacclient)
    - [Generate HMAC AppId and ApiKey](#generate-hmac-appid-and-apikey)
  - [softaware.Authentication.Basic](#softawareauthenticationbasic)
    - [softaware.Authentication.Basic.AspNetCore](#softawareauthenticationbasicaspnetcore)
    - [softaware.Authentication.Basic.Client](#softawareauthenticationbasicclient)
  - [softaware.Authentication.SasToken](#softawareauthenticationsastoken)
    - [softaware.Authentication.SasToken.AspNetCore](#softawareauthenticationsastokenaspnetcore)

<!-- /TOC -->

## softaware.Authentication.Hmac

### softaware.Authentication.Hmac.AspNetCore

[![Nuget](https://img.shields.io/nuget/v/softaware.Authentication.Hmac.AspNetCore)](https://www.nuget.org/packages/softaware.Authentication.Hmac.AspNetCore)

Provides an [`AuthenticationHandler`](https://docs.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.authentication.authenticationhandler-1) which supports [HMAC](https://en.wikipedia.org/wiki/HMAC) authentication in an ASP.NET Core project.

Usage:

1. Register an implementation of `IHmacAuthorizationProvider` in `Startup.cs`. Either use the built-in `MemoryHmacAuthenticationProvider` for in-memory HMAC app configuration or implement your own `IHmacAuthorizationProvider` to provide HMAC apps.
   
    ```csharp
    services.AddTransient<IHmacAuthorizationProvider>(_ => new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps));
    ```

2. When using the built-in `MemoryHmacAuthenticationProvider`, get your HMAC authenticated clients, for example from the `appsettings.json` file. For HMAC authentication, an `AppId` and an `ApiKey` is required for each client which should get access.

    ```json
    {
      "Authentication": {
        "HmacAuthenticatedApps": [
            {
                "AppId": "<some-app-id>",
                "ApiKey": "<some-api-key>"
            }
        ]
      }
    }
    ```

    ```csharp
    var hmacAuthenticatedApps = this.Configuration
        .GetSection("Authentication")
        .GetSection("HmacAuthenticatedApps")
        .Get<HmacAuthenticationClientConfiguration[]>()
        .ToDictionary(e => e.AppId, e => e.ApiKey);
    ```

3. Enable HMAC authentication in `Startup.cs` in the `ConfigureServices` method. The `.AddHmacAuthentication(...)` method will use the configured `IHmacAuthorizationProvider` for resolving HMAC apps:

    ```csharp
    services
        .AddAuthentication(o =>
        {
            o.DefaultScheme = HmacAuthenticationDefaults.AuthenticationScheme;
        })
        .AddHmacAuthentication(HmacAuthenticationDefaults.AuthenticationScheme, "HMAC Authentication", options => { });
    ```

4. Add `MemoryCache` (from [Microsoft.Extensions.Caching.Memory](https://www.nuget.org/packages/Microsoft.Extensions.Caching.Memory/)) in `Startup.cs` in the `ConfigureServices` method.
The `MemoryCache` is used by the HMAC `AuthenticationHandler` to determine replay attacks.

    ```csharp
    services.AddMemoryCache();
    ```

5. Enable authentication in `Startup.cs` in the `Configure` method:

    ```csharp
    app.UseAuthentication();
    ```

6. Optional: Specify HMAC as the authentication scheme for certain controllers:

    ```csharp
    [Authorize(AuthenticationSchemes = HmacAuthenticationDefaults.AuthenticationScheme)]
    [Route("api/[controller]")]
    public class HomeController : Controller
    {
       // ...
    }
    ```

#### Key Rotation

Key rotation lets you replace an API key without any downtime. The server is configured to accept both the old and the new key simultaneously, so you can roll out the new key to all clients before removing the old one.

**1. Add `ApiKeys` to `appsettings.json`**

Instead of a single `ApiKey`, provide a list of keys under `ApiKeys`. All listed keys are accepted at the same time:

```json
{
  "Authentication": {
    "HmacAuthenticatedApps": [
      {
        "AppId": "<some-app-id>",
        "ApiKeys": ["<new-api-key>", "<old-api-key>"]
      }
    ]
  }
}
```

**2. Register the provider with multiple keys**

Use the `MemoryHmacAuthenticationProvider` overload that accepts `IDictionary<string, IList<string>>`:

```csharp
var hmacAuthenticatedApps = this.Configuration
    .GetSection("Authentication")
    .GetSection("HmacAuthenticatedApps")
    .Get<HmacAuthenticationClientConfiguration[]>()
    .ToDictionary(
        e => e.AppId,
        e => (IList<string>)(e.ApiKeys?.Count > 0 ? e.ApiKeys : new[] { e.ApiKey }));

services.AddTransient<IHmacAuthorizationProvider>(
    _ => new MemoryHmacAuthenticationProvider(hmacAuthenticatedApps));
```

**3. Rotation procedure**

1. Generate a new API key (see [Generate HMAC AppId and ApiKey](#generate-hmac-appid-and-apikey)).
2. Add the new key to `ApiKeys` alongside the old key and deploy the server. Both keys are now accepted.
3. Update all clients to sign requests with the new key and deploy them.
4. Remove the old key from `ApiKeys` and redeploy the server.

### softaware.Authentication.Hmac.Client

[![Nuget](https://img.shields.io/nuget/v/softaware.Authentication.Hmac.Client)](https://www.nuget.org/packages/softaware.Authentication.Hmac.Client)

Provides a `DelegatingHandler` for adding an HMAC authorization header to HTTP requests.

Instantiate your `HttpClient` instance with the `ApiKeyDelegatingHandler`.
Make sure, that you don't create new `HttpClient` instances for every request (see also [this blog post](https://aspnetmonsters.com/2016/08/2016-08-27-httpclientwrong/) for details):

```csharp
new HttpClient(new ApiKeyDelegatingHandler(appId, apiKey));
```

Or in case your WebAPI client is another ASP.NET WebAPI (>= [ASP.NET Core 2.1](https://docs.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.httpclientfactoryservicecollectionextensions.addhttpclient)), register your `HttpClient` in the `Startup.cs` for example as follows:

```csharp
services.AddTransient(sp => new ApiKeyDelegatingHandler(appId, apiKey));

services
    .AddHttpClient("HmacHttpClient")
    .AddHttpMessageHandler<ApiKeyDelegatingHandler>();
```


#### Signature version 2

By default the handler signs the request with the original format (version 1), which every server version accepts.
Servers with `softaware.Authentication.Hmac.AspNetCore` 5.2.0 or later also accept version 2, which separates the signed values
and also signs the hashing algorithms. Use it once all servers you call are updated:

```csharp
new HttpClient(new ApiKeyDelegatingHandler(
    appId,
    apiKey,
    HmacHashingMethod.HMACSHA256,
    RequestBodyHashingMethod.SHA256,
    HmacSignatureVersion.V2));
```

The server accepts both versions, so clients can switch one at a time. Once all clients send version 2, set `AllowSignatureVersion1 = false` in the `HmacAuthenticationSchemeOptions` to reject version 1: its signed values have no delimiters, so a captured request whose URI ends in digits can be altered to carry a later timestamp and be accepted again after its replay entries expired.

#### Replay protection

The server remembers nonces and signatures of accepted requests for the configured time window (`MaxRequestAgeInSeconds`) and rejects them a second time. This state lives in the `IMemoryCache` of the process. With several instances behind a load balancer, each instance has its own cache, so a request accepted by one instance can be accepted once more by another one within the time window.

### Generate HMAC AppId and ApiKey

To generate an API Key, the following simple Console Application can be used.
This implementation is also provided on [.NET Fiddle](https://dotnetfiddle.net/hJcYB2).

```csharp
using System.Security.Cryptography;

public class Program
{
    public static void Main()
    {
        Console.WriteLine($"AppID: {Guid.NewGuid()} or <some-speaking-name>");
        Console.WriteLine($"ApiKey: {GenerateApiKey()}");
    }

    private static string GenerateApiKey()
    {
        using (var cryptoProvider = new RNGCryptoServiceProvider())
        {
            byte[] secretKeyByteArray = new byte[32]; //256 bit
            cryptoProvider.GetBytes(secretKeyByteArray);
            return Convert.ToBase64String(secretKeyByteArray);
        }
    }
}

```

## softaware.Authentication.Basic

### softaware.Authentication.Basic.AspNetCore

[![Nuget](https://img.shields.io/nuget/v/softaware.Authentication.Basic.AspNetCore)](https://www.nuget.org/packages/softaware.Authentication.Basic.AspNetCore)

Provides an [`AuthenticationHandler`](https://docs.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.authentication.authenticationhandler-1) which supports [Basic](https://en.wikipedia.org/wiki/Basic_access_authentication) authentication in an ASP.NET Core project.

Enable Basic authentication in `Startup.cs` in the `ConfigureServices` method:

```csharp
services.AddTransient<IBasicAuthorizationProvider>(_ => new MemoryBasicAuthenticationProvider(authenticatedApps));

services
    .AddAuthentication(o =>
    {
        o.DefaultScheme = BasicAuthenticationDefaults.AuthenticationScheme;
    })
    .AddBasicAuthentication();
```

If you want to validate usernames and passwords from the basic authentication header more sophisticated than the built-in `MemoryBasicAuthenticationProvider`, just implement and register your own `IBasicAuthorizationProvider`.

Enable Authentication in `Startup.cs` in the `Configure` method:
```csharp
app.UseAuthentication();
```

### softaware.Authentication.Basic.Client

[![Nuget](https://img.shields.io/nuget/v/softaware.Authentication.Basic.Client)](https://www.nuget.org/packages/softaware.Authentication.Basic.Client)

Provides a `DelegatingHandler` for adding an HMAC authorization header to HTTP requests.

Instantiate your `HttpClient` instance with the `BasicAuthenticationDelegatingHandler`.
Make sure, that you don't create new `HttpClient` instances for every request (see also [this blog post](https://aspnetmonsters.com/2016/08/2016-08-27-httpclientwrong/) for details):

```csharp
new HttpClient(new BasicAuthenticationDelegatingHandler(username, password));
```

## softaware.Authentication.SasToken

### softaware.Authentication.SasToken.AspNetCore

[![Nuget](https://img.shields.io/nuget/v/softaware.Authentication.SasToken.AspNetCore)](https://www.nuget.org/packages/softaware.Authentication.SasToken.AspNetCore)

Provides an [`AuthenticationHandler`](https://docs.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.authentication.authenticationhandler-1) which supports Shared Access Signature (SAS) authentication in an ASP.NET Core project.

Enable SAS authentication in `Startup.cs` in the `ConfigureServices` method:

```csharp
services.AddTransient<IKeyProvider>(_ => new MemoryKeyProvider(key));

services
    .AddAuthentication(o =>
    {
        o.DefaultScheme = SasTokenAuthenticationDefaults.AuthenticationScheme;
    })
    .AddSasTokenAuthentication();
```

If you want to retrieve the key for the shared access signature other than from the built-in `MemoryKeyProvider`, you can implement and register your own `IKeyProvider`.

Enable Authentication in `Startup.cs` in the `Configure` method:
```csharp
app.UseAuthentication();
```

To generate an URL with a Shared Access Signature, inject the `SasTokenUrlGenerator` and call the `GenerateSasTokenQueryStringAsync(...)` method for getting the SAS query string or `GenerateSasTokenUriAsync(...)` method to receive the full SAS URI.

#### Token versions

Since `softaware.Authentication.SasToken` 2.0.0, `SasTokenUrlGenerator` issues version 2 tokens (`sv=2`), whose signature covers exactly one path and one set of query parameters.
Version 1 tokens issued by earlier versions are still accepted until they expire. Servers running an earlier version of the library do not accept version 2 tokens, so update the validating side first if the generating and validating applications are deployed separately.

#### Claims from query parameters

`ClaimsQueryParameters` only takes claim values from query parameters that are covered by the signature. With `AllowAdditionalQueryParameters`, pass the claim parameters to the generator so they are listed in `sp`; parameters appended to the URL afterwards are ignored for claims.
