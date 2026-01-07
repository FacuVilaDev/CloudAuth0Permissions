using Auth0.AuthenticationApi;
using Auth0.AuthenticationApi.Models;
using Auth0.ManagementApi;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var auth0Domain = builder.Configuration["Auth0:Domain"];
var clientId = builder.Configuration["Auth0:ClientId"];
var clientSecret = builder.Configuration["Auth0:ClientSecret"];

if (string.IsNullOrEmpty(auth0Domain) || string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret))
{
    throw new InvalidOperationException("Auth0:Domain, Auth0:ClientId, o Auth0:ClientSecret no están configurados.");
}

var authApiClient = new AuthenticationApiClient(new Uri($"https://{auth0Domain}"));
var tokenRequest = new ClientCredentialsTokenRequest()
{
    ClientId = clientId,
    ClientSecret = clientSecret,
    Audience = $"https://{auth0Domain}/api/v2/"
};

var tokenResponse = await authApiClient.GetTokenAsync(tokenRequest);

builder.Services.AddSingleton<IManagementApiClient>(new ManagementApiClient(
    tokenResponse.AccessToken,
    new Uri($"https://{auth0Domain}/api/v2/")
));

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();

app.Run();