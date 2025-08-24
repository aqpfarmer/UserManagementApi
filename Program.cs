

using Swashbuckle.AspNetCore.SwaggerGen;
using Microsoft.OpenApi.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options => {
    options.SwaggerDoc("v1", new OpenApiInfo { Title = "User API", Version = "v1" });
});

var jwtKey = "YourSuperLongSecretKey1234567890123456"; // Use a secure key in production
var keyBytes = Encoding.UTF8.GetBytes(jwtKey);
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = false,
        ValidateAudience = false,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(keyBytes)
    };
});


var app = builder.Build();

// Auditing middleware: log all incoming requests and outgoing responses
app.Use(async (context, next) =>
{
    // Log incoming request
    Console.WriteLine($"Incoming Request: {context.Request.Method} {context.Request.Path}");
    if (context.Request.ContentLength > 0 && context.Request.Body.CanRead)
    {
        context.Request.EnableBuffering();
        var buffer = new byte[context.Request.ContentLength.Value];
        await context.Request.Body.ReadAsync(buffer, 0, buffer.Length);
        var body = Encoding.UTF8.GetString(buffer);
        Console.WriteLine($"Request Body: {body}");
        context.Request.Body.Position = 0;
    }

    var originalBodyStream = context.Response.Body;
    using var responseBody = new MemoryStream();
    context.Response.Body = responseBody;

    var sw = System.Diagnostics.Stopwatch.StartNew();
    try
    {
        await next();
    }
    catch (Exception ex)
    {
        context.Response.StatusCode = 500;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync($"{{\"error\":\"{ex.Message}\"}}", Encoding.UTF8);
    }
    finally
    {
        sw.Stop();
        responseBody.Seek(0, SeekOrigin.Begin);
        var responseText = new StreamReader(responseBody).ReadToEnd();
        Console.WriteLine($"Outgoing Response: {context.Response.StatusCode} {responseText}");
        responseBody.Seek(0, SeekOrigin.Begin);
        await responseBody.CopyToAsync(originalBodyStream);
        var duration = sw.ElapsedMilliseconds;
        Console.WriteLine($"Request {context.Request.Method} {context.Request.Path} took {duration} ms");
    }
});

app.UseSwagger();
app.UseSwaggerUI();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();


