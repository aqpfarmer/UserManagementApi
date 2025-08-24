using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using System.Security.Cryptography;
using System.Text;
using System.Linq;
using UserManagementApi;

using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

[ApiController]
[Route("[controller]")]
public class UsersController : ControllerBase
{
    private IActionResult ErrorResponse(string message, int statusCode = 400)
    {
        return StatusCode(statusCode, new { error = message });
    }


    private static bool VerifyPassword(string password, string storedHash)
    {
        var parts = storedHash.Split(':');
        if (parts.Length != 2) return false;
        var salt = Convert.FromBase64String(parts[0]);
        var hash = Convert.FromBase64String(parts[1]);
        using var deriveBytes = new Rfc2898DeriveBytes(password, salt, 10000, HashAlgorithmName.SHA256);
        var testHash = deriveBytes.GetBytes(32);
        return testHash.SequenceEqual(hash);
    }

    [Authorize]
    [HttpGet]
    public IActionResult GetAllUsers()
    {
        return Ok(UserStore.Users.Values);
    }

    [AllowAnonymous]
    [HttpGet("{username}")]
    public IActionResult GetUser(string username)
    {
        if (UserStore.Users.TryGetValue(username, out var user))
            return Ok(user);
        return ErrorResponse("User not found.", 404);
    }

    [AllowAnonymous]
    [HttpPost]
    public IActionResult CreateUser([FromBody] User user)
    {
        if (string.IsNullOrWhiteSpace(user.Username))
            return ErrorResponse("Username is required.");
        var password = user.PasswordHash;
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6)
            return ErrorResponse("Password is required and must be at least 6 characters.");
        if (string.IsNullOrWhiteSpace(user.Email) || !user.Email.Contains("@") || !user.Email.Contains("."))
            return ErrorResponse("A valid email is required.");

        var passwordHash = UserManagementApi.User.HashPassword(password);
        var userToStore = new User(user.Username, passwordHash, user.Email);
        if (!UserStore.Users.TryAdd(user.Username, userToStore))
            return ErrorResponse($"User '{user.Username}' already exists.", 409);
        return Created($"/users/{user.Username}", userToStore);
    }

    [Authorize]
    [HttpPut("{username}")]
    public IActionResult UpdateUser(string username, [FromBody] User updatedUser)
    {
        if (string.IsNullOrWhiteSpace(updatedUser.Username))
            return ErrorResponse("Username is required.");
        var password = updatedUser.PasswordHash;
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6)
            return ErrorResponse("Password is required and must be at least 6 characters.");
        if (string.IsNullOrWhiteSpace(updatedUser.Email) || !updatedUser.Email.Contains("@") || !updatedUser.Email.Contains("."))
            return ErrorResponse("A valid email is required.");

        var passwordHash = UserManagementApi.User.HashPassword(password);
        var userToStore = new User(username, passwordHash, updatedUser.Email);
        if (!UserStore.Users.ContainsKey(username))
            return ErrorResponse("User not found.", 404);
        UserStore.Users[username] = userToStore;
        return Ok(userToStore);
    }

    [Authorize]
    [HttpDelete("{username}")]
    public IActionResult DeleteUser(string username)
    {
        if (UserStore.Users.TryRemove(username, out var removed))
            return Ok(removed);
        return ErrorResponse("User not found.", 404);
    }

    public class PasswordVerifyRequest {
        public string? Username { get; set; }
        public string? Password { get; set; }
    }

    [Authorize]
    [HttpPost("{username}/verify")]
    public IActionResult VerifyPasswordEndpoint(string username, [FromBody] PasswordVerifyRequest req)
    {
        if (req == null || string.IsNullOrWhiteSpace(req.Password))
            return ErrorResponse("Password is required in the request body.");
        if (!UserStore.Users.TryGetValue(username, out var user))
            return ErrorResponse("User not found.", 404);
        bool isValid = VerifyPassword(req.Password, user.PasswordHash);
        return Ok(new { username, valid = isValid });
    }

    [AllowAnonymous]
    [HttpPost("login")]
    public IActionResult Login([FromBody] PasswordVerifyRequest req)
    {
        var username = req?.Username ?? "";
        var password = req?.Password ?? "";
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return ErrorResponse("Username and password required.");
        if (!UserStore.Users.TryGetValue(username, out var user))
            return ErrorResponse("User not found.", 404);
        if (!VerifyPassword(password, user.PasswordHash))
            return ErrorResponse("Invalid password.", 401);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, username),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("YourSuperLongSecretKey1234567890123456"));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            claims: claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: creds
        );
        var tokenString = new JwtSecurityTokenHandler().WriteToken(token);
        return Ok(new { token = tokenString });
    }
}
