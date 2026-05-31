using IdentityApi.Models;
using IdentityApi.Services;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace IdentityApi.Controllers;

[ApiController]
[Route("api/users")]
public class UsersController : ControllerBase
{
    private readonly UserStore _store;
    public UsersController(UserStore store) => _store = store;

    [HttpPost("register")]
    public IActionResult Register([FromBody] RegisterRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Username) ||
            string.IsNullOrWhiteSpace(req.Email) ||
            string.IsNullOrWhiteSpace(req.Password))
            return BadRequest(new { error = "username, email, and password are required" });

        if (req.Password.Length < 6)
            return BadRequest(new { error = "Password must be at least 6 characters" });

        var user = new User
        {
            Username = req.Username,
            Email = req.Email,
            PasswordHash = PasswordHasher.Hash(req.Password),
        };

        if (!_store.TryAdd(user))
            return Conflict(new { error = "Email already registered" });

        // BUG 1: returns 200 instead of 201 — register_user_returns_201 will fail
        return Ok(new { id = user.Id, username = user.Username, email = user.Email });
    }

    [HttpGet("me")]
    public IActionResult Me()
    {
        // BUG 3: no auth check — always returns 200 with dummy data
        // protected_route_returns_401_without_token will fail
        return Ok(new { id = Guid.Empty, username = "guest", email = "guest@example.com", roles = new[] { "user" } });
    }
}
