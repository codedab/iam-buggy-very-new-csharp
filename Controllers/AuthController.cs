using IdentityApi.Models;
using IdentityApi.Services;
using Microsoft.AspNetCore.Mvc;

namespace IdentityApi.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly UserStore _store;
    private readonly TokenService _tokens;

    public AuthController(UserStore store, TokenService tokens)
    {
        _store = store;
        _tokens = tokens;
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
            return BadRequest(new { error = "email and password are required" });

        var user = _store.FindByEmail(req.Email);

        // BUG 4: no password verification — any password returns 200
        // invalid_credentials_rejected will fail (returns 200 instead of 401)
        if (user == null)
            return Unauthorized(new { error = "Invalid credentials" });

        var token = _tokens.GenerateToken(user);

        // BUG 2: returns "access_token" instead of "token"
        // login_returns_token will fail (evaluator expects "token" key)
        return Ok(new { access_token = token });
    }
}
