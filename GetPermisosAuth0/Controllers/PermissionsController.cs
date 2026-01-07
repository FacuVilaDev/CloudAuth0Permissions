using Auth0.ManagementApi;
using Auth0.ManagementApi.Models;
using Auth0.ManagementApi.Paging;
using Microsoft.AspNetCore.Mvc;
using System.Text.Json.Serialization;
using System.Collections.Concurrent;

namespace GetPermisosAuth0.Controllers
{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public enum ApiEnvironment
    {
        LOCAL,
        DEV,
        DEV2,
        TEST,
        STG,
        DEMO,
        PROD
    }

    [ApiController]
    [Route("api/[controller]")]
    public class PermissionsController : ControllerBase
    {
        private readonly IManagementApiClient _managementApiClient;

        private static readonly Dictionary<string, string> _envIdentifierMap = new(StringComparer.OrdinalIgnoreCase)
        {
            { "LOCAL", "http://localhost:5888/" },
            { "DEV", "https://smartfran-cloud-catalog-dev.azurewebsites.net/" },
            { "DEV2", "https://smartfran-cloud-catalog-dev2.azurewebsites.net/" },
            { "TEST", "https://smartfran-cloud-catalog.azurewebsites.net/" },
            { "STG", "https://smartfran-cloud-catalog-stg.azurewebsites.net/" },
            { "DEMO", "https://smartfran-cloud-catalog-demo.azurewebsites.net/" },
            { "PROD", "smartfran-cloud-prod" }
        };

        private static readonly ConcurrentDictionary<string, HashSet<string>> _permissionCache = new();

        public PermissionsController(IManagementApiClient managementApiClient)
        {
            _managementApiClient = managementApiClient;
        }

        [HttpGet("role/{roleId}")]
        public async Task<IActionResult> GetPermissionsForRole(
            [FromRoute] string roleId,
            [FromQuery] ApiEnvironment? env)
        {
            var todosLosPermisos = await GetAllPermissionsForRole(roleId);

            if (todosLosPermisos == null)
                return NotFound(new { message = $"El rol con ID '{roleId}' no fue encontrado." });

            List<Permission> permisosParaDevolver;

            if (!env.HasValue)
                permisosParaDevolver = todosLosPermisos;
            else
            {
                if (!_envIdentifierMap.TryGetValue(env.Value.ToString(), out var targetIdentifier))
                {
                    return BadRequest(new { message = $"El entorno '{env}' no es válido." });
                }
                else
                {
                    permisosParaDevolver = todosLosPermisos
                        .Where(p => p.Identifier.Equals(targetIdentifier, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                }
            }

            var totalCount = permisosParaDevolver.Count;

            var response = new
            {
                totalCount = totalCount,
                permissions = permisosParaDevolver
            };

            return Ok(response);
        }

        [HttpPut("role/{roleId}")]
        public async Task<IActionResult> UpdatePermissionsForRole(
            [FromRoute] string roleId,
            [FromQuery] ApiEnvironment env,
            [FromBody] UpdatePermissionsRequest request,
            [FromQuery] bool removeOldPermissions = true)
        {
            if (!_envIdentifierMap.TryGetValue(env.ToString(), out var targetIdentifier))
                return BadRequest(new { message = $"El entorno '{env}' no es válido." });

            HashSet<string> definedPermissions;
            try
            {
                definedPermissions = await GetDefinedPermissionsAsync(targetIdentifier);
            }
            catch (Exception ex)
            {
                return StatusCode(500, new { message = ex.Message });
            }

            var validPermissions = new List<string>();
            var invalidPermissions = new List<string>();

            foreach (var pName in request.PermissionNames)
            {
                if (definedPermissions.Contains(pName))
                    validPermissions.Add(pName);
                else
                    invalidPermissions.Add(pName);
            }

            var todosLosPermisos = await GetAllPermissionsForRole(roleId);
            if (todosLosPermisos == null)
                return NotFound(new { message = $"El rol con ID '{roleId}' no fue encontrado." });

            var permissionsToRemove = todosLosPermisos
                .Where(p => p.Identifier.Equals(targetIdentifier, StringComparison.OrdinalIgnoreCase))
                .ToList();

            var addRequest = new AssignPermissionsRequest
            {
                Permissions = validPermissions.Select(name => new PermissionIdentity
                {
                    Name = name,
                    Identifier = targetIdentifier
                }).ToList()
            };

            try
            {
                int removedCount = 0;

                if (removeOldPermissions)
                {
                    var removeRequest = new AssignPermissionsRequest
                    {
                        Permissions = permissionsToRemove.Select(p => new PermissionIdentity
                        {
                            Name = p.Name,
                            Identifier = p.Identifier
                        }).ToList()
                    };

                    if (removeRequest.Permissions.Any())
                    {
                        await _managementApiClient.Roles.RemovePermissionsAsync(roleId, removeRequest);
                        removedCount = removeRequest.Permissions.Count;
                    }
                }

                if (addRequest.Permissions.Any())
                    await _managementApiClient.Roles.AssignPermissionsAsync(roleId, addRequest);

                return Ok(new
                {
                    roleId = roleId,
                    environment = env.ToString(),
                    identifier = targetIdentifier,
                    permissionsRemoved = removedCount,
                    permissionsAdded = addRequest.Permissions.Count,
                    invalidPermissionsEncountered = invalidPermissions
                });
            }
            catch (Exception ex)
            {
                return StatusCode(500, $"Error al actualizar permisos en Auth0: {ex.Message}");
            }
        }

        [HttpDelete("role/{roleId}")]
        public async Task<IActionResult> ClearPermissionsForRoleInEnvironment(
            [FromRoute] string roleId,
            [FromQuery] ApiEnvironment env)
        {
            if (!_envIdentifierMap.TryGetValue(env.ToString(), out var targetIdentifier))
                return BadRequest(new { message = $"El entorno '{env}' no es válido." });

            var todosLosPermisos = await GetAllPermissionsForRole(roleId);
            if (todosLosPermisos == null)
                return NotFound(new { message = $"El rol con ID '{roleId}' no fue encontrado." });

            var permissionsToRemove = todosLosPermisos
                .Where(p => p.Identifier.Equals(targetIdentifier, StringComparison.OrdinalIgnoreCase))
                .ToList();

            var removeRequest = new AssignPermissionsRequest
            {
                Permissions = permissionsToRemove.Select(p => new PermissionIdentity
                {
                    Name = p.Name,
                    Identifier = p.Identifier
                }).ToList()
            };

            try
            {
                int removedCount = 0;
                if (removeRequest.Permissions.Any())
                {
                    await _managementApiClient.Roles.RemovePermissionsAsync(roleId, removeRequest);
                    removedCount = removeRequest.Permissions.Count;
                }

                return Ok(new
                {
                    roleId = roleId,
                    environment = env.ToString(),
                    identifier = targetIdentifier,
                    permissionsRemoved = removedCount
                });
            }
            catch (Exception ex)
            {
                return StatusCode(500, $"Error al borrar permisos en Auth0: {ex.Message}");
            }
        }

        private async Task<List<Permission>?> GetAllPermissionsForRole(string roleId)
        {
            var todosLosPermisos = new List<Permission>();
            var page = 0;
            var perPage = 100;
            IPagedList<Permission> permisosDeLaPagina;

            do
            {
                var paginationInfo = new PaginationInfo(pageNo: page, perPage: perPage, includeTotals: false);
                try
                {
                    permisosDeLaPagina = await _managementApiClient.Roles.GetPermissionsAsync(roleId, paginationInfo);
                    if (permisosDeLaPagina.Any())
                        todosLosPermisos.AddRange(permisosDeLaPagina);
                    page++;
                }
                catch (Exception ex)
                {
                    if (ex.Message.Contains("does not exist"))
                        return null;
                    throw;
                }
            }
            while (permisosDeLaPagina.Count == perPage);

            return todosLosPermisos;
        }

        private async Task<HashSet<string>> GetDefinedPermissionsAsync(string identifier)
        {
            if (_permissionCache.TryGetValue(identifier, out var permissions))
                return permissions;

            ResourceServer resourceServer;
            try
            {
                var allResourceServers = await _managementApiClient.ResourceServers.GetAllAsync();
                resourceServer = allResourceServers.FirstOrDefault(rs => rs.Identifier == identifier);
            }
            catch (Exception ex)
            {
                throw new Exception($"Error al obtener resource servers: {ex.Message}. Asegúrate que el M2M Client tenga el scope 'read:resource_servers'.", ex);
            }

            if (resourceServer == null)
                throw new Exception($"No se encontró un Resource Server con el identifier: {identifier}");

            var definedPermissions = resourceServer.Scopes.Select(s => s.Value).ToHashSet();
            _permissionCache.TryAdd(identifier, definedPermissions);

            return definedPermissions;
        }
    }

    public class UpdatePermissionsRequest
    {
        public List<string> PermissionNames { get; set; } = new();
    }
}