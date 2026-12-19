# Knocker

Knocker is a self-hosted access control service for homelabs. An authenticated HTTP request (a **knock**) grants an IP address temporary access to selected services. You can knock from Android, a browser, the command line, or GNOME.

## Integrations

- **[Firewall mode](#firewalld-integration)** works without a reverse proxy. Knocker adds timed firewalld rules for configured TCP or UDP ports on the host. Use it for SSH, game servers, or other services. These rules do not cover ports published directly by Docker.
- **[Reverse proxy mode](#use-knocker-with-a-reverse-proxy)** works without firewalld. Your proxy asks Knocker whether to forward each protected HTTP request. Examples include [Caddy](https://caddyserver.com/docs/caddyfile/directives/forward_auth) (`forward_auth`), [Traefik](https://doc.traefik.io/traefik/middlewares/http/forwardauth/) (`ForwardAuth`), and [Nginx](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) (with the `auth_request` module).

The repository includes a tested Caddy example. For other proxies, configure an authorization subrequest to `GET /verify` and verify that Knocker sees the correct client IP.

Access applies to the source IP. Devices sharing a public IP can share the same grant, so keep service authentication enabled.

## Features

*   **API Key Authentication**: Secure your knock endpoint with multiple, configurable API keys.
*   **Configurable TTL**: Each API key can have its own Time-To-Live (TTL), defining how long a whitelisted IP remains active.
*   **Remote Whitelisting**: Grant specific admin keys permission to whitelist any IP or CIDR range, not just their own.
*   **Static IP/CIDR Whitelisting**: Always allow certain IP addresses or ranges to bypass the dynamic whitelist.
*   **Host-Scoped Exclusion**: Keep intentionally public paths scoped to the correct virtual host.
*   **IPv6 First-Class Citizen**: Full support for IPv6 and IPv4 in whitelisting, trusted proxies, and Docker networking.
*   **Secure by Default**: Built-in protection against IP spoofing via a trusted proxy mechanism.
*   **Optional Interactive API Docs**: Generate Swagger UI, ReDoc, and OpenAPI JSON on demand when documentation is explicitly enabled.
*   **Firewalld Integration**: Advanced firewall control with timed rules that automatically expire based on TTL. Creates dynamic firewall rules using firewalld rich rules for enhanced security. (Optional, requires root container access)

## CI/CD

This project uses GitHub Actions for continuous integration and deployment.

*   **CI (`tests.yml`)**: Every pull request runs Python checks and two independent Docker Compose integration jobs: Caddy authentication and real FirewallD packet filtering over IPv4/IPv6 and TCP/UDP. See [TESTING.md](TESTING.md).
*   **Docker Publish (`docker-publish.yml`)**: Validates pull requests with read-only permissions and publishes signed multi-arch Docker images only from non-PR events. The Dockerfile copies `uv` from an official digest-pinned image.
    - On push to `main` → `ghcr.io/fariszr/knocker:main` (rolling development)
    - On stable version tags (`v2.0.0`) → `:latest`, `:v2.0.0`, `:2.0.0`, `:2.0`, `:2`, `:v2`
*   **Release Workflow (`release.yml`)**: Pushing a version tag creates a GitHub release. A matching file in `docs/releases/` supplies the release notes (for example, [v2.0.0](releases/v2.0.0.md)). For other versions, the workflow uses GitHub-generated notes with installation instructions.

## Deployment

This project is designed to be deployed as a set of Docker containers using the provided `docker-compose.yml` file. It uses the pre-built docker images with support for AMD64, Arm64 and risc-v.
### 1. Prerequisites
    *   Docker and Docker Compose installed.
    *   A server reachable by your clients. In firewall mode, Knocker needs access to firewalld on the host that filters the traffic.
    *   (Optional) Firewalld installed and running on the host for advanced firewall integration.

2.  **Configuration**:
    *   Rename `knocker.example.yaml` to `knocker.yaml`.
    *   Add at least one secure, random API key to `knocker.yaml`; the example intentionally contains no usable defaults.
    *   If you use a proxy, review the `trusted_proxies` list in `knocker.yaml`: it must contain **only the reverse proxy's own address(es)** (`/32` / `/128`), never its subnet. Trusting a subnet would let any container on that network claim any client identity via `X-Forwarded-For`. Pin the proxy with `ipv4_address` / `ipv6_address` (see the commented-out `caddy` service in `docker-compose.yml`) and mirror those exact addresses here.
    *   (Optional) Enable interactive documentation by setting `documentation.enabled: true` (it is disabled by default).
    *   (Optional) Configure firewalld integration by setting `firewalld.enabled: true` and adjusting the related settings. **Note**: This requires the container to run as root.
    *   Only the optional Caddy example requires a `Caddyfile`.

3.  **Run the Service**:
    ```bash
    docker compose up -d
    ```
    The supplied Compose file starts Knocker. The example Caddy service is commented out. Enable it only if you want to use that example.

## Configuration (`knocker.yaml`)

The service is configured entirely through the `knocker.yaml` file, an example config with all the option is in [knocker.example.yaml](./knocker.example.yaml)

## Use Knocker with a Reverse Proxy

Configure the proxy to send a `GET /verify` authorization request before forwarding a protected request. A `200 OK` response allows the request. A `401 Unauthorized` response denies it. Forward the real client IP and restrict `server.trusted_proxies` to the proxy’s exact addresses.

### Caddy Integration

This example uses Caddy’s `forward_auth` directive.

1.  **Define a Reusable Snippet**: It's best practice to define a snippet in your `Caddyfile` for the auth check.

2.  **Protect Your Services**: Import the snippet for any service you want to protect.

**Example `Caddyfile`**:

```caddyfile
# Caddyfile

# Define a reusable snippet for the knock-knock check.
# It points to the knocker service using Docker's internal DNS.
(knocker_auth) {
  forward_auth knocker:8000 {
    uri /verify
  }
}

# The public endpoint for performing the knock.
# Make sure this domain points to your Caddy server's IP.
knock.your-domain.com {
  reverse_proxy knocker:8000
}

# An example protected service.
jellyfin.your-domain.com {
  import knocker_auth  # Apply the forward_auth check
  reverse_proxy jellyfin_service_name:8096
}
```
### Userland-proxy related issues

If you are enabling knocking for IPs behind tailscale or other IPs, you may face issues due to how userland-proxy works, you may get different request IP from the actual ip address.

Disabling Userland-proxy should fix it, but make sure to test your setup.
You may also use host networking.

### Authorization Failures

When a user is not whitelisted, Caddy's `forward_auth` directive will return a `401 Unauthorized` response with an empty body. 

**Important Note**: Caddy's `handle_errors` directive does **not** work with `forward_auth` responses. The error response comes directly from the authentication service (knocker), not from Caddy itself, so `handle_errors` cannot intercept or modify these responses.

If you need custom error pages for unauthorized access, you have a few alternatives:

*   **Modify the knocker service**: Update the `/verify` endpoint to return custom HTML content in 401 responses (requires code changes).
*   **Use a different approach**: Instead of `forward_auth`, you could implement authorization at the application level.
*   **Accept the default**: Use the standard 401 response for unauthorized access.

**Example of the standard behavior**:
```caddyfile
jellyfin.your-domain.com {
  import knocker_auth  # This will return empty 401 responses for unauthorized users
  reverse_proxy jellyfin_service_name:8096
}
```

## FirewallD Integration

Knocker provides advanced firewall integration through firewalld, creating dynamic, time-based firewall rules that automatically expire based on the TTL specified in knock requests. This feature operates at the network level, allowing you to use knocker for non-http services like ssh or game servers.

### Why FirewallD?

FirewallD was chosen for the ability to separates the cli interface from the daemon. This allows Knocker to control firewalld from within a Docker container by mounting the system's D-Bus socket, and also FirewallD is the only firewall that integrates correctly with docker, meaning docker doesn't just ignore it's rules like UFW.
https://docs.docker.com/engine/network/packet-filtering-firewalls/#integration-with-firewalld

### How It Works

1. **Creates a dedicated firewalld zone** with high priority
2. **Adds DROP/REJECT rules** for monitored ports to block unauthorized access
3. **Dynamically adds ALLOW rules** for whitelisted IPs that override the blocking rules
4. **Automatically expires rules** based on TTL using firewalld's timeout mechanism
5. **Recovers rules on startup** by comparing whitelist.json with active firewalld rules

### Enabling FirewallD Integration

1. **Prerequisites**:
   - FirewallD installed and running on the host system
   - Docker container must run as root for D-Bus access

2. **Configuration** in `knocker.yaml`:
   ```yaml
   firewalld:
     enabled: true
     zone_name: "knocker"
     zone_priority: -100  # Higher priority (negative = higher)
     monitored_ports:
       - port: 80
         protocol: tcp
       - port: 443
         protocol: tcp
       - port: 22
         protocol: tcp
     monitored_ips:
       - "0.0.0.0/0"    # All IPv4 (requires /0 suffix)
       - "::/0"          # All IPv6 (requires /0 suffix)
   ```

3. **Docker Configuration**:
   ```yaml
   services:
     knocker:
       user: "0:0"  # Run as root
       cap_add:
         - NET_ADMIN
       volumes:
         - /var/run/dbus/system_bus_socket:/var/run/dbus/system_bus_socket:ro
   ```

### Testing and Troubleshooting

Monitor active rules:
```bash
# Check knocker zone
firewall-cmd --zone=knocker --list-all

# View rich rules
firewall-cmd --zone=knocker --list-rich-rules

# Monitor rule changes
journalctl -u firewalld -f
```

For detailed configuration, architecture, and troubleshooting information, see the complete [FirewallD Integration Guide](./docs/FIREWALLD_INTEGRATION.md).

## API Usage

### `/knock` (POST)

This endpoint validates an API key and whitelists an IP.

*   **Headers**:
    *   `X-Api-Key`: Your secret API key.

*   **Body (Optional)**:
    *   To whitelist a remote IP/CIDR (requires `allow_remote_whitelist: true`):
        ```json
        {"ip_address": "YOUR_TARGET_IP_OR_CIDR"}
        ```

*   **Example (Whitelisting your own IP)**:
    ```bash
    curl -i -H "X-Api-Key: YOUR_SECRET_KEY" https://knock.your-domain.com/knock
    ```

*   **Success Response (`200 OK`)**:
    ```json
    {
      "whitelisted_entry": "1.2.3.4",
      "expires_at": 1672534800,
      "expires_in_seconds": 3600
    }
    ```

### `/verify` (GET)

A reverse proxy calls this endpoint to check whether the client IP is allowed. It returns `200 OK` on success and `401 Unauthorized` on failure.

Check the forwarded client IP, host, and URI against your proxy configuration before enabling access.

## Tests
The project includes a full test suite

### Unit tests
To run the tests locally:

1.  **Install Dependencies**:
    ```bash
    uv sync --all-groups
    ```

2.  **Run Pytest**:
    ```bash
    uv run pytest
    ```

### Integration Tests
Run `bash dev/test.sh linux` for the complete suite matching GitHub Actions, or
`bash dev/test.sh` for Python checks and both isolated integration suites only.
`dev/docker-compose.firewalld-ci.yml` runs container-local FirewallD and D-Bus;
`dev/docker-compose.ci.yml` runs Caddy authentication tests. Both run on every PR
without host ports or host D-Bus. The original host FirewallD Bash suite under
`dev/docker-compose.yml` and `dev/firewalld_integration_test.sh` also runs on every
PR, on its own disposable Linux runner. The required gate needs every suite to pass.
See [TESTING.md](TESTING.md) for individual commands and requirements.

## Docs

Interactive documentation endpoints (`/docs`, `/redoc`, `/openapi.json`) are disabled by default. To expose them, set the following in `knocker.yaml`:

```yaml
documentation:
  enabled: true
  openapi_output_path: "openapi.json"
```

The production container starts `src.main:create_app` as a Uvicorn factory, so these routes are selected declaratively for each app instance before requests are served. When documentation is disabled (default), the routes are not registered and any previously generated schema file is deleted during the explicit startup export step to prevent stale artifacts.

For a formal API specification and a summary of the architectural choices, please see the [documentation](./docs/).
