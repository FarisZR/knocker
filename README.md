<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/6da4a642-a564-4524-874d-6041a36a6b43" />

# Knocker

Knocker is a self-hosted access control service for homelabs. An authenticated HTTP request (a **knock**) grants an IP address temporary access to selected services. You can knock from Android, a browser, the command line, or GNOME.

## Integrations

- **[Firewall mode](#firewalld-integration)** works without a reverse proxy. Knocker adds timed firewalld rules for configured TCP or UDP ports on the host. Use it for SSH, game servers, or other services. These rules do not cover ports published directly by Docker.
- **[Reverse proxy mode](#use-knocker-with-a-reverse-proxy)** works without firewalld. Your proxy asks Knocker whether to forward each protected HTTP request. Examples include [Caddy](https://caddyserver.com/docs/caddyfile/directives/forward_auth) (`forward_auth`), [Traefik](https://doc.traefik.io/traefik/middlewares/http/forwardauth/) (`ForwardAuth`), and [Nginx](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) (with the `auth_request` module).

The repository includes a tested Caddy example. For other proxies, configure an authorization subrequest to `GET /verify` and verify that Knocker sees the correct client IP.

Access applies to the source IP. Devices sharing a public IP can share the same grant, so keep service authentication enabled.

## Features

- **API Key Authentication**: Secure your knock endpoint with multiple, configurable API keys.
- **Configurable TTL**: Each API key can have its own Time-To-Live (TTL), defining how long a whitelisted IP remains active.
- **Remote Whitelisting**: Grant specific admin keys permission to whitelist any IP or CIDR range, not just their own.
- **Static IP/CIDR Whitelisting**: Always allow certain IP addresses or ranges to bypass the dynamic whitelist.
- **Host-Scoped Exclusion**: Keep intentionally public paths scoped to the correct virtual host.
- **IPv6 First-Class Citizen**: Full support for IPv6 and IPv4 in whitelisting, trusted proxies, and Docker networking.
- **Firewalld Integration**: Advanced firewall control with timed rules that automatically expire based on TTL. Creates dynamic firewall rules using firewalld rich rules for enhanced security. (Optional, requires root container access)

### Knocker Clients

[Compare clients and install Knocker](https://knocker.fariszr.com/#clients). [Website development guide](docs/website.md).

- [Knocker Web](https://knocker.fariszr.com/web/) runs in your browser and can renew access on launch. [Host the client yourself](https://github.com/FarisZR/knocker-web).
- [Knocker-CLI](https://github.com/FarisZR/knocker-cli)
  A cli written in go with support for background knocks.
- [Knocker-gnome](https://github.com/FarisZR/Knocker-gnome) a gnome extension built on top of the Knocker-cli.
- [Knocker-app](https://github.com/FarisZR/knocker-app) an android app with extensive background knock support, so you never lose access.

## Deployment

This project is designed to be deployed as a Docker container using the provided `docker-compose.yml` file. It uses the pre-built docker images with support for AMD64, ARMv8 and ARMv7

### Docker Image Tags

Knocker provides different image tags for different use cases:

- `latest`  Latest stable release (recommended for production)
- `v2.0.0`  Specific release (pinned version)
- `v2`  Latest release in the v2 series
- `main` Development branch (rolling updates, may be unstable)

See the [v2 release notes and upgrade guide](docs/releases/v2.0.0.md) when upgrading from v1.

#### Registeries

- oci.fariszr.com (quay.io)
- ghcr.io

### 1. Prerequisites

-   Docker and Docker Compose installed.
-   A server reachable by your clients. In firewall mode, Knocker needs access to firewalld on the host that filters the traffic.
-   (Optional) Firewalld 2.0+ installed and running on the host for advanced firewall integration.

1.  **Configuration**:
    - Rename `knocker.example.yaml` to `knocker.yaml`.
    - Add at least one secure, random API key to `knocker.yaml`; the example intentionally contains no usable defaults.
    - If you use a proxy, review the `trusted_proxies` list in `knocker.yaml`: it must contain **only the reverse proxy's own address(es)**, not its subnet. Because knocker only trusts `X-Forwarded-For` from a listed peer, a whole-subnet entry (e.g. `172.16.238.0/24`) turns *every* container on that network into an identity authority -- any one of them could claim any client IP, or whitelist arbitrary addresses with a regular key. Docker doesn't assign stable container IPs by default, so pin the proxy with `ipv4_address` / `ipv6_address` (see the commented-out `caddy` service in `docker-compose.yml`) and list those exact `/32` and `/128` addresses.
    - Keep `whitelist.storage_path` under the app working directory, `/data`, or `/tmp`.
    - (Optional) Configure firewalld integration by setting `firewalld.enabled: true` and adjusting the related settings. **Note**: This requires the container to run as root.

2.  **Run the Service**:
    ```bash
    docker compose up -d
    ```
    The supplied Compose file starts Knocker. The example Caddy service is commented out. Enable it only if you want to use that example.

## Use Knocker with a Reverse Proxy

Configure the proxy to send a `GET /verify` authorization request before forwarding a protected request. A `200 OK` response allows the request. A `401 Unauthorized` response denies it. Forward the real client IP and restrict `server.trusted_proxies` to the proxy’s exact addresses.

### Reverse proxy request flow

```mermaid
sequenceDiagram
    participant User
    participant Proxy as Reverse proxy
    participant Knocker
    participant Service as Protected Service

    User->>Proxy: HTTP request to protected service
    Proxy->>Knocker: GET /verify (copies X-Forwarded-For)
    Knocker-->>Knocker: check always_allowed_ips / excluded_paths / whitelist
    alt IP whitelisted
        Knocker-->>Proxy: 200 OK (empty body)
        Proxy->>Service: forward request
        Service-->>Proxy: 200 OK
        Proxy-->>User: 200 OK
    else IP not whitelisted
        Knocker-->>Proxy: 401 Unauthorized (empty body)
        Proxy-->>User: 401 Unauthorized
    end

    Note over User,Knocker: Performing a "knock" (to add whitelist entry)
    User->>Knocker: POST /knock (X-Api-Key, optional ip_address, ttl)
    Knocker->>Knocker: validate API key, determine client IP
    Knocker->>Knocker: update whitelist.json with expiry
    Knocker-->>User: 200 OK (whitelisted_entry, expires_at, expires_in_seconds)
```

### Caddy

Caddy has the `forward_auth` directive to check connections using an auth endpoint.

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
  request_body {
    max_size 4KB
  }
  reverse_proxy knocker:8000
}

# An example protected service.
jellyfin.your-domain.com {
  import knocker_auth  # Apply the forward_auth check
  reverse_proxy jellyfin_service_name:8096
}
```

#### Caddy authorization failures

When a user is not whitelisted, Caddy's `forward_auth` directive will return a `401 Unauthorized` response with an empty body. 

**Important Note**: Caddy's `handle_errors` directive does **not** work with `forward_auth` responses. The error response comes directly from the authentication service (knocker), not from Caddy itself, so `handle_errors` cannot intercept or modify these responses.

## FirewallD Integration

Knocker provides advanced firewall integration through firewalld, creating dynamic, time-based firewall rules that automatically expire based on the TTL specified in knock requests. This feature operates at the network level, allowing you to use knocker for non-http services like ssh or game servers.

### Sequence diagram (firewalld)

```mermaid
sequenceDiagram
    participant Client as User
    participant Firewall as Firewalld (knocker zone)
    participant Knocker
    participant Service as Protected Service (port 22)

    Note over Client,Firewall: Initial state — monitored port is blocked by default
    Client->>Firewall: TCP SYN to Service:22
    Firewall-->>Client: DROP (no response)

    Note over Client,Knocker: User performs a knock to whitelist their IP
    Client->>Knocker: POST /knock (X-Api-Key, optional ip_address, ttl)
    Knocker->>Knocker: validate API key & determine client IP
    Knocker->>Firewall: add rich accept rule for client IP on port 22 with timeout
    Firewall-->>Knocker: success

    Note over Firewall,Client: New rule overrides DROP due to higher priority
    Client->>Firewall: TCP SYN to Service:22
    Firewall->>Service: forward packet
    Service-->>Client: TCP SYN-ACK (connection established)
    Knocker->>Knocker: update whitelist.json with expiry
```

Knocker requires FirewallD 2.0+ due to dependency on the zone priority feature.
It's available in Debian 13, Ubuntu 24.04 LTS and other recent stable distros.

### Why FirewallD?

FirewallD was chosen for the ability to separates the cli interface from the daemon. This allows Knocker to control firewalld from within a Docker container by mounting the system's D-Bus socket, and FirewallD also has support for timed rules, so knocker rules automatically expire by the end of the TTL.

**FIREWALLD WILL NOT WORK WITH DOCKER PUBLISHED PORTS**, check [this issue](https://github.com/FarisZR/knocker/issues/17) for more details

### How It Works

1. **Creates a dedicated firewalld zone** with high priority
2. **Adds DROP/REJECT rules** for monitored ports to block unauthorized access
3. **Dynamically adds ALLOW rules** for whitelisted IPs that override the blocking rules
4. **Automatically expires rules** based on TTL using firewalld's timeout mechanism
5. **Recovers rules on startup** by comparing whitelist.json with active firewalld rules

### Enabling FirewallD Integration

1. **Prerequisites**
   - FirewallD 2.0+ installed and running on the host system
   - Docker container must run as root for D-Bus access

2. **Configuration**

  - enable FirewallD in the knocker.yaml config, settings are already available in the [example config](./knocker.example.yaml)
  - Mount the Dbus socket into the docker container, and make sure it runs as root, the required entires are commented out in the [docker-compose.yml](./docker-compose.yml) file.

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

## Userland-proxy related issues

If you are enabling knocking for IPs behind tailscale or other IPs, you may face issues due to how userland-proxy works, you may get different request IP from the actual ip address.

Disabling Userland-proxy should fix it, but make sure to test your setup.
You could also use host networking.

## API Usage

### `/knock` (POST)

This endpoint validates an API key and whitelists an IP.

- **Headers**:
    - `X-Api-Key`: Your secret API key.

- **Body (Optional)**:
    - To whitelist a remote IP/CIDR (requires `allow_remote_whitelist: true`):
        ```json
        {"ip_address": "YOUR_TARGET_IP_OR_CIDR"}
        ```

- **Example (Whitelisting your own IP)**:
    ```bash
    curl -i -H "X-Api-Key: YOUR_SECRET_KEY" https://knock.your-domain.com/knock
    ```

- **Success Response (`200 OK`)**:
    ```json
    {
      "whitelisted_entry": "1.2.3.4",
      "expires_at": 1672534800,
      "expires_in_seconds": 3600
    }
    ```

### `/verify` (GET)

A reverse proxy calls this endpoint to check whether the client IP is allowed. It returns `200 OK` on success and `401 Unauthorized` on failure. `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Uri` are only trusted when the direct peer of the connection is listed in `server.trusted_proxies`. Keep that list to the reverse proxy itself (`/32` / `/128` addresses); see the deployment notes above for why broader ranges are unsafe.

The optional `/knock` body is empty or a strict JSON object containing only
`ip_address` and `ttl`, limited to 4096 bytes. Authentication happens before
body parsing. Malformed JSON returns 400, oversized bodies 413, non-JSON bodies
415, and unavailable firewall mutation capacity 503. A trusted proxy with
missing or malformed XFF resolves to no client IP.

Check the forwarded client IP, host, and URI against your proxy configuration before enabling access.

## Tests
The project includes a full test suite

### Tooling

This project uses Astral's Python toolchain:

- `uv` for dependency management, environments, and command execution
- `ruff` for linting and formatting
- `ty` for type checking

### Unit tests
To run the tests locally:

1.  **Install uv**:
    ```bash
    curl -LsSf https://astral.sh/uv/install.sh | sh
    ```

2.  **Sync the project environment**:
    ```bash
    uv sync --all-groups
    ```

3.  **Run the checks**:
    ```bash
    uv run pytest
    uv run --group lint ruff check .
    uv run --group lint ruff format --check .
    uv run --group type ty check
    ```

### Integration Tests
Run the complete Linux suite, matching the required GitHub Actions checks, with:

```bash
bash dev/test.sh linux
```

Every pull request runs Python checks, Caddy, isolated FirewallD packet tests,
and the existing Linux host FirewallD Bash suite. Each job runs in parallel on its
own runner; the required `test` check needs every suite to pass.

Use `bash dev/test.sh` for the portable subset without host FirewallD checks.
The isolated stacks require Linux Docker with Compose v2 and IPv6 support.
FirewallD and D-Bus run inside a disposable container with
`NET_ADMIN`; separate clients verify actual TCP/UDP traffic over IPv4 and IPv6.
Neither isolated stack mounts host D-Bus, uses host networking, or publishes host ports.

Run either CI suite with `bash dev/integration_tests.sh caddy` or
`bash dev/integration_tests.sh firewalld`. The host checks run the same
`bash dev/firewalld_integration_test.sh` used on a dedicated Linux development host
with FirewallD 2.0+ and root or passwordless sudo. The isolated
runner builds its image, waits for readiness, reports failures, and removes its
containers, network, volume, and image tag. See [the testing guide](docs/TESTING.md)
for the isolation boundary and coverage.

## Docs

Interactive documentation endpoints (`/docs`, `/redoc`, `/openapi.json`) are disabled by default. To expose them, set the following in `knocker.yaml`:

```yaml
documentation:
  enabled: true
  openapi_output_path: "openapi.json"
```

When documentation is disabled (default), Knocker removes these endpoints and deletes any previously generated schema file to prevent stale artifacts.

For a formal API specification and a summary of the architectural choices, please see the [documentation](./docs/).

## Fully vibe-coded

Knocker was fully vibe coded.
The initial implementation was done with Gemini 2.5 pro, thanks to the tokens provided in the roo code/requesty hackathon.

Further features were mostly done with the GitHub copilot Agent (sonnet 4/later 4.5), which needed a lot of fixes, done mostly by GPT-5 mini/CODEX in Roo code, Opencode and the standard Copilot extension.

I tried my best with this, always planing changes and testing everything after every change, but If you're Anti-AI i probably wouldn't be able to change your opinion of this.
