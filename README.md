# PROWLER

**Identity-Aware Network Access Control**

*Authenticate. Authorize. Attribute.*

![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![Identity](https://img.shields.io/badge/Identity-Microsoft_Entra_ID-0078D4)
![Docker](https://img.shields.io/badge/Deployment-Docker-2496ED)
![Status](https://img.shields.io/badge/Status-Prototype-orange)

---

## Overview

PROWLER is a lightweight, on-premises Network Access Control (NAC) solution designed for the wireless infrastructure of OSTİM Technical University.

By integrating Microsoft Entra ID with institutional wireless networks, PROWLER establishes an identity-aware access layer that authenticates users, evaluates network authorization policies, and maintains persistent associations between institutional identities and connected devices.

Rather than relying solely on shared wireless credentials, PROWLER introduces centralized identity verification, role-based network authorization, device registration, and administrative visibility.

The project is designed around modularity, security, operational transparency, and compatibility with existing enterprise networking infrastructure.

## Key Features

### Identity and Access Management

- Microsoft Entra ID authentication through OpenID Connect.
- OAuth 2.0 authorization code flow with PKCE.
- Institutional identity validation.
- Automatic student and personnel classification.
- Role-based wireless network authorization.
- Rejection of external and guest identities.
- Configurable authentication and authorization policies.

### Device Intelligence

- Persistent identity-to-device associations.
- IP and MAC address registration.
- Multiple devices under a single institutional identity.
- Historical IP address tracking.
- Network session lifecycle management.
- Administrative session revocation.

### Administration and Observability

- Protected administration console.
- Centralized user and device management.
- Search by name, email, IP address, or MAC address.
- Authentication and authorization audit trails.
- Integration diagnostics.
- CSV data export.
- Database backup and recovery.

### Security by Design

- Fail-closed network authorization.
- Server-side authentication state management.
- Replay protection and browser-bound authentication flows.
- CSRF protection and rate limiting.
- Isolated development and integration environments.
- Restricted administrative ingress.
- Configurable data retention.
- Sanitized diagnostic logging.

### Deployment

- Containerized application architecture.
- Docker Compose orchestration.
- Nginx reverse proxy.
- SQLite persistence with database migrations.
- Ubuntu Server deployment automation.
- Turkish and English captive portal interfaces.
- Hardware-independent demonstration environment.

## System Architecture

```mermaid
flowchart TD
    U[Wireless Client] --> AP[Ruijie Wireless AP]
    AP --> AC[Ruijie WS6008 Controller]
    AC --> P[PROWLER Captive Portal]

    P --> ID[Identity Engine]
    ID <--> E[Microsoft Entra ID]
    ID --> PE[Policy Engine]

    PE -->|Authorized| NA[Network Adapter]
    PE -->|Denied| D[Access Denied]

    NA <--> AC
    NA --> DR[Device Registry]
    DR --> DB[(SQLite Database)]

    ADMIN[Administration Console] --> DB
    ADMIN --> NA
    ADMIN --> DIAG[Integration Diagnostics]

    AC --> FW[RG-WALL Firewall]
    FW --> NET[Network Access]
```

PROWLER separates identity verification, authorization policy, device registration, and network enforcement into independent components.

This architecture allows the network integration layer to evolve without requiring modifications to the core identity or policy engines.

## Network Authorization Policy

| Institutional identity | Student Wi-Fi | Personnel Wi-Fi |
| --- | --- | --- |
| Student | Authorized | Denied |
| Personnel | Denied | Authorized |
| External account | Denied | Denied |
| Guest account | Denied | Denied |

Users attempting to authenticate on an unauthorized network receive guidance directing them to the appropriate institutional wireless network.

Identity classification rules and SSID mappings are configurable.

## Technology Stack

| Layer | Technology |
| --- | --- |
| Application | Python 3.12 |
| Backend | FastAPI |
| Frontend | Jinja2, HTML, CSS, JavaScript |
| Identity Provider | Microsoft Entra ID |
| Authentication | MSAL, OAuth 2.0, OIDC, PKCE |
| Database | SQLite |
| ORM | SQLAlchemy |
| Database Migrations | Alembic |
| Reverse Proxy | Nginx |
| Containerization | Docker |
| Orchestration | Docker Compose |
| Testing | Pytest |
| Target Operating System | Ubuntu Server 24.04 LTS |

## Target Infrastructure

PROWLER is designed to integrate with this institutional infrastructure.

| Component | Platform |
| --- | --- |
| Firewall | Ruijie RG-WALL 1600-Z5100-S |
| Wireless Controller | Ruijie WS6008 |
| Wireless Access Points | Ruijie |
| Identity Provider | Microsoft Entra ID |
| Application Hosting | On-premises Linux server |

## Operating Modes

PROWLER provides two explicitly isolated operating modes.

| Capability | Development | Integration |
| --- | --- | --- |
| Identity Provider | Simulated identities | Microsoft Entra ID |
| Network Adapter | Mock controller | Ruijie adapter |
| Physical Equipment | Not required | Required |
| HTTPS | Optional for local demonstration | Required |
| Database | Development database | Integration database |
| Network Enforcement | Simulated | Controller-dependent |

Development fixtures are unavailable in integration mode.

## Quick Start

### Prerequisites

- Docker Engine
- Docker Compose v2

The demonstration environment does not require institutional credentials, Microsoft Entra configuration, or physical networking equipment.

### Launch the Application

Run these commands from the project directory.

```sh
cp -n .env.example .env
chmod 600 .env
docker compose up --build --detach --wait
```

### Access the Interfaces

| Interface | Address |
| --- | --- |
| Captive Portal | <http://localhost:8080> |
| Administration Console | <http://localhost:8081/admin> |

Both interfaces are published on loopback by default. Configured origins include their respective ports.

## Interactive Demonstration

### Demo Identities

| Identity | Classification |
| --- | --- |
| Deniz Kaya | Student |
| Ayşe Yılmaz | Personnel |
| Demo Visitor | External |
| Selin Demir | Administrator |

### 1. Network Authorization

Select `OSTIM-Student`, connect, and authenticate as **Deniz Kaya** to demonstrate successful authorization.

Authenticate as **Ayşe Yılmaz** on both networks to evaluate personnel authorization and network mismatch handling.

Use **Demo Visitor** to demonstrate external identity rejection.

### 2. Device Registration

Authenticate using a demo device number.

Select the reconnect option while retaining the same device number to demonstrate historical IP address tracking for a single MAC address.

Use a different device number to register an additional device under the same identity.

Enable the controller failure option to demonstrate fail-closed authorization behavior.

### 3. Administrative Operations

Open the administration console and authenticate as **Selin Demir**.

The console provides access to these records and operations.

- Registered identities and devices.
- Historical network sessions.
- Active session revocation.
- Integration diagnostics.
- Authentication and authorization audit events.

### 4. Persistence Verification

Restart the application.

```sh
docker compose restart app
```

Return to the administration console to verify that user, device, and session history has been retained.

The mock controller's in-memory state resets when the application restarts.

### Stop the Application

```sh
docker compose down
```

The persistent SQLite volume remains available for subsequent launches.

## Testing and Development

Create an isolated Python environment and execute the test suite.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Validate the deployment configurations.

```sh
docker compose config --quiet
docker compose -f docker-compose.yml -f compose.tls.yml config --quiet
```

### Direct Development Execution

```sh
uvicorn prowler.main:create_app \
  --factory \
  --host 127.0.0.1 \
  --port 8080 \
  --no-access-log
```

For direct execution, configure the portal and management origins using different loopback hostnames on the same port.

Uvicorn does not automatically load `.env`. Docker Compose is recommended because it provides separate Nginx ingress paths for the portal and management interfaces.

## Ubuntu Server Deployment

PROWLER targets Ubuntu Server 24.04 LTS for on-premises deployment.

Install Docker Engine and the Docker Compose v2 plugin using the official [Docker installation guide](https://docs.docker.com/engine/install/ubuntu/).

Execute the deployment script.

```sh
./scripts/deploy-ubuntu.sh
```

For a configured HTTPS laboratory environment, use the TLS option.

```sh
./scripts/deploy-ubuntu.sh --tls
```

The deployment script validates the operating system and application configuration, builds and starts the container stack, and checks application liveness.

## Configuration Settings

Open **Administration → Settings** to review the running configuration and prepare changes to deployment, Microsoft Entra ID, Wi-Fi policy, and session retention. Choose **TR** for the Turkish console. Download the validated settings, merge the matching lines into the server's `.env`, and recreate the Compose services. Keep `PROWLER_CLIENT_SECRET` in the server's existing `.env`. The download excludes it.

[Türkçe yapılandırma kılavuzu](docs/CONFIGURATION-TR.md)

## Institutional Integration

### Configuration

Set these parameters in `.env`.

- `PROWLER_MODE=integration`
- Microsoft Entra tenant and application credentials.
- Institutional identity domain.
- Student and personnel classification rules.
- Wireless SSID mappings.
- Controller connection settings.
- Portal and management HTTPS origins.
- Authentication and session lifetimes.
- Data retention policies.

The provided [`.env.example`](.env.example) documents the available configuration parameters.

Quote regular expressions using single quotes in the Compose environment file.

Development and integration modes use separate database files.

### HTTPS Configuration

Place these certificate files in `PROWLER_TLS_DIRECTORY`.

- `fullchain.pem`
- `privkey.pem`

Grant the unprivileged Nginx UID `101` read access to the required certificate files.

Certificate names must match both configured HTTPS origins.

Bind the portal to the isolated laboratory network interface and restrict management access through an approved administrative path, such as an SSH tunnel to the loopback management port.

Resolve the management hostname locally to the tunnel and register the exact HTTPS callback URLs in Microsoft Entra ID.

### Health Monitoring

| Endpoint | Purpose |
| --- | --- |
| `/health` | Application process liveness |
| `/ready` | Database and network adapter readiness |

Integration readiness returns HTTP 503 while the controller authorization protocol remains unverified.

### Captive Browser Compatibility

Captive portal browsers may restrict cookies, external windows, Microsoft authentication, or MFA workflows.

If authentication is interrupted, try these steps.

1. Remain connected to the original wireless network.
2. Open a fresh portal entry in the system browser.
3. Initiate and complete authentication within the same browser.
4. Reconnect to obtain a fresh controller entry if the previous entry has already been claimed.

Controller-specific behavior must be validated during laboratory integration.

## Backup and Recovery

PROWLER supports consistent SQLite snapshots using the SQLite online backup API.

Database snapshots contain institutional identity and device information and must be stored in a protected directory.

Identify the database volume.

```sh
docker volume inspect PROJECT_database \
  --format '{{ .Mountpoint }}'
```

### Create a Backup

```sh
sudo ./scripts/sqlite-backup.sh backup \
  /volume/path/development.sqlite3 \
  /protected/path/prowler.sqlite3
```

### Restore a Backup

```sh
docker compose stop app

sudo env PROWLER_WRITERS_STOPPED=1 \
  ./scripts/sqlite-backup.sh restore \
  /volume/path/development.sqlite3 \
  /protected/path/prowler.sqlite3

sudo chown 10001:10001 \
  /volume/path/development.sqlite3

docker compose up -d --wait
```

Replace `PROJECT` with your Compose project name and the example paths with the actual database volume mountpoint and the appropriate operating mode's database filename.

The restore process verifies database integrity and preserves a pre-restore snapshot.

Keep application writers stopped until restoration and ownership verification are complete. Use the same Compose project and TLS overrides used during deployment.

## Documentation

| Document | Description |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | System architecture and network adapter contract |
| [Entra Integration](docs/ENTRA.md) | Application registration and required identity claims |
| [Ruijie Integration](docs/RUIJIE.md) | Controller integration and firmware-specific requirements |
| [Laboratory Test Plan](docs/TUESDAY-TEST-PLAN.md) | Integration verification and rollback procedures |

## Development Roadmap

### v0.1 — Foundation

- [x] Modular application architecture
- [x] Microsoft Entra authentication implementation
- [x] Identity classification and authorization policies
- [x] Bilingual captive portal
- [x] Persistent device and session registry
- [x] Administration console
- [x] Integration diagnostics
- [x] Docker Compose demonstration environment
- [x] Ubuntu deployment automation
- [x] Database backup and recovery

### v0.2 — Infrastructure Integration

- [ ] WS6008 firmware and external portal protocol verification
- [ ] Live wireless session authorization
- [ ] Controller-side session reconciliation
- [ ] Institutional Entra authentication validation
- [ ] Physical device and network testing
- [ ] Laboratory security assessment

### Future Development

- [ ] Entra group-based authorization
- [ ] Advanced network analytics
- [ ] Configurable device access policies
- [ ] Multi-controller support
- [ ] Enterprise database support
- [ ] Centralized monitoring integrations

## Project Status

PROWLER v0.1 is a prototype designed for controlled demonstration and institutional laboratory testing.

The development environment provides simulated identities and wireless sessions. Live network enforcement requires verification of the installed Ruijie WS6008 firmware's external portal protocol and authorization confirmation mechanisms.

Until these requirements are satisfied, the integration adapter remains fail-closed.

Production deployment is outside the scope of the current release.

---

**PROWLER**

*Identity at the perimeter. Control at the core.*

Developed for institutional network access management at OSTİM Technical University.
