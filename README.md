# PROWLER v0.1

PROWLER demonstrates identity-aware access to student and personnel wireless networks for OSTİM Technical University. The development demo requires Docker Engine and Docker Compose, and runs on loopback. WS6008 access remains unavailable until the firmware’s external portal protocol is verified.

## Run the mock demo

```sh
cp -n .env.example .env
chmod 600 .env
docker compose up --build --detach --wait
```

Open the portal at **http://localhost:8080** and the management console at **http://localhost:8081/admin**. The configured origins include their ports.

1. Choose **OSTIM-Student**, connect and select **Deniz Kaya** to see approval. Select **Ayşe Yılmaz** for a personnel account and try both networks. **Demo Visitor** demonstrates external rejection.
2. Keep the same demo device number and select the reconnect option to see IP history for one MAC. Use a second device number to add another device. Enable the controller failure checkbox to see the network integration error page.
3. In the management console, sign in as **Selin Demir**. Open the user record to see devices and sessions and revoke an active session. Visit **Diagnostics** and **Audit** from the navigation.
4. Restart with `docker compose restart app` and return to the console to confirm retained user and session history. The mock controller’s in-memory state resets on restart.

Run `docker compose down` to stop. The SQLite volume remains available on the next start.

## Local tests

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
docker compose config --quiet
docker compose -f docker-compose.yml -f compose.tls.yml config --quiet
```

For a direct development run, use `uvicorn prowler.main:create_app --factory --host 127.0.0.1 --port 8080 --no-access-log` with both origins configured to different loopback hostnames on that port. Prefer Compose for the separate Nginx management ingress. Uvicorn does not read `.env` by default.

## Ubuntu 24.04 and lab configuration

Install Docker Engine and the Docker Compose v2 plugin using the [Docker Ubuntu installation guide](https://docs.docker.com/engine/install/ubuntu/). Run `./scripts/deploy-ubuntu.sh` from the project directory. In a configured lab, run `./scripts/deploy-ubuntu.sh --tls`. The script checks the OS, validates configuration, builds and starts the stack, and checks application liveness.

For lab integration, set `PROWLER_MODE=integration`, the Entra and controller settings, the SSIDs and both HTTPS origins in `.env`. Place `fullchain.pem` and `privkey.pem` in `PROWLER_TLS_DIRECTORY` and grant the unprivileged Nginx UID 101 read access to them. Match certificate names to both origins. Set the portal bind address to the isolated lab interface. Use a restricted management path such as an SSH tunnel to the loopback management port and resolve the management hostname locally to that tunnel. Register the exact HTTPS callback URLs in Entra. Use `/health` for process liveness and `/ready` to check the database and adapter. Integration readiness returns 503 until the controller integration is verified.

The environment example lists the identity domain, classifier regexes, SSIDs, controller address, flow, administrative and network session lifetimes, and retention. Quote regexes with single quotes in the Compose environment file. Compose chooses a separate database file for each mode. Identity and network fixtures are selected only in development mode.

Captive browsers may restrict Microsoft sign-in, cookies, external windows or MFA. Keep the device on the original SSID and open a fresh portal entry in the system browser before starting Microsoft sign-in. Complete the browser-bound flow in the browser that started it. For apps unable to move an entry or when it was already claimed, reconnect to obtain a fresh controller entry. The lab checklist includes verification of these paths against the installed controller.

## SQLite backup and restore

Back up the database with the online backup API. Use a protected host directory for snapshots as they contain user and device data. The default volume for a Compose project is `<project>_database`.

```sh
docker volume inspect <project>_database --format '{{ .Mountpoint }}'
sudo ./scripts/sqlite-backup.sh backup /volume/path/development.sqlite3 /protected/path/prowler.sqlite3
docker compose stop app
sudo env PROWLER_WRITERS_STOPPED=1 ./scripts/sqlite-backup.sh restore /volume/path/development.sqlite3 /protected/path/prowler.sqlite3
sudo chown 10001:10001 /volume/path/development.sqlite3
docker compose up -d --wait
```

Replace paths with the volume mountpoint and use the matching mode’s filename. The restore verifies the snapshot and preserves the prior database. Keep the app stopped until restore and ownership checks finish. Use the same Compose project and TLS override used for deployment.

## Documentation

- [Architecture and adapter contract](ARCHITECTURE.md)
- [Entra registration and required acct claim](docs/ENTRA.md)
- [Ruijie integration and outstanding firmware requirements](docs/RUIJIE.md)
- [Tuesday lab test and rollback checklist](docs/TUESDAY-TEST-PLAN.md)
