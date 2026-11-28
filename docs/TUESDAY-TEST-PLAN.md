# Tuesday laboratory test and rollback

## Before the window

- Assign a controller operator and rollback owner. Record current RG-WALL, WS6008 and AP versions, export controller and firewall configurations, and confirm that the backups can be restored.
- Use isolated lab VLANs and two temporary SSIDs. Record baseline connection, DHCP, DNS, permitted traffic and blocked traffic. Leave institutional SSIDs untouched.
- Run the automated suite and clean Compose demo first. Exercise student and personnel access, both mismatches, external rejection, reconnect with a second IP, second device, expired flow, a fabricated ticket, controller failure, console authorization, session expiry and revocation, and restart persistence.
- Register the lab Entra app and require the `acct` ID token claim. Verify client DNS, correct certificates, Microsoft sign-in reachability and management access. Begin with the controller adapter failing closed.

## During the window

- Follow [the Ruijie verification gates](RUIJIE.md) and record evidence for each. Collect adapter status and sanitized controller events from Diagnostics. Record positive confirmation for an allowed session before treating it as granted.
- Test both SSIDs with an eligible student and personnel account. Repeat wrong-SSID and external/guest cases. Verify expected network reachability independently of the portal page.
- On each supported client, record captive browser and full-browser behavior, expiry, reconnect, and revoke. Verify controller timeout leaves network access blocked. Where firmware behavior is still unknown, record the case as blocked.
- Stop if an unverified station gets access, an institutional SSID or VLAN is affected, a credential appears in logs, or the baseline cannot be recovered.

## Rollback and closeout

- Disable temporary SSIDs and restore the saved lab controller and firewall configuration. Remove temporary pre-authentication allowlists and return routing or DNS to baseline.
- Stop PROWLER with `docker compose down` using the same Compose files and project name as deployment. Keep the SQLite volume for authorized investigation and rotate or revoke temporary Entra credentials.
- Retest DHCP, DNS, and original connectivity from a known client. Compare against baseline, timestamp the checks, and record unresolved items with owners.
