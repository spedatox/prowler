# WS6008 laboratory integration

PROWLER v0.1 ships a fail-closed Ruijie adapter. A configured controller address is displayed only as configured versus missing. No protocol operations run against the appliance until the installed firmware’s interface is verified.

Ruijie describes external-portal configuration for JaCS. Its WS6008 cookbook documents 802.1X with RADIUS/NPS for AC_RGOS 11.9(6)W1B1 Release(09192520). These establish product capabilities and provide lab research leads. The 802.1X example does not establish an external portal authorization exchange for the deployed firmware. [Ruijie external portal documentation](https://jacs.ruijienetworks.com/wiki2/article/184) · [Ruijie WS6008 RADIUS example](https://community.ruijienetworks.com/data/attachment/forum/202310/19/181150o5zpw31wq14505q1.pdf)

## Required before enabling controller operations

- Record the exact WS6008 firmware build, AP models and firmware, RG-WALL software, authentication topology, and which device enforces access.
- Obtain the applicable vendor external portal or ePortal protocol documentation, including supported mode, transport, ports, secret and certificate configuration, and any gateway or NAS identifiers.
- Verify the redirect field definitions, authenticity/freshness mechanism, and how the application can resolve the authoritative client IP, MAC, SSID, stable session identifier, and lifetime. Confirm that a session identifier is unique for its adapter and lifetime, and that replacement, reconnect, roaming, and IP changes cannot transfer authorization.
- Verify allow/reject semantics, positive authorization confirmation, timeout and retry/idempotency behavior, and safe reconciliation after a lost response. Verify session timers, status lookup, revocation and repeat revocation. Confirm RADIUS attributes, accounting and CoA only if the selected design uses them.
- Verify the lab DNS, portal and TLS trust, Microsoft sign-in and Conditional Access dependencies permitted before authentication, and the full browser return path. Keep the management listener reachable only over the management path. Confirm blocked clients cannot reach general networks and controller timeout preserves denial.
- Record evidence from an isolated lab and add contract tests for every supported operation before enabling readiness. Mark unsupported capabilities in diagnostics.

The PROWLER `ticket` field is an internal adapter handoff. It is not a documented Ruijie parameter. A replacement adapter owns any real redirect translation, controller verification and transport. See [ARCHITECTURE.md](../ARCHITECTURE.md).

## Tuesday diagnostic capture

Open **Diagnostics** from the management console and correlate timestamps with `docker compose logs --since 15m --no-log-prefix app`. Controller events expose only timestamp, operation, outcome code, duration and a correlation ID. The unavailable probe and last attempted operation are shown explicitly. Record sanitized controller-side results separately and restrict access to lab artifacts.
