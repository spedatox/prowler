# PROWLER contributor instructions

Use Python 3.12 and run `python -m pytest -q` from the project root. Validate Compose with `docker compose config --quiet`. Keep migrations revisioned and exercise the mock demonstration before changes to authentication, session lifecycle or deployment.

Treat browser input as untrusted. Confirm network operations through the adapter and keep Ruijie unavailable until firmware-specific behavior is verified. Keep secrets, tokens, device identifiers, callback query strings and raw controller responses out of logs. Use synthetic identities and network metadata in tests. Do not deploy this prototype to production infrastructure.
