# Auto-Remediation Bot

Upgrades weak nginx TLS settings to TLS 1.2/1.3 with hybrid X25519MLKEM768 key exchange.

    py remediation-bot/remediate.py mock-repo/services/gateway/nginx.conf
    py -m unittest discover remediation-bot

Add --open-pr --repo vishu-chahal/CryptoBOM-Guard --base vishu/ast-scanner to open a pull
request. Set GITHUB_TOKEN first and never commit the token.
The hybrid group needs OpenSSL 3.5 or newer on the server.
