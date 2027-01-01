# Vendored references

## gitleaks.toml

The secret-detection rules Octroi screens served files with, in `engine/secrets.json`, are extracted
from this file by `secrets_screen.py`. It is the default configuration of gitleaks.

- Source: https://github.com/gitleaks/gitleaks (config/gitleaks.toml)
- License: MIT

Octroi ships the extracted screen, not gitleaks itself. The rules are used to recognise a secret a
target serves in clear, never to attack one.
