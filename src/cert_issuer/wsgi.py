"""Gunicorn entrypoint."""

from cert_issuer.app import create_app

app = create_app()
