"""Explicit provisioning for disposable TimescaleDB integration databases."""
import contextlib
import re
import subprocess
import uuid
from urllib.parse import urlsplit, urlunsplit


def execute(url, statement):
    subprocess.run(["psql", "-X", "-w", "-v", "ON_ERROR_STOP=1",
                    "--dbname", url, "-c", statement], check=True)


@contextlib.contextmanager
def timescale_database(base_url, purpose):
    if not re.fullmatch(r"[a-z]+", purpose):
        raise ValueError("invalid fixture database purpose")
    name = f"originpilot_{purpose}_{uuid.uuid4().hex[:12]}"
    url = urlunsplit(urlsplit(base_url)._replace(path="/" + name))
    execute(base_url, f"CREATE DATABASE {name} TEMPLATE template0")
    try:
        execute(url, "CREATE EXTENSION timescaledb")
        yield url
    finally:
        execute(base_url, f"DROP DATABASE {name}")
