"""Gunicorn logging and the control socket.

Logs go to syslog only. The control socket is on /run, which is a tmpfs
(/dev/shm). There is no PID file.

Two binds, taken from ``cert_issuer.config``. 8080 is the public holder
port. The protected operator port must not be published. Do not pass
--bind on the command line: one --bind replaces this whole list.
"""

import sys
from pathlib import Path

_src = Path(__file__).resolve().parent / "src"
if str(_src) not in sys.path:
    sys.path.insert(0, str(_src))

from cert_issuer.config import HTTP_PORT, PROTECTED_HTTP_PORT  # noqa: E402

bind = [f"0.0.0.0:{HTTP_PORT}", f"0.0.0.0:{PROTECTED_HTTP_PORT}"]
workers = 2
# A DNSSEC walk is several lookups. A slow read waits 8 seconds.
# The worker has to outlast that walk, or the client sees HTTP 500.
timeout = 120
graceful_timeout = 10
keepalive = 2
pidfile = None
accesslog = None
errorlog = None
capture_output = False
worker_tmp_dir = "/dev/shm"
control_socket = "/run/gunicorn.ctl"

logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "msg": {
            "format": "cert-issuer: %(message)s",
        },
    },
    "handlers": {
        "syslog": {
            "class": "logging.handlers.SysLogHandler",
            "address": "/dev/log",
            "formatter": "msg",
        },
    },
    "loggers": {
        "gunicorn.error": {
            "level": "INFO",
            "handlers": ["syslog"],
            "propagate": False,
        },
        "gunicorn.access": {
            "level": "INFO",
            "handlers": ["syslog"],
            "propagate": False,
        },
    },
    "root": {
        "level": "INFO",
        "handlers": ["syslog"],
    },
}
