"""Gunicorn logging and the control socket.

Logs go to syslog only. The control socket is on /run, which is a tmpfs
(/dev/shm). There is no PID file.
"""

bind = "0.0.0.0:8080"
workers = 2
# A DNSSEC walk is several lookups. 30 seconds is tight for that.
timeout = 60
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
