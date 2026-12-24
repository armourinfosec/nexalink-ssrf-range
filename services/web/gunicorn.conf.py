"""gunicorn settings for the NexaLink web app: one process, eight threads, two listeners.

The product answers on FRONT_NET.20:8000 (behind the gateway); the internal control API answers on CONTROL_NET.20:9000
(the validator and the launcher). The app tells them apart by the socket a request arrived on.
"""
import os

bind = [f"{os.environ.get('FRONT_NET', '172.31.91')}.20:8000", f"{os.environ.get('CONTROL_NET', '172.31.94')}.20:9000"]
workers = 1
worker_class = "gthread"
threads = 8
timeout = 120
graceful_timeout = 10
keepalive = 5
worker_tmp_dir = "/tmp"
accesslog = "-"
access_log_format = '%(h)s "%(r)s" %(s)s %(b)s %(M)sms'
errorlog = "-"
loglevel = "info"
limit_request_line = 8190
