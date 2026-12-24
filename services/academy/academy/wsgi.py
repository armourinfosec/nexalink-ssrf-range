"""gunicorn entry point: ``gunicorn academy.wsgi:app``."""
from . import create_app

app = create_app()
