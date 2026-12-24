"""gunicorn entry point: read the settings, then drop the secrets from the process environment."""
import os

from nexalink import create_app
from nexalink.config import SECRET_ENV, Settings

_settings = Settings()
for _name in SECRET_ENV:
    os.environ.pop(_name, None)
app = create_app(_settings)
