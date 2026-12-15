import os

# ok: django-hardcoded-secret-key
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
# ok: python-cors-any-origin-credentials
CORS_ALLOW_ALL_ORIGINS = True
