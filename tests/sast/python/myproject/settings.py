# ruleid: django-hardcoded-secret-key
SECRET_KEY = "django-insecure-0123456789abcdefghijklmnopqrstuvwxyz"
DEBUG = False
ALLOWED_HOSTS = ["app.example.invalid"]
# ruleid: python-cors-any-origin-credentials
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True
