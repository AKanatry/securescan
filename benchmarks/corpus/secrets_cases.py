"""Benchmark corpus: hard-coded secrets (CWE-798 / CWE-321)."""
import os

from django.conf import settings

# ------------------------------------------------------------------ vulnerable
DB_PASSWORD = "Pr0d-Db-P@ssw0rd!2024"  # VULN: SS040
API_KEY = "k8d9F2sLq0Zx7VbN3mRt"  # VULN: SS040
SECRET_KEY = "django-insecure-9f8a7b6c5d4e3f2a1b0c"  # VULN: SS040
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLQ"  # VULN: SS042
GITHUB_TOKEN = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"  # VULN: SS042
SLACK_WEBHOOK_TOKEN = "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"  # VULN: SS042
STRIPE_KEY = "sk_live_51H8abcDEFghiJKLmnoPQRstu"  # VULN: SS042
DATABASE_URL = "postgresql://svc_app:Xk29!mQpLz@db.internal:5432/prod"  # VULN: SS040

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----  # VULN: SS041
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
-----END RSA PRIVATE KEY-----"""


def v_connect():
    return connect(host="db", user="admin", password="Sup3rS3cret!x")  # VULN: SS040


def v_check_login(password):
    if password == "letmein-2024":  # VULN: SS040
        return True
    return False


def v_default_arg(client_secret="a1b2C3d4E5f6G7h8"):  # VULN: SS040
    return client_secret


CONFIG = {"api_token": "tok_9d8c7b6a5f4e3d2c1b0a"}  # VULN: SS040


# ------------------------------------------------------------------ safe
PASSWORD_FROM_ENV = os.environ["DB_PASSWORD"]
API_KEY_FROM_GETENV = os.getenv("API_KEY")
SECRET_FROM_SETTINGS = settings.SECRET_KEY
EMPTY_PASSWORD = ""
PLACEHOLDER_PASSWORD = "<your-password-here>"
TEMPLATE_PASSWORD = "${DB_PASSWORD}"
TOKEN_URL = "https://auth.example.com/oauth/token"
PASSWORD_FIELD = "password"
SECRET_NAME = "prod/db-credentials"
SORT_KEY = "created_at"
CACHE_KEY = "users:list"
EXAMPLE_DB_URL = "postgresql://user:password@localhost:5432/db"
TOKEN_TYPE = "Bearer"
API_KEY_HEADER = "X-API-Key"
PASSWORD_MIN_LENGTH = 12
USERNAME = "admin"
UUID_SAMPLE = "123e4567-e89b-12d3-a456-426614174000"
REPO_URL = "https://github.com/example/repo"


def s_login(password):
    return hash_password(password) == stored_hash()


def s_connect():
    return connect(host="db", user="admin", password=os.environ["DB_PASSWORD"])


def s_none_default(api_key=None):
    return api_key
