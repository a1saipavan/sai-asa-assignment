import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")

# No development or production signing key is shipped with the source tree.
SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be set to a random value of at least 32 characters")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

# Use a configured origin, never an untrusted request Host header.
SHARE_BASE_URL = os.getenv("SHARE_BASE_URL", "http://localhost:8000").rstrip("/")
NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "").rstrip("/")
NOTIFY_API_KEY = os.getenv("NOTIFY_API_KEY", "")
ALLOWED_ORIGINS = [origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "").split(",") if origin.strip()]
