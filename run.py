"""Application entry point for local development and WSGI servers."""

import os
from dotenv import load_dotenv

load_dotenv()

from app import create_app  # noqa: E402

env_name = os.environ.get("FLASK_ENV", "development")
app = create_app(env_name)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
