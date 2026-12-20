import os
from app import create_app

app = create_app()

if __name__ == "__main__":
    use_ssl = os.getenv("SSL_ENABLED", "False").lower() == "true"
    ssl_ctx = "adhoc" if use_ssl else None
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context=ssl_ctx)