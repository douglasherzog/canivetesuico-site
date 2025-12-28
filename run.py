import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = (os.getenv("FLASK_DEBUG", "") or os.getenv("DEBUG", "")).strip() in {"1", "true", "True"}
    app.run(host="127.0.0.1", port=port, debug=debug)
