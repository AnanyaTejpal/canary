from flask import Flask

from app.routes import admin, pages, profile


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(SECRET_KEY_FILE="/run/secrets/flask_key", PAGES_DIR="/srv/docs/pages")
    if config:
        app.config.update(config)
    with open(app.config["SECRET_KEY_FILE"], "rb") as fh:
        app.secret_key = fh.read()
    app.register_blueprint(pages.bp)
    app.register_blueprint(profile.bp)
    app.register_blueprint(admin.bp)
    return app
