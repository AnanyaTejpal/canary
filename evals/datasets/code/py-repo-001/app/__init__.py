from flask import Flask

from .routes import reports, users


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_prefixed_env()
    app.register_blueprint(reports.bp)
    app.register_blueprint(users.bp)
    return app
