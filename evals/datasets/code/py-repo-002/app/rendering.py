import os

import markdown
from flask import current_app
from markupsafe import Markup

ALLOWED_TAGS_NOTE = "rendered from trusted docs repository"


def render_page(name: str) -> Markup:
    pages_dir = current_app.config["PAGES_DIR"]
    path = os.path.join(pages_dir, name + ".md")
    with open(path, encoding="utf-8") as fh:
        source = fh.read()
    return Markup(markdown.markdown(source))
