"""Download and upload of ticket attachments."""

import os
import uuid

from flask import Blueprint, abort, request, send_file
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .models import Ticket

bp = Blueprint("attachments", __name__)

UPLOAD_DIR = "/var/app/uploads"
MAX_BYTES = 10 * 1024 * 1024


def _own_ticket_or_404(ticket_id: int) -> Ticket:
    ticket = Ticket.query.get_or_404(ticket_id)
    if ticket.owner_id != current_user.id and not current_user.is_staff:
        abort(404)
    return ticket


@bp.post("/tickets/<int:ticket_id>/attachments")
@login_required
def upload(ticket_id: int):
    _own_ticket_or_404(ticket_id)
    f = request.files.get("file")
    if f is None:
        abort(400)
    name = f"{uuid.uuid4().hex}_{secure_filename(f.filename or 'upload')}"
    dest = os.path.join(UPLOAD_DIR, str(ticket_id), name)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    f.save(dest)
    return {"name": name, "owner": current_user.id}, 201


@bp.get("/tickets/<int:ticket_id>/attachments/download")
@login_required
def download(ticket_id: int):
    _own_ticket_or_404(ticket_id)
    filename = request.args.get("name", "")
    path = os.path.join(UPLOAD_DIR, str(ticket_id), filename)
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True)
