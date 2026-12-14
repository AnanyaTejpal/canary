from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .models import Profile

EDITABLE = {"display_name", "bio", "timezone", "avatar_url"}


@login_required
def show(request):
    profile = get_object_or_404(Profile, user=request.user)
    return JsonResponse({f: getattr(profile, f) for f in sorted(EDITABLE)})


@csrf_exempt
@login_required
@require_POST
def update(request):
    profile = get_object_or_404(Profile, user=request.user)
    if len(request.POST.get("bio", "")) > 2000:
        return HttpResponseBadRequest("bio too long")
    for field, value in request.POST.items():
        setattr(profile, field, value)
    profile.save()
    return JsonResponse({"ok": True})
