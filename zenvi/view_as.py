from django import forms
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from .access import PREVIEW_SESSION_KEY
from .models import Membership
from .views import company_context


class ProfileChoice(forms.ModelChoiceField):
    def label_from_instance(self, membership):
        return f"{membership.get_role_display()} · {membership.user.get_username()}"


class ViewAsForm(forms.Form):
    profile = ProfileChoice(
        label="Perfil e conta",
        queryset=Membership.objects.filter(user__is_active=True, user__is_superuser=False)
        .select_related("user").order_by("role", "user__username"),
    )


@never_cache
@require_http_methods(["GET", "POST"])
def start(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = ViewAsForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        request.session[PREVIEW_SESSION_KEY] = form.cleaned_data["profile"].pk
        return redirect("zenvi:dashboard")
    return render(request, "zenvi/view_as.html", {**company_context(request), "form": form})


@never_cache
@require_POST
def stop(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    request.session.pop(PREVIEW_SESSION_KEY, None)
    return redirect("zenvi:dashboard")
