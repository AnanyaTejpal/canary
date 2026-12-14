from django.contrib.auth.decorators import login_required
from django.forms import ModelForm
from django.http import FileResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_http_methods

from .models import BillingAddress, Invoice


class AddressForm(ModelForm):
    class Meta:
        model = BillingAddress
        fields = ["line1", "line2", "city", "postcode", "country"]


@login_required
def invoice_pdf(request, pk: int):
    invoice = get_object_or_404(Invoice, pk=pk, account=request.user.account)
    return FileResponse(invoice.pdf.open("rb"), filename=f"invoice-{invoice.number}.pdf")


@login_required
@require_http_methods(["GET", "POST"])
def edit_address(request):
    address = get_object_or_404(BillingAddress, account=request.user.account)
    form = AddressForm(request.POST or None, instance=address)
    if request.method == "POST" and form.is_valid():
        form.save()
        return HttpResponseRedirect("/billing/")
    return render(request, "billing/address.html", {"form": form})
