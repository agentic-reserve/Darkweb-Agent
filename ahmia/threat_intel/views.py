"""Threat intelligence assistant UI."""
from django.views.generic import FormView

from .client import analyze_intel
from .forms import ThreatIntelForm
from ..views import TokenMixin


class ThreatIntelView(TokenMixin, FormView):
    """
    AI-assisted triage for analyst-pasted text (OpenRouter).
    Does not crawl Tor or third-party sites.
    """

    template_name = "threat_intel/intel.html"
    form_class = ThreatIntelForm

    def form_valid(self, form):
        text = form.cleaned_data["raw_intel"]
        focus = form.cleaned_data["focus"]
        analysis, err = analyze_intel(text, focus)
        context = self.get_context_data(form=form)
        context["analysis"] = analysis
        context["analysis_error"] = err
        context["submitted"] = True
        return self.render_to_response(context)

    def form_invalid(self, form):
        context = self.get_context_data(form=form)
        context["analysis"] = None
        context["analysis_error"] = None
        context["submitted"] = True
        return self.render_to_response(context)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.setdefault("analysis", None)
        ctx.setdefault("analysis_error", None)
        ctx.setdefault("submitted", False)
        return ctx
