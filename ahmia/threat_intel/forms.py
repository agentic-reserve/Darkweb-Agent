"""Forms for threat intel assistant."""
from django import forms
from django.utils.translation import gettext_lazy as _


class ThreatIntelForm(forms.Form):
    """Paste-only analysis: no automated crawling."""

    raw_intel = forms.CharField(
        label=_("Indicators, URLs, hashes, or analyst notes"),
        widget=forms.Textarea(
            attrs={
                "rows": 14,
                "class": "form-control",
                "placeholder": _(
                    "Paste IOCs, onion references, or notes you are authorized to analyze…"
                ),
            }
        ),
        max_length=12_000,
        required=True,
    )
    focus = forms.ChoiceField(
        label=_("Analysis focus"),
        choices=[
            ("general", _("General triage & summary")),
            ("ioc", _("Extract / normalize IOCs")),
            ("tor", _("Tor / onion operational context (defensive)")),
        ],
        initial="general",
        required=True,
    )
