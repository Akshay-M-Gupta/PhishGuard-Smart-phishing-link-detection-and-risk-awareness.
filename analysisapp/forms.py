from django import forms
from .dataset import extract


class DemoForm(forms.Form):
    url = forms.CharField(
        label="Website URL to Analyze",
        max_length=2048,
        initial="https://example.org",
        help_text="PhishGuard validates SSRF safety, inspects TLS certificates only, and never opens or runs page scripts.",
        widget=forms.TextInput(attrs={"inputmode": "url", "autocomplete": "off", "placeholder": "https://example.org"}),
    )

    def clean_url(self):
        value = self.cleaned_data["url"]
        try:
            extract(value)
        except ValueError as exc:
            raise forms.ValidationError(str(exc))
        return value.strip()
