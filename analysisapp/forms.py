from django import forms
from .dataset import extract
class DemoForm(forms.Form):
    url=forms.CharField(label='Website address',max_length=2048,initial='https://example.org',help_text='Use an example or non-sensitive address. The URL is never opened.',widget=forms.TextInput(attrs={'inputmode':'url','autocomplete':'off'}))
    def clean_url(self):
        value=self.cleaned_data['url']
        try: extract(value)
        except ValueError as e: raise forms.ValidationError(str(e))
        return value
    def features(self): return extract(self.cleaned_data['url'])
