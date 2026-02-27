from django import forms

class CodeForm(forms.Form):
    LANGUAGE_CHOICES = LANGUAGE_CHOICES = [
    ('python', 'Python'),
    ('javascript', 'JavaScript'),
    ('java', 'Java'),
    ('c', 'C'),
    ('cpp', 'C++'),
    ('csharp', 'C#'),
    ('php', 'PHP'),
    ('go', 'Go'),
    ('ruby', 'Ruby'),
    ('rust', 'Rust'),
    ('typescript', 'TypeScript'),
]
    language = forms.ChoiceField(choices=LANGUAGE_CHOICES)
    code = forms.CharField(widget=forms.Textarea(attrs={
        'rows': 15,
        'class': 'form-control'
    }))