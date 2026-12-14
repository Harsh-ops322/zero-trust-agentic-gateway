def wrap_untrusted(source: str, text: str) -> str:
    text = text.replace("<untrusted", "&lt;untrusted").replace("</untrusted", "&lt;/untrusted")
    return f'<untrusted source="{source}">\n{text}\n</untrusted>'
