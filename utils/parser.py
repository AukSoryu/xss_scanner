"""HTML and URL parsing helpers."""

from bs4 import BeautifulSoup

from urllib.parse import (
    urljoin,
    urlparse,
    parse_qs
)

def extract_forms(url, html):
    soup = BeautifulSoup(html, "html.parser")
    forms = []

    for form in soup.find_all("form"):
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        enctype = form.get("enctype", "application/x-www-form-urlencoded").lower()
        inputs = []

        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if name:
                inputs.append(name)

        forms.append({
            "action": urljoin(url, action),
            "method": method,
            "enctype": enctype,
            "inputs": inputs,
        })

    return forms


def extract_url_params(url):
    parsed = urlparse(url)
    return list(parse_qs(parsed.query, keep_blank_values=True).keys())
