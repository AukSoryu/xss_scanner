"""
Payload 出现在：
HTML
属性
JS
注释
textarea
"""
from bs4 import BeautifulSoup

def detect_context(html, payload):

    contexts = []

    soup = BeautifulSoup(
        html,
        "html.parser"
    )

    # HTML正文
    if payload in soup.get_text():

        contexts.append("html")

    # HTML属性
    for tag in soup.find_all():

        for attr, value in tag.attrs.items():

            if isinstance(value, list):

                value = " ".join(value)

            if payload in str(value):

                contexts.append("attribute")

    # JavaScript
    scripts = soup.find_all("script")

    for script in scripts:

        if script.string:

            if payload in script.string:

                contexts.append("javascript")

    # textarea
    textareas = soup.find_all("textarea")

    for ta in textareas:

        if ta.text:

            if payload in ta.text:

                contexts.append("textarea")

    return list(
        set(contexts)
    )