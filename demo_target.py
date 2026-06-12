"""Local intentionally vulnerable demo target for authorized scanner demos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class DemoHandler(BaseHTTPRequestHandler):
    stored_messages = []

    def log_message(self, fmt, *args):
        return

    def _send_html(self, html_text):
        body = html_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        q = query.get("q", [""])[0]
        name = query.get("name", ["guest"])[0]

        if parsed.path == "/profile":
            self._send_html(
                f"""
                <!doctype html>
                <html>
                <head><title>Demo Profile</title></head>
                <body>
                  <nav><a href="/?q=seed">search</a> <a href="/profile?name=guest">profile</a> <a href="/guestbook">guestbook</a></nav>
                  <h1>Profile</h1>
                  <input value="{name}">
                </body>
                </html>
                """
            )
            return

        if parsed.path == "/guestbook":
            items = "\n".join(f"<li>{message}</li>" for message in self.stored_messages)
            self._send_html(
                f"""
                <!doctype html>
                <html>
                <head><title>Demo Guestbook</title></head>
                <body>
                  <nav><a href="/?q=seed">search</a> <a href="/profile?name=guest">profile</a></nav>
                  <h1>Guestbook</h1>
                  <form action="/guestbook" method="post">
                    <input name="message">
                    <button>Save</button>
                  </form>
                  <ul>{items}</ul>
                </body>
                </html>
                """
            )
            return

        self._send_html(
            f"""
            <!doctype html>
            <html>
            <head><title>Demo Search</title></head>
            <body>
              <nav><a href="/?q=seed">search</a> <a href="/profile?name=guest">profile</a> <a href="/guestbook">guestbook</a></nav>
              <h1>Search</h1>
              <form action="/" method="get"><input name="q"><button>Search</button></form>
              <section id="result">{q}</section>
            </body>
            </html>
            """
        )

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        data = parse_qs(body, keep_blank_values=True)

        if parsed.path == "/guestbook":
            self.stored_messages.append(data.get("message", [""])[0])
            self.send_response(302)
            self.send_header("Location", "/guestbook")
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


def run_demo_server(host="127.0.0.1", port=0):
    server = ThreadingHTTPServer((host, port), DemoHandler)
    return server


if __name__ == "__main__":
    server = run_demo_server(port=8765)
    print("Demo target: http://127.0.0.1:8765/?q=seed")
    server.serve_forever()
