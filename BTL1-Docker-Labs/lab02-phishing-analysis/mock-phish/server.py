from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

class MockPhishHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/r/3xAmPlE":
            self.send_response(301)
            self.send_header("Location", "http://localhost:8888/hgasdf/login.php?email=lily.smith@cerulean.local")
            self.send_header("Server", "nginx/1.18.0 (Mock-Shortener)")
            self.end_headers()
            return

        if parsed.path.startswith("/hgasdf/login.php"):
            qs = parse_qs(parsed.query)
            email = qs.get("email", ["user@cerulean.local"])[0]
            html = f"""<!doctype html>
<html><head><title>Sign in to Your Corporate Account</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto;border:1px solid #ccc;padding:24px;">
  <h2>Microsoft 365 Verification (LOCAL LAB SIMULATION)</h2>
  <p>Your mailbox session expired. Re-enter password to prevent suspension.</p>
  <form method="POST" action="/hgasdf/off.php">
    <label>Email:</label><br><input name="email" value="{email}" style="width:100%"><br><br>
    <label>Password:</label><br><input name="passwd" type="password" style="width:100%"><br><br>
    <button type="submit">Verify Now</button>
  </form>
</body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))
            return

        if parsed.path == "/pixel/track.gif":
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.end_headers()
            self.wfile.write(b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"404 - Mock Phishing Lab Root (No legitimate corporate homepage)")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        print(f"[CAPTURED_LAB_CREDS] path={self.path} body={body}", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"LAB_EXFIL_CAPTURED: Watch Chrome DevTools Network Tab -> POST /hgasdf/off.php")

if __name__ == "__main__":
    print("Mock Phishing Server listening on 0.0.0.0:8888", flush=True)
    HTTPServer(("0.0.0.0", 8888), MockPhishHandler).serve_forever()
