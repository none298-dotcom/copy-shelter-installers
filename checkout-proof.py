"""Runs a checkout helper against local stand-in pages and saves screenshots. Nothing is paid.
Usage: checkout-proof.py <helper> <output folder>"""
import http.server, os, subprocess, sys, threading, time

helper, out = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(out, exist_ok=True)

PAGES = {
    "/pay": b"<h1>Stand-in checkout</h1><p>Stripe's page appears here.</p>",
    "/pay-then-thanks": b"<h1>Paying</h1><script>setTimeout(()=>location='/thanks?session_id=1',2000)</script>",
    "/back": b"<script>setTimeout(()=>location='/pricing',2000)</script>",
}

class Pages(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(PAGES.get(self.path.split("?")[0], b"ok"))
    def log_message(self, *a):
        pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Pages)
threading.Thread(target=server.serve_forever, daemon=True).start()
site = "http://127.0.0.1:%d" % server.server_port

def shot(name):
    path = os.path.join(out, name + ".png")
    if os.name == "nt":
        from PIL import ImageGrab
        ImageGrab.grab().save(path)
    else:
        subprocess.run(["import", "-window", "root", path], check=True)

failed = []
def run(name, url, want_code, want_words):
    p = subprocess.Popen([helper, "--parent", "100,60,900,700", "--dev-origin", site],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    said = []
    reader = threading.Thread(target=lambda: said.extend(l.strip() for l in p.stdout), daemon=True)
    reader.start()
    p.stdin.write(url + "\ntitle=Copy Shelter\nclose=Close\nnote=Payment by Stripe\nstart\n")
    p.stdin.flush()
    try:
        code = p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        shot(name)
        p.stdin.close()  # What the app going away looks like.
        try:
            code = p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill(); code = "stuck"
    reader.join(timeout=5)
    words = [w.split()[0] for w in said if w]
    ok = code == want_code and all(w in words for w in want_words)
    print("PASS" if ok else "FAIL", name, "exit", code, said, "" if ok else p.stderr.read()[-2000:], flush=True)
    if not ok:
        failed.append(name)

run("window", site + "/pay", 0, ["READY"])
run("paid", site + "/pay-then-thanks", 10, ["READY", "COMPLETED"])
run("went-back", site + "/back", 0, ["READY", "CANCELED"])
run("refused", "https://example.com/", 11, ["BLOCKED"])
run("real-https", "https://stripe.com/", 0, ["READY"])
sys.exit(1 if failed else 0)
