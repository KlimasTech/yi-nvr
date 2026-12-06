"""Składa app/static/index.html z ui/head.html (styl wspólny z yi-cam) + ui/body.html
i sprawdza skrypt przez `node --check`."""
import pathlib, re, subprocess, shutil, tempfile

root = pathlib.Path(__file__).resolve().parent
html = (root / "ui" / "head.html").read_text("utf8") + (root / "ui" / "body.html").read_text("utf8")
out = root / "app" / "static"
out.mkdir(parents=True, exist_ok=True)
(out / "index.html").write_text(html, "utf8", newline="\n")
js = re.findall(r"<script>(.*?)</script>", html, re.S)[-1]
node = shutil.which("node")
if node:
    tmp = pathlib.Path(tempfile.gettempdir()) / "yi-nvr-check.js"
    tmp.write_text(js, "utf8")
    r = subprocess.run([node, "--check", str(tmp)], capture_output=True, text=True)
    print("node --check:", "OK" if r.returncode == 0 else r.stderr)
print("index.html", len(html), "B")
