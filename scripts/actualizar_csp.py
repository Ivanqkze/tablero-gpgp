"""Recalcula la política de seguridad de contenido (CSP) de index.html.

Cada vez que se edite un bloque <script> sin src, su huella cambia y el navegador
lo bloquearía. Este script vuelve a calcular las huellas SHA-256 de todos los
bloques en línea y reescribe la etiqueta <meta http-equiv="Content-Security-Policy">.
Uso: python3 scripts/actualizar_csp.py
"""
import base64, hashlib, pathlib, re

ARCHIVO = pathlib.Path(__file__).resolve().parent.parent / 'index.html'
html = ARCHIVO.read_text(encoding='utf-8')

bloques = re.findall(r'<script>(.*?)</script>', html, flags=re.S)
huellas = ["'sha256-" + base64.b64encode(hashlib.sha256(b.encode('utf-8')).digest()).decode() + "'" for b in bloques]

politica = '; '.join([
    "default-src 'none'",
    "script-src https://cdnjs.cloudflare.com " + ' '.join(huellas),
    "style-src 'unsafe-inline'",
    "font-src data:",
    "img-src 'self' data:",
    "connect-src https://docs.google.com https://*.googleusercontent.com",
    "base-uri 'none'",
    "form-action 'none'",
    "object-src 'none'",
    "frame-src 'none'",
    "upgrade-insecure-requests",
])
meta = f'<meta http-equiv="Content-Security-Policy" content="{politica}">'
nuevo, n = re.subn(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">', meta, html)
assert n == 1, 'No se encontró la etiqueta CSP en index.html'
ARCHIVO.write_text(nuevo, encoding='utf-8')
print(f'CSP actualizada: {len(huellas)} bloques de script en línea.')
