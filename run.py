"""Run the app at http://localhost:8000 using waitress (pure-Python, works on Windows/macOS/Linux).

Default bind: loopback only (IPv4 and IPv6). Set HOST=0.0.0.0 to expose on your LAN.
"""
import os

from waitress import serve

from app import create_app

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app = create_app()
    print(f"Gnomes Inventory Tracker running at http://localhost:{port}   (Ctrl+C to stop)")
    host = os.environ.get("HOST")
    if host:
        serve(app, host=host, port=port, threads=8)
    else:
        try:
            serve(app, listen=f"127.0.0.1:{port} [::1]:{port}", threads=8)
        except OSError:  # IPv6 unavailable on this machine
            serve(app, host="127.0.0.1", port=port, threads=8)
