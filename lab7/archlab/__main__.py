"""Запуск: python -m archlab [--port 8077] [--no-browser]."""

import argparse
import threading
import webbrowser

from archlab.server import make_server


def main():
    parser = argparse.ArgumentParser(description="ArchLab — проектирование безопасной архитектуры")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8077)
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер автоматически")
    args = parser.parse_args()
    server = make_server(args.host, args.port)
    url = f"http://{args.host}:{args.port}/"
    print(f"ArchLab запущен: {url}  (остановка — Ctrl+C)")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
