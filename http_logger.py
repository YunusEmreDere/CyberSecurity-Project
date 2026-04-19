from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from colorama import Fore, Style, init
import os

init()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "http_logs.txt")


def write_log(message):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(message + "\n")


class Handler(BaseHTTPRequestHandler):

    def do_GET(self):
        time = datetime.now().strftime("%H:%M:%S")
        log = f"[{time}] GET -> {self.client_address[0]} {self.path}"

        print(Fore.GREEN + "[HTTP]" + Style.RESET_ALL, log)
        write_log(log)

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"GET OK")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode(errors="ignore")

        time = datetime.now().strftime("%H:%M:%S")
        log = f"[{time}] POST -> {self.client_address[0]} DATA: {data}"

        print(Fore.GREEN + "[HTTP]" + Style.RESET_ALL, log)
        write_log(log)

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"POST OK")

    def log_message(self, format, *args):
        return


def start_http_logger():
    print(f"[+] Log dosyası: {LOG_FILE}")
    server = HTTPServer(("0.0.0.0", 8080), Handler)
    print("[+] HTTP Logger aktif (8080)")
    print("[+] Durdurmak için CTRL+C")
    server.serve_forever()


if __name__ == "__main__":
    start_http_logger()
