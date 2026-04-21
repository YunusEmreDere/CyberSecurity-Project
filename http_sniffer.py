import re
import threading
import queue
from datetime import datetime
from urllib.parse import urlparse, parse_qs, unquote_plus
import base64


class HTTPSniffer:
    def __init__(self):
        self.captured_data = []
        self.log_file = "captured_logs.txt"
        self.queue = queue.Queue()
        self.stop_event = threading.Event()
        self.thread = None

    def log(self, url, username, password):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        log_text = f"""
==================================================
[!] TEST CREDENTIAL ALGILANDI! {timestamp}
==================================================
URL: {url}
Username: {username}
Password: {password}
==================================================
"""

        print(log_text)

        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(log_text + "\n")

    def extract_from_get(self, raw):
        try:
            line = raw.splitlines()[0]
            path = line.split()[1]
            parsed = urlparse(path)
            params = parse_qs(parsed.query)

            username = params.get("username", [""])[0]
            password = params.get("password", [""])[0]

            if username or password:
                return path, username, password
        except:
            return None

    def extract_from_post(self, raw):
        try:
            parts = raw.split("\r\n\r\n")
            if len(parts) < 2:
                return None

            headers, body = parts
            body = unquote_plus(body)

            pairs = dict(item.split("=") for item in body.split("&") if "=" in item)

            username = pairs.get("username", "")
            password = pairs.get("password", "")

            if username or password:
                path = headers.splitlines()[0].split()[1]
                return path, username, password
        except:
            return None

    def extract_basic_auth(self, raw):
        try:
            match = re.search(r"Authorization:\s*Basic\s+(.+)", raw)
            if not match:
                return None

            encoded = match.group(1)
            decoded = base64.b64decode(encoded).decode()

            if ":" in decoded:
                username, password = decoded.split(":", 1)
                return "BasicAuth", username, password
        except:
            return None

    def packet_callback(self, raw_data):
        result = (
            self.extract_from_post(raw_data)
            or self.extract_from_get(raw_data)
            or self.extract_basic_auth(raw_data)
        )

        if result:
            url, username, password = result
            self.captured_data.append(result)
            self.log(url, username, password)

    def worker(self):
        while not self.stop_event.is_set():
            try:
                data = self.queue.get(timeout=0.5)
                self.packet_callback(data)
                self.queue.task_done()
            except:
                continue

    def start(self):
        print("[+] HTTPSniffer başlatıldı (TEST MODU)")

        self.stop_event.clear()
        self.thread = threading.Thread(target=self.worker, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        print("[+] HTTPSniffer durduruldu")

    def submit_test_data(self, raw_http):
        self.queue.put(raw_http)

    def get_captured_data(self):
        return self.captured_data
