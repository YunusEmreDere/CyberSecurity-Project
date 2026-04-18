# port_scanner.py
import socket
import threading
from queue import Queue
from colorama import init, Fore

init()
GREEN = Fore.GREEN
RESET = Fore.RESET
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
WHITE = Fore.WHITE

class FastPortScanner:
    """Multi-Thread Port Scanner - Sadece açık portları gösterir"""
    
    def __init__(self, target_host, n_threads=100):
        self.target_host = target_host
        self.n_threads = n_threads
        self.q = Queue()
        self.open_ports = []
        self.print_lock = threading.Lock()
        self.scanned_count = 0
        self.total_ports = 0
    
    def get_service_name(self, port):
        """Port numarasına göre servis adını döndürür"""
        try:
            # IANA kayıtlı servis adını al
            service = socket.getservbyport(port, 'tcp')
            return service
        except OSError:
            return "Bilinmiyor"
    
    def scan_port(self, port):
        """Tek bir portu tara"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((self.target_host, port))
            sock.close()
            
            # Sadece açık portları göster
            if result == 0:
                service = self.get_service_name(port)
                with self.print_lock:
                    print(f"{GREEN}[+] {self.target_host}:{port} açık {WHITE}({service}){RESET}")
                self.open_ports.append({
                    'port': port,
                    'service': service
                })
            
            # Progress göster (her 100 portta bir)
            with self.print_lock:
                self.scanned_count += 1
                if self.scanned_count % 100 == 0:
                    print(f"{CYAN}[*] İlerleme: {self.scanned_count}/{self.total_ports} port tarandı{RESET}", end="\r")
                    
        except:
            pass
    
    def scan_thread(self):
        while True:
            port = self.q.get()
            self.scan_port(port)
            self.q.task_done()
    
    def scan(self, port_range="1-1024"):
        """Port taramasını başlat"""
        start_port, end_port = map(int, port_range.split('-'))
        ports = range(start_port, end_port + 1)
        self.total_ports = len(ports)
        self.scanned_count = 0
        
        print(f"\n{CYAN}{'='*60}{RESET}")
        print(f"{CYAN}[+] HEDEF: {self.target_host}{RESET}")
        print(f"{CYAN}[+] PORT ARALIĞI: {start_port}-{end_port}{RESET}")
        print(f"{CYAN}[+] THREAD SAYISI: {self.n_threads}{RESET}")
        print(f"{CYAN}[+] TOPLAM PORT: {self.total_ports}{RESET}")
        print(f"{CYAN}{'='*60}{RESET}\n")
        
        # Thread'leri başlat
        for _ in range(self.n_threads):
            t = threading.Thread(target=self.scan_thread)
            t.daemon = True
            t.start()
        
        # Portları queue'ya ekle
        for port in ports:
            self.q.put(port)
        
        # Tüm işlemlerin bitmesini bekle
        self.q.join()
        
        print(f"\n\n{GREEN}{'='*60}{RESET}")
        print(f"{GREEN}[✓] TARAMA TAMAMLANDI!{RESET}")
        print(f"{GREEN}[+] Açık Port Sayısı: {len(self.open_ports)}{RESET}")
        print(f"{GREEN}{'='*60}{RESET}")
        
        return self.open_ports


# Ana menüye entegre etmek için
def port_scan_menu():
    """Port tarama menüsü"""
    print(f"\n{CYAN}{'='*40}{RESET}")
    print(f"{CYAN}       PORT TARAMA MODÜLÜ{RESET}")
    print(f"{CYAN}{'='*40}{RESET}")
    
    target = input("\n[?] Hedef IP: ")
    if not target.strip():
        print("[!] Geçersiz IP!")
        return
    
    print("\n[?] Port aralığı seçin:")
    print("    1. Yaygın portlar (1-1024)")
    print("    2. Tüm portlar (1-65535)")
    print("    3. Özel aralık")
    
    secim = input("Seçiminiz: ")
    
    if secim == "1":
        port_range = "1-1024"
    elif secim == "2":
        port_range = "1-65535"
    elif secim == "3":
        start = input("Başlangıç portu: ")
        end = input("Bitiş portu: ")
        port_range = f"{start}-{end}"
    else:
        print("[!] Hatalı seçim!")
        return
    
    # Thread sayısını ayarla (çok fazla port için artır)
    n_threads = 200 if port_range == "1-65535" else 100
    
    scanner = FastPortScanner(target, n_threads=n_threads)
    open_ports = scanner.scan(port_range)
    
    if open_ports:
        print(f"\n{YELLOW}[!] Açık Portlar ve Servisler:{RESET}")
        print(f"\n{CYAN}{'PORT':<10} {'SERVİS':<20}{RESET}")
        print(f"{CYAN}{'-'*30}{RESET}")
        for p in open_ports:
            print(f" {p['port']:<10} {p['service']:<20}")
        print(f"{CYAN}{'-'*30}{RESET}")
    else:
        print(f"\n{YELLOW}[!] Açık port bulunamadı.{RESET}")


if __name__ == "__main__":
    port_scan_menu()