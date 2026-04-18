# banner_grabber.py
import socket
import ssl
from colorama import init, Fore

init()
GREEN = Fore.GREEN
RESET = Fore.RESET
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
RED = Fore.RED

class BannerGrabber:
    """Servis banner'larını toplar"""
    
    # Farklı servisler için özel probe'lar (sorgu mesajları)
    PROBES = {
        21: b"QUIT\r\n",           # FTP
        22: b"",                   # SSH (banner hemen gelir)
        23: b"\r\n",              # Telnet
        25: b"EHLO test\r\n",     # SMTP
        80: b"HEAD / HTTP/1.0\r\n\r\n",  # HTTP
        110: b"QUIT\r\n",         # POP3
        143: b"QUIT\r\n",         # IMAP
        443: b"HEAD / HTTP/1.0\r\n\r\n", # HTTPS
        631: b"GET / HTTP/1.0\r\n\r\n",  # IPP (yazıcı)
        3306: b"",                # MySQL
        8080: b"HEAD / HTTP/1.0\r\n\r\n", # HTTP Proxy
        11434: b"GET / HTTP/1.0\r\n\r\n", # Ollama
    }
    
    def __init__(self, timeout=5):
        self.timeout = timeout
    
    def get_banner_tcp(self, ip, port):
        """TCP portundan banner al"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Porta özel probe gönder (varsa)
            probe = self.PROBES.get(port, b"\r\n")
            if probe:
                sock.send(probe)
            
            # Banner'ı al
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            # Banner'ı temizle (fazla boşlukları ve satır atlamaları ayıkla)
            banner = ' '.join(banner.split()[:20])  # İlk 20 kelime
            return banner if banner else "Banner alınamadı"
            
        except socket.timeout:
            return "Timeout"
        except ConnectionRefusedError:
            return "Bağlantı reddedildi"
        except Exception as e:
            return f"Hata: {str(e)[:50]}"
    
    def get_banner_ssl(self, ip, port):
        """SSL/TLS portundan banner al (HTTPS, SMTPS, vs.)"""
        try:
            context = ssl.create_default_context()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            ssl_sock = context.wrap_socket(sock, server_hostname=ip)
            
            # HTTP isteği gönder
            ssl_sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = ssl_sock.recv(1024).decode('utf-8', errors='ignore').strip()
            ssl_sock.close()
            
            banner = ' '.join(banner.split()[:20])
            return banner if banner else "Banner alınamadı"
            
        except Exception as e:
            return f"SSL Hatası: {str(e)[:50]}"
    
    def grab_banner(self, ip, port):
        """Port tipine göre banner al"""
        if port in [443, 465, 993, 995]:  # SSL/TLS portları
            return self.get_banner_ssl(ip, port)
        else:
            return self.get_banner_tcp(ip, port)
    
    def scan_ports_with_banner(self, ip, open_ports):
        """
        Açık portlardan banner al
        
        Parametreler:
            ip: Hedef IP adresi
            open_ports: Port listesi (PortScanner'dan gelen)
        
        Dönen değer:
            Liste: Her port için banner bilgisi
        """
        banners = []
        
        print(f"\n{CYAN}[*] Banner bilgileri toplanıyor...{RESET}")
        
        for port_info in open_ports:
            port = port_info if isinstance(port_info, int) else port_info['port']
            print(f"    Port {port} taranıyor...", end="\r")
            
            banner = self.grab_banner(ip, port)
            banners.append({
                'port': port,
                'banner': banner
            })
        
        print(f"\n{CYAN}[✓] Banner toplama tamamlandı!{RESET}")
        return banners
    
    def display_banners(self, ip, banners):
        """Banner sonuçlarını göster"""
        if not banners:
            print(f"\n{YELLOW}[!] Banner bilgisi bulunamadı.{RESET}")
            return
        
        print(f"\n{GREEN}{'='*70}{RESET}")
        print(f"{GREEN}[+] BANNER BİLGİLERİ - {ip}{RESET}")
        print(f"{GREEN}{'='*70}{RESET}")
        
        for b in banners:
            print(f"\n{YELLOW}[>] Port {b['port']}:{RESET}")
            print(f"    {b['banner'][:100]}")
            print(f"{CYAN}{'-'*50}{RESET}")


# Port scanner ile entegre kullanım için
def banner_grab_from_ports(ip, open_ports):
    """Açık portlardan banner al ve göster"""
    grabber = BannerGrabber(timeout=3)
    banners = grabber.scan_ports_with_banner(ip, open_ports)
    grabber.display_banners(ip, banners)
    return banners


# Tek port için banner alma (basit kullanım)
def simple_banner_grab():
    """Basit banner grabbing menüsü"""
    print(f"\n{CYAN}{'='*40}{RESET}")
    print(f"{CYAN}       BANNER GRABBING MODÜLÜ{RESET}")
    print(f"{CYAN}{'='*40}{RESET}")
    
    ip = input("\n[?] Hedef IP (örn: 192.168.1.1 veya localhost): ")
    if not ip.strip():
        print("[!] Geçersiz IP!")
        return
    
    port_str = input("[?] Port numarası (örn: 80, 443, 8080): ")
    if not port_str.strip():
        print("[!] Geçersiz port!")
        return
    
    try:
        port = int(port_str)
        grabber = BannerGrabber()
        banner = grabber.grab_banner(ip, port)
        
        if banner and "Hata" not in banner and "alınamadı" not in banner:
            print(f"\n{GREEN}[+] Banner:{RESET}")
            print(f"    {banner[:200]}")
        else:
            print(f"\n{YELLOW}[!] Banner alınamadı. Servis cevap vermiyor olabilir.{RESET}")
    except ValueError:
        print("[!] Port sayı olmalı!")


# Ana menüye entegre etmek için
def banner_grab_menu():
    """Banner grabbing ana menüsü"""
    print(f"\n{CYAN}{'='*40}{RESET}")
    print(f"{CYAN}       BANNER GRABBING MODÜLÜ{RESET}")
    print(f"{CYAN}{'='*40}{RESET}")
    print("1. Tek port tara")
    print("2. Açık portlardan banner al (Port Scanner ile birlikte)")
    print("3. Geri")
    
    secim = input("\nSeçiminiz: ")
    
    if secim == "1":
        simple_banner_grab()
    elif secim == "2":
        print("\n[!] Önce port tarama yapmalısınız.")
        print("[!] Port tarama sonucundaki açık portları kullanacağım.")
        
        from port_scanner import FastPortScanner
        target = input("Hedef IP: ")
        
        if not target.strip():
            print("[!] Geçersiz IP!")
            return
        
        scanner = FastPortScanner(target, n_threads=100)
        open_ports = scanner.scan("1-1024")
        
        if open_ports:
            banner_grab_from_ports(target, open_ports)
        else:
            print("[!] Açık port bulunamadı!")
    elif secim == "3":
        return
    else:
        print("[!] Hatalı seçim!")


if __name__ == "__main__":
    banner_grab_menu()