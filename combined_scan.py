# combined_scan.py (port tarama + banner grabbing birlikte)
from port_scanner import FastPortScanner
from banner_grabber import BannerGrabber
from colorama import init, Fore

init()
GREEN = Fore.GREEN
CYAN = Fore.CYAN
YELLOW = Fore.YELLOW
RESET = Fore.RESET

def full_recon(target_ip):
    """Tam keşif: Port tarama + Banner grabbing"""
    
    print(f"\n{CYAN}{'='*60}{RESET}")
    print(f"{CYAN}[*] TAM KEŞİF BAŞLATILIYOR: {target_ip}{RESET}")
    print(f"{CYAN}{'='*60}{RESET}")
    
    # 1. Port tarama
    scanner = FastPortScanner(target_ip, n_threads=100)
    open_ports = scanner.scan("1-65535")
    
    if not open_ports:
        print(f"\n{YELLOW}[!] Açık port bulunamadı!{RESET}")
        return
    
    # 2. Banner grabbing
    grabber = BannerGrabber(timeout=3)
    print(f"\n{CYAN}[*] Banner bilgileri toplanıyor...{RESET}")
    
    print(f"\n{GREEN}{'PORT':<10} {'BANNER'}{RESET}")
    print(f"{GREEN}{'-'*60}{RESET}")
    
    for port_info in open_ports:
        port = port_info if isinstance(port_info, int) else port_info['port']
        banner = grabber.grab_banner(target_ip, port)
        print(f" {port:<10} {banner[:50]}")
    
    print(f"{GREEN}{'-'*60}{RESET}")


if __name__ == "__main__":
    target = input("Hedef IP: ")
    full_recon(target)