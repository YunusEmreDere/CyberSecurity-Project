#!/usr/bin/env python3
"""
OS Parmak İzi Modülü - TTL ile işletim sistemi tespiti
"""

from scapy.all import IP, ICMP, sr1

def os_detect_with_ttl(dest_ip):
    """
    TTL değerine bakarak işletim sistemi tahmini yapar
    
    Parametreler:
        dest_ip: Tespit yapılacak IP adresi
    
    Dönen değer:
        string: Tahmini işletim sistemi
    """
    try:
        package = IP(dst=dest_ip)/ICMP()
        answer = sr1(package, timeout=2, verbose=0)

        if answer:
            ttl = answer[IP].ttl
            
            if ttl <= 64:
                return "Linux / Unix / macOS"
            elif ttl <= 128:
                return "Windows"
            elif ttl <= 255:
                return "Solaris / Cisco IOS"
            else:
                return "Özel ayar"
        else:
            return "Cevap alınamadı"
    except Exception as e:
        return f"Hata: {e}"


def os_detect_multiple(ip_listesi):
    """
    Birden fazla IP için OS tespiti yapar
    
    Parametreler:
        ip_listesi: IP adresleri listesi
    
    Dönen değer:
        dict: {ip: os_tahmini}
    """
    results = {}
    for ip in ip_listesi:
        results[ip] = os_detect_with_ttl(ip)
    return results


# Doğrudan çalıştırılırsa test et
if __name__ == "__main__":
    test_ip = input("Test edilecek IP: ")
    result = os_detect_with_ttl(test_ip)
    print(f"\n[+] {test_ip} -> {result}")