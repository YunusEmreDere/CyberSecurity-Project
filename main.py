import sys
import os

from network_scanner import Scan
from detect_os import os_detect_with_ttl
from port_scanner import port_scan_menu
from banner_grabber import banner_grab_menu
from http_logger import start_http_logger


def scan(dest_ip):
    print("\n" + "=" * 80)
    print("         AĞ TARAMA VE OS TESPİT ARACI")
    print("=" * 80)

    scanner = Scan()
    devices = scanner.Arp(dest_ip)

    if not devices:
        print("\n[!] Hiç cihaz bulunamadı!")
        return

    print("\n" + "=" * 80)
    print("         İŞLETİM SİSTEMİ TESPİTİ")
    print("=" * 80)

    print("\nIp Adresi\t\tMac Adresi\t\tVendor\t\tOS")
    print("-" * 100)

    for device in devices:
        ip = device['ip']
        mac = device['mac']
        vendor = device['vendor']
        os_predict = os_detect_with_ttl(ip)

        print(f"{ip}\t{mac}\t{vendor[:20]}\t{os_predict}")

    print(f"\n[+] Toplam {len(devices)} cihaz bulundu.")


def ana_menu():
    while True:
        print("\n" + "=" * 50)
        print("       AĞ GÜVENLİK ARACI")
        print("=" * 50)
        print("1. Ağ Tara + OS Tespit")
        print("2. Sadece OS Tespit")
        print("3. Port Tarama")
        print("4. Banner Grabber")
        print("5. Açık Port + Banner")
        print("6. HTTP Logger")
        print("7. Çıkış")
        print("-" * 50)

        try:
            choice = int(input("Seçiminiz: "))
        except:
            print("[!] Hatalı giriş")
            continue

        match choice:

            case 1:
                ip = input("Ağ aralığı (örn: 192.168.1.0/24): ")
                scan(ip)

            case 2:
                ip = input("IP gir: ")
                print(os_detect_with_ttl(ip))

            case 3:
                port_scan_menu()

            case 4:
                banner_grab_menu()

            case 5:
                os.system("python3 combined_scan.py")

            case 6:
                print("[+] HTTP Logger başlatılıyor...")
                start_http_logger()

            case 7:
                print("Çıkılıyor...")
                break

            case _:
                print("[!] 1-7 arası seç")


if __name__ == "__main__":
    try:
        ana_menu()
    except KeyboardInterrupt:
        print("\n[!] Program durduruldu")
