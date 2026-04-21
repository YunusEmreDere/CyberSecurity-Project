import os
import time

from network_scanner import Scan
from detect_os import os_detect_with_ttl
from port_scanner import port_scan_menu
from banner_grabber import banner_grab_menu
from http_logger import start_http_logger
from http_sniffer import HTTPSniffer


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
        ip = device["ip"]
        mac = device["mac"]
        vendor = device["vendor"]
        os_predict = os_detect_with_ttl(ip)

        print(f"{ip}\t{mac}\t{vendor[:20]}\t{os_predict}")

    print(f"\n[+] Toplam {len(devices)} cihaz bulundu.")


def only_os_detect():
    print("\n" + "=" * 40)
    print("     OS TESPİT ARACI")
    print("=" * 40)

    ip = input("\nIP adresini girin: ").strip()
    if not ip:
        print("[!] Geçersiz IP!")
        return

    result = os_detect_with_ttl(ip)
    print(f"\n[+] {ip} -> {result}")


def combined_scan_menu():
    print("\n[+] Tam keşif aracı başlatılıyor...")
    os.system("python3 combined_scan.py")


def http_sniffer_test_menu():
    print("\n[+] HTTP Sniffer test başlatılıyor...")

    sniffer = HTTPSniffer()
    sniffer.start()

    get_req = (
        "GET /login?username=admin&password=12345 HTTP/1.1\r\n"
        "Host: test\r\n\r\n"
    )

    post_req = (
        "POST /login HTTP/1.1\r\n"
        "Host: test\r\n\r\n"
        "username=admin&password=12345"
    )

    basic_req = (
        "GET / HTTP/1.1\r\n"
        "Authorization: Basic YWRtaW46cGFzc3dvcmQ=\r\n\r\n"
    )

    sniffer.submit_test_data(get_req)
    sniffer.submit_test_data(post_req)
    sniffer.submit_test_data(basic_req)

    time.sleep(1)

    print("\n[+] Yakalanan veriler:")
    print(sniffer.get_captured_data())

    sniffer.stop()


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
        print("7. HTTP Sniffer (Test Mode)")
        print("8. Çıkış")
        print("-" * 50)

        try:
            choice = int(input("Seçiminiz: "))
        except ValueError:
            print("[!] Hatalı giriş")
            continue

        match choice:
            case 1:
                ip = input("Ağ aralığı (örn: 192.168.1.0/24): ").strip()
                if ip:
                    scan(ip)
                else:
                    print("[!] Geçersiz ağ aralığı")

            case 2:
                only_os_detect()

            case 3:
                port_scan_menu()

            case 4:
                banner_grab_menu()

            case 5:
                combined_scan_menu()

            case 6:
                print("[+] HTTP Logger başlatılıyor...")
                start_http_logger()

            case 7:
                http_sniffer_test_menu()

            case 8:
                print("Çıkılıyor...")
                break

            case _:
                print("[!] 1-8 arası seçim yapın")


if __name__ == "__main__":
    try:
        ana_menu()
    except KeyboardInterrupt:
        print("\n[!] Program durduruldu")
