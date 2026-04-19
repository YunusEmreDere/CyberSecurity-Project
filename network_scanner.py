import scapy.all as scapy
import pymanuf

class Scan:
    """
    Ağdaki cihazları tespit etmek için kullanılan sınıf
    """

    def get_vendor(self, mac_address):
        """MAC adresinden vendor bilgisini al"""
        try:
            # lookup fonksiyonu MAC alır, vendor döndürür
            vendor = pymanuf.lookup(mac_address)
            if vendor:
                return vendor
            else:
                return "It Doesn't Know"
        except:
            return "It Doesn't Know"

    def Arp(self, ip_destination):
        """
        Verilen IP aralığındaki tüm cihazları ARP request ile bulur
        
        Parametreler:
            ip_destination: Taranacak ağ aralığı (örnek: '192.168.1.0/24')
        
        Dönen değer:
            Liste: Her cihaz için {'ip': '...', 'mac': '...'} sözlüğü
        """
        
        # Gelen IP aralığını sınıf değişkenine kaydet
        self.ip_destination = ip_destination
        
        # Ekrana bilgi yazdır
        print(f"\n[+] Taranıyor: {ip_destination}")
        print("[+] Lütfen bekleyin...\n")
        
        # 1. ARP request paketi oluştur
        arp_request = scapy.ARP(pdst=ip_destination)
        
        # 2. Ethernet frame oluştur (broadcast - herkese gönder)
        broadcast_frame = scapy.Ether(dst='ff:ff:ff:ff:ff:ff')
        
        # 3. İki katmanı birleştir (Ethernet + ARP)
        request = broadcast_frame / arp_request
        
        # 4. Paketi gönder ve cevapları topla
        answered, unanswered = scapy.srp(
            request, 
            timeout=2, 
            verbose=False
        )
        
        # 5. Sonuçları tablo halinde göster
        print("IP Adresi\t\t\tMAC Adresi\t\t\t\tVendor")
        print("-" * 110)
        
        # Tespit edilen cihazları saklayacağımız liste
        answered_list = []
        
        # Her cevap veren cihaz için
        for answer in answered:
            # Cevap veren cihazın bilgilerini al
            ip_address = answer[1].psrc
            mac_address = answer[1].hwsrc
            
            vendor = self.get_vendor(mac_address)

            # Listeye ekle
            answered_list.append({
                'ip': ip_address,
                'mac': mac_address,
                'vendor': vendor
            })
            
            # Tabloya yazdır
            print(f"{ip_address}\t\t\t{mac_address}\t\t\t{vendor}")
            print("-" * 110)
        
        # Toplam bulunan cihaz sayısını göster
        print(f"\n[+] Toplam {len(answered_list)} cihaz bulundu.")
        
        # Listeyi döndür
        return answered_list


# ============= FONKSİYONLAR =============

def menu_goster():
    """Ana menüyü gösterir"""
    print("\n" + "=" * 40)
    print("       AĞ TARAMA ARACI")
    print("=" * 40)
    print("1. Varsayılan ağı tara (192.168.1.0/24)")
    print("2. Özel IP aralığı gir")
    print("3. Çıkış")
    print("-" * 40)


def main():
    """Ana program döngüsü"""
    # Scan sınıfından bir nesne oluştur
    tarayici = Scan()
    
    while True:
        menu_goster()
        
        try:
            choice = int(input("Seçiminiz: "))
        except ValueError:
            print("\n[!] Lütfen geçerli bir sayı girin!")
            continue
        
        match choice:
            case 1:
                default_ip_dest = '192.168.1.0/24'
                tarayici.Arp(default_ip_dest)  # Nesne üzerinden çağır
            
            case 2:
                print("\n[+] Özel ağ aralığı girin")
                print("    Örnek: 192.168.1.0/24 veya 10.0.0.0/24")
                ozel_ip = input("    IP aralığı: ")
                
                if ozel_ip.strip():
                    tarayici.Arp(ozel_ip)  # Nesne üzerinden çağır
                else:
                    print("[!] Geçersiz giriş! Ana menüye dönülüyor.")
            
            case 3:
                print("\n[+] Programdan çıkılıyor...")
                break
            
            case _:
                print("\n[!] Hatalı seçim! Lütfen 1, 2 veya 3 girin.")
        
        # Devam etmek ister misin?
        if choice != 3:  # Çıkış seçilmediyse
            print("\n" + "-" * 40)
            input("Ana menüye dönmek için Enter'a basın...")
    
    print("\n[+] Program sonlandırıldı.")


# Programı çalıştır
if __name__ == "__main__":
    main()