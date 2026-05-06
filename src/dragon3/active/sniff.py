from scapy.all import *
import os
import time
from threading import Thread


cipher_list = ['Group', 'WEP-40', 'TKIP', 'N/A', 'CCMP', 'WEP-104']
akm_list = ['N/A', '802.1X', 'PSK', '802.1X (FT)']
AKM_TYPES = {
    b"\x00\x0f\xac\x01": "802.1X",
    b"\x00\x0f\xac\x02": "PSK",
    b"\x00\x0f\xac\x05": "802.1X-SHA256",
    b"\x00\x0f\xac\x08": "SAE (WPA3-Personal)",
    b"\x00\x0f\xac\x09": "SAE-192 / Suite-B (WPA3-Enterprise 192-bit)",
}

seen = set()

def decode_cipher(cipher):
    return {
        b"\x00\x0f\xac\x00": "Use group",
        b"\x00\x0f\xac\x02": "TKIP",
        b"\x00\x0f\xac\x04": "CCMP",
        b"\x00\x0f\xac\x09": "GCMP-256",
    }.get(cipher, "Unknown")

def channel_hopping(interface,ch_timing):
    ch = 1
    while True:
        os.system(f"iw dev {interface} set channel {ch}")
        ch = ch % 14 + 1
        time.sleep(ch_timing)

def parse_rsn(pkt):
    rsn = pkt.getlayer(Dot11Elt, ID=48)
    if not rsn:
        return [], []

    data = bytes(rsn.info)
    pos = 0

    try:
        pos += 2
        group_cipher = data[pos:pos+4]
        pos += 4

        pairwise_count = int.from_bytes(data[pos:pos+2], "little")
        pos += 2
        pairwise = [data[pos+4*i:pos+4*(i+1)] for i in range(pairwise_count)]
        pos += 4 * pairwise_count

        akm_count = int.from_bytes(data[pos:pos+2], "little")
        pos += 2
        akms = [data[pos+4*i:pos+4*(i+1)] for i in range(akm_count)]

        return pairwise, akms

    except:
        return [], []
    

def classify_wpa3(akms):
    if b"\x00\x0f\xac\x08" in akms:
        if b"\x00\x0f\xac\x02" in akms:
            return "WPA3-Personal (transition)"
        return "WPA3-Personal"
    
    if b"\x00\x0f\xac\x09" in akms:
        return "WPA3-Enterprise"
    
    if any(a in akms for a in [b"\x00\x0f\xac\x01", b"\x00\x0f\xac\x05"]):
        return "WPA2/WPA3 Enterprise (mixed or legacy)"
    
    return "Unknown"


def packet_handler(pkt):
    if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
        
        bssid = pkt[Dot11].addr2
        if bssid in seen:
            return
        seen.add(bssid)
        
        ssid = pkt[Dot11Elt].info.decode(errors="ignore")

        try:
            dbm_signal = pkt.dBm_AntSignal
        except:
            dbm_signal = "N/A"
        if pkt.haslayer(RSNCipherSuite):
            rsn_cipher_suite = pkt.getlayer(RSNCipherSuite)
            cipher = cipher_list[rsn_cipher_suite.fields['cipher']]
        else:
            cipher = "Open"
        
        if pkt.haslayer(AKMSuite):
            akm_suite = pkt.getlayer(AKMSuite)
            akm = akm_list[akm_suite.fields['suite']]
        else:
            akm = "Open"

        try:
            channel = pkt[Dot11Elt:3].info[0]
        except:
            channel = "?"
        pairwise, akms = parse_rsn(pkt)
        cipher = ",".join(decode_cipher(c) for c in pairwise) if pairwise else "Open"
        sae = b"\x00\x0f\xac\x08" in akms
        print(f"SSID: {ssid} \t| BSSID: {bssid} \t| Signal: {dbm_signal} \t| Cipher {cipher} \t| AKM Suite {akm} \t| SAE: {sae} \t| SAE Type: {classify_wpa3(akms)} | Channel: {channel}")

def main():
    channel_change = Thread(target=channel_hopping("wlan0",0.5))
    channel_change.daemon = True
    channel_change.start()
    sniff(iface="wlan0", prn=packet_handler, store=False)

main()