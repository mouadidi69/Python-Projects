#!/usr/bin/env python

import scapy.all as scapy
import argparse


def get_arguments():
    parse = argparse.ArgumentParser()
    parse.add_argument("-i","--interface",dest="interface",default="wlan0",help="Interface to scan")
    parse.add_argument("-r","--range",dest="range",help="Range to scan")
    options = parse.parse_args()
    if not options.interface:
        parse.error("[-] No interface specified, use --help for more information")
    elif not options.range:
        parse.error("[-] No range specified, use --help for more information")
    else:
        return options


def scan(ip,interface):
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast/arp_request
    answered_list, unanswered_list = scapy.srp(arp_request_broadcast,iface=interface,timeout=3,verbose=False)


    clients_list = []
    for element in answered_list:
        ip = element[1].psrc
        mac = element[1].hwsrc
        vendor = scapy.conf.manufdb._get_manuf(mac)
        client_dict = {"IP":ip,
                       "MAC":mac,
                       "Vendor": "Unknown" if vendor == mac else vendor}

        clients_list.append(client_dict)


    return clients_list


def print_result(result_list):
    print("IP\t\t\tMAC Address\t\t\tVendor")
    print("-" * 70)

    for client in result_list:
        print(f"{client['IP']}\t\t{client['MAC']}\t\t{client['Vendor']}")

    print(f"\nReplies received: {len(result_list)}")



options = get_arguments()
result_list = scan(options.range, options.interface)
print_result(result_list)