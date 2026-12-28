import os
import subprocess
import socket
import re
import nmap3
from colorama import *
from scapy.all import IP, TCP, UDP, ICMP
import ftplib
import requests
import sys
import platform
import time
import getpass
def checker():
    root_checker = os.getuid()
    if root_checker != 0:
        print(Fore.RED + "[#] " + Fore.WHITE + "Please run as sudo")
        sys.exit(2)
        return
checker()
def packet_analyzer():

    print(Fore.CYAN + "\n========== PACKET ANALYZER ==========")

    print(Fore.YELLOW + "\n[1] TCP Packet Analysis")
    print("[2] UDP Packet Analysis")
    print("[3] ICMP Packet Analysis")
    print("[0] Back to Menu")

    choice = input(Fore.GREEN + "\n[+] Select Packet Type: ").strip()

    if choice == "0":
        return

    if choice not in ("1", "2", "3"):
        print(Fore.RED + "[-] Invalid Choice!")
        return

    target_ip = input(
        Fore.GREEN + "[+] Enter Target IP Address: "
    ).strip()

    # IPv4 Validation
    try:
        socket.inet_aton(target_ip)

    except OSError:
        print(Fore.RED + "[-] Invalid IP Address!")
        return

    # Packet Creation
    try:

        if choice == "1":

            try:
                port = int(input(
                    Fore.GREEN + "[+] Enter TCP Port: "
                ))

                if not 1 <= port <= 65535:
                    raise ValueError

            except ValueError:
                print(Fore.RED + "[-] Invalid TCP Port!")
                return

            packet = (
                IP(dst=target_ip) /
                TCP(dport=port)
            )

        elif choice == "2":

            try:
                port = int(input(
                    Fore.GREEN + "[+] Enter UDP Port: "
                ))

                if not 1 <= port <= 65535:
                    raise ValueError

            except ValueError:
                print(Fore.RED + "[-] Invalid UDP Port!")
                return

            packet = (
                IP(dst=target_ip) /
                UDP(dport=port)
            )

        elif choice == "3":

            packet = (
                IP(dst=target_ip) /
                ICMP()
            )

        # Packet Summary
        print(Fore.GREEN + "\n[+] Packet Summary:")
        print(packet.summary())

        # IP Information
        ip = packet[IP]

        print(Fore.CYAN + "\n========== IP INFORMATION ==========")
        print(Fore.YELLOW + "Destination IP:", ip.dst)
        print("TTL:", ip.ttl)
        print("Protocol:", ip.proto)

        # TCP Information
        if packet.haslayer(TCP):

            tcp = packet[TCP]

            print(Fore.CYAN + "\n========== TCP INFORMATION ==========")
            print(Fore.YELLOW + "Source Port:", tcp.sport)
            print("Destination Port:", tcp.dport)
            print("Flags:", tcp.flags)

        # UDP Information
        elif packet.haslayer(UDP):

            udp = packet[UDP]

            print(Fore.CYAN + "\n========== UDP INFORMATION ==========")
            print(Fore.YELLOW + "Source Port:", udp.sport)
            print("Destination Port:", udp.dport)

        # ICMP Information
        elif packet.haslayer(ICMP):

            icmp = packet[ICMP]

            print(Fore.CYAN + "\n========== ICMP INFORMATION ==========")
            print(Fore.YELLOW + "Type:", icmp.type)
            print("Code:", icmp.code)

        # Complete Packet Structure
        print(Fore.GREEN + "\n[+] Complete Packet Structure:")
        packet.show()

    except Exception as error:

        print(
            Fore.RED +
            "\n[-] Packet Analyzer Error:",
            error
        )

init(autoreset=True)
def main():
    banner = r"""
      __                .__   __   .__  __   
    _/  |_  ____   ____ |  | |  | _|__|/  |_ 
    \   __\/  _ \ /  _ \|  | |  |/ /  \   __\
     |  | (  <_> |  <_> )  |_|    <|  ||  |  
     |__|  \____/ \____/|____/__|_ \__||__|  
                                  \/         """

    print(Fore.BLUE + banner)
    print(Fore.GREEN + "[1] " + Fore.WHITE + "System info")
    print(Fore.GREEN + "[2] " + Fore.WHITE + "Dns lookup")
    print(Fore.GREEN + "[3] " + Fore.WHITE + "TCP connectivity test ")
    print(Fore.GREEN + "[4] " + Fore.WHITE + "Http header checker ")
    print(Fore.GREEN + "[5] " + Fore.WHITE + "Nmap lab scanner ")
    print(Fore.GREEN + "[6] " + Fore.WHITE + "Packet Analyzer")
    print(Fore.GREEN + "[7] " + Fore.WHITE + "FTP connection test")
    print(Fore.GREEN + "[0] " + Fore.WHITE + "Exit")
    cmd = input(Fore.GREEN + "[*] " + Fore.WHITE + "Enter the choice :- ")

    if cmd == "1":
        print(Fore.GREEN + "[*] " + Fore.WHITE + "Finding the system info")
        try:
            username = os.getlogin()
        except OSError:
            username = getpass.getuser()

        cwd = os.getcwd()
        os_name = platform.system()
        hostname = socket.gethostname()
        root = os.getuid()
        try:
            ip = socket.gethostbyname(hostname)
        except socket.gaierror:
            ip = "Unavailable"
        v = platform.python_version()
        arch = platform.architecture()

        print(Fore.GREEN + "[#] System info " + Fore.WHITE + f"""
    Os: {os_name}
    Arch: {arch}
    hostname: {hostname}
    python version: {v}
    Local IP: {ip}
    System status: {root}
    Dir: {cwd}
    Username: {username}""")
        input("Press any key to continue.... ")
        os.system("clear")
        main()
        

    elif cmd == "2":
        dns=input(Fore.GREEN + "[+] " + Fore.WHITE + "Enter the domain name:- ")
        try:
            result = socket.gethostbyname(dns)
        except socket.gaierror:
            result = "[!] cannot be reached"
        print(Fore.GREEN + "[*] " + Fore.WHITE + f"Domain of the {dns} is {result}")
        input("Press any key to continue.... ")
        os.system("clear")
        main()
    elif cmd == "3":
        host = input(Fore.GREEN + "[+] " + Fore.WHITE + "Enter the host name :- ")
        try:
            port = int(input(Fore.GREEN + "[+] " + Fore.WHITE + "Enter the host port :- "))
        except ValueError:
            print(Fore.RED + "[-] " + Fore.WHITE + "Invalid port number!")
            sys.exit(1)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        try:
            s.connect((host, port))
            print(Fore.GREEN + "[*] " + Fore.WHITE + "TCP connection successfull !")
        except socket.timeout:
            print(Fore.RED + "[-] " + Fore.WHITE + "Connection timeout!")
        except OSError as error:
            print(Fore.RED + "[-] " + Fore.WHITE + f"Connection failed: {error}")
        finally:
            s.close()
            input("Press any key to continue.... ")
        os.system("clear")
        main()
    elif cmd == "4":
        web=input(Fore.GREEN + "[@] " + Fore.WHITE + "Enter the web url:- ")
        try:
            r=requests.get(web)
        except requests.exceptions.MissingSchema  as e:
            print("[!] error",e)
            return 
        print(Fore.YELLOW + "[@] " + Fore.WHITE + f"The header of this {web}")
        print(r.headers)
        yn=input(Fore.YELLOW + "[?] DO you want to save as a header.txt ? :- ")
        if yn.lower() == "y":
            with open("headers.txt", "w") as f:
                f.write(str(dict(r.headers)))
        else:
            
            input("Press any key to continue.... ")
        os.system("clear")
        main()
    elif cmd == "5":
        scanner = nmap3.Nmap()

        target = input(
            Fore.GREEN + "[+] " +
            Fore.WHITE + "Enter target IP: "
        )

        try:
            results = scanner.scan_top_ports(target)

            print("\n[+] Scan Results:")

            for host, data in results.items():
                print("\nHost:", host)

                if isinstance(data, dict):
                    print("[+] Services:")

                    for service in data.get("ports", []):
                        print(service)

        except Exception as error:
            print(Fore.RED + "[-] Scan Error:", error)

        input("Press any key to continue...")
        os.system("clear")
        main()
    elif cmd == "6":
               packet_analyzer()
               input("press any key to continue ... ")
               os.system("clear")
               main()
                   
    elif cmd == "7":

        server = input(Fore.GREEN + "[+] " + Fore.WHITE + "FTP server:- ")
        user = input(Fore.GREEN + "[+] " + Fore.WHITE + "FTP username :- ")
        password = getpass.getpass(Fore.GREEN + "[+] " + Fore.WHITE + "FTP pass:- ")

        ftp = None

        try:
            ftp = ftplib.FTP(server, timeout=10)
            ftp.login(user, password)

            print(Fore.GREEN + "[*] FTP connection successful!")

        except ftplib.all_errors as exc:
            print(Fore.RED + "[-] FTP Error:", exc)

        finally:
            if ftp is not None:
                try:
                    ftp.quit()
                except ftplib.all_errors:
                    ftp.close()

        input("Press Enter to continue...")
        os.system("clear")
        main()

    elif cmd == "0":
        print(Fore.RED + "[-] " + Fore.WHITE + "Thanks to use this Toolkit \n bye bye....")
        sys.exit(0)
    else:
        print(Fore.RED + "[$] " + Fore.WHITE + f"Invalid input {cmd} ")
        time.sleep(2)
        os.system("clear")
        main()
        
if __name__ == "__main__":
    main()
