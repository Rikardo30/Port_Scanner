##unlike the first version of this code, this version will not be hardcoded and will accept input
# This version will also provide a cleaner and more readable output.
import argparse ##argparse makes your code flexible and interactive, allowing users to specify target IPs, ports, and scan options through command-line arguments
import nmap
import sys
##The object allows us to interact with the nmap library to perform port scanning operations
parser = argparse.ArgumentParser(
    description="Simple Nmap-based port scanner (python-nmap)."
)
##The following is the target argument, which allows the user to specify the target IP or hostname they wish to scan. If no target is provided, it defaults to "
parser.add_argument(
    "-t", "--target",
    default="127.0.0.1",
    help="Target IP/hostname (default: 127.0.0.1)"
)
##The following is the options argument, which allows the user to specify nmap scan options. If no options are provided, it defaults to "-sV -sC", which enables service version detection and default script scanning.
parser.add_argument(
    "-p", "--ports",
    default="22,80,443,445,3389,8000,8080",
    help="Ports as CSV or range (default: common ports)"
)
parser.add_argument(
    "-a", "--args",
    default="-sV -sC",
    help='Nmap arguments string (default: "-sV -sC")'
)
if __name__ == "__main__":
    try:
        ##Parse what the user typed in the command line and store it in the args variable
        args = parser.parse_args()
        ##Class allows us to interact with the nmap library to perform port scanning operations
        nmp= nmap.PortScanner()
        ##The followig states the target that we wish to scan with namp
        ##-sV = Service version detection, scans each port to detect what services are running on each port
        ##-sC = Script Scanning to gather general info such as metadata, SSL details, and banner grabbing
        Target = args.target ##Loop back address 
        options = args.args
        Ports = args.ports ##Common ports 
        
        ##Calls the scan method using nmap, requires the target and the string
        nmp.scan(Target, ports=Ports, arguments=options)
        ##Outer Loop: Prints host information such as hostname and state
        ##Middle Loop: Iterates through each protocol
        ##Inner Loop: Iterates through each port and its state, service, and optional details like product, version, and extrainfo if available
        for host in nmp.all_hosts():
            print(f"Host: {host} ({nmp[host].hostname()})")
            print(f"State: ({nmp[host].state()})")
            for protocol in nmp[host].all_protocols():
                print(f"Protocol: {protocol}")
                port_info = nmp[host][protocol]
                for port, info in port_info.items():
                    port_state = info.get("state", "unknown")  
                    service = info.get("name", "unknown")        
                    product = info.get("product", "")             
                    version = info.get("version", "")             
                    extrainfo = info.get("extrainfo", "")          

                    ##Combine optional details so output stays clean
                    details = " ".join(x for x in [product, version, extrainfo] if x)

                    if details:
                        print(f"Port: {port}\tState: {port_state}\tService: {service}\tInfo: {details}")
                    else:
                        print(f"Port: {port}\tState: {port_state}\tService: {service}")
    ##Code will fail clearly if nmap is not installed or if there is an issue with the scan, so we catch those exceptions and print a user-friendly error message
    except nmap.PortScannerError as e:
        print(f"[ERROR] Nmap scan failed: {e}")
        print("Make sure Nmap is installed and available in your PATH.")
        sys.exit(2)

    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")
        sys.exit(1)