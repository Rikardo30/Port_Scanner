##The following code is a simple port scanner using the nmap library
##It is meant to serve as a learning tool for both myself and any begginers interested in learning about port scanning and network security

import nmap
##Class allows us to interact with the nmap library to perform port scanning operations
nmp= nmap.PortScanner()
##The followig states the target that we wish to scan with namp
##-sV = Service version detection, scans each port to detect what services are running on each port
##-sC = Script Scanning to gather general info such as metadata, SSL details, and banner grabbing
Target = "127.0.0.1" ##Loop back address 
options = "-sV -sC"
Ports = "22,80,443,445,3389,8000,8080" ##Common ports 
 
##Calls the scan method using nmap, requires the target and the string
nmp.scan(Target, ports=Ports, arguments=options)
##Outer Loop: Prints host information such as hostname and state
##Middle Loop: Iterates through each protocol
##Inner Loop: Iterates through each port and its state
for host in nmp.all_hosts():
    print(f"Host: {host} ({nmp[host].hostname()})")
    print(f"State: ({nmp[host].state()})")
    for protocol in nmp[host].all_protocols():
        print(f"Protocol: {protocol}")
        port_info = nmp[host][protocol]
        for port, state in port_info.items():
            print(f"Port: {port}\tState: {state}")


# Optional: Add threading support for faster scanning
# Optional: Add progress indicator for long scans
# Optional: Add service name lookup for common ports