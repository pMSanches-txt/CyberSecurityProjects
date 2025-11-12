from scapy.all import rdpcap
import subprocess 
import os
import argparse

# USE SUDO PYTHON3 MAIN.PY --HELP
# sudo tcpdump -i any -c 5 icmp -w traffic.pcap

def save_pcap(filename, interface, count, bpf_filter):

    pcap_filename = "traffic.pcap"

    if os.path.exists(pcap_filename):
        print("Deleting previous pcap file")
        os.remove(pcap_filename)  

    command = ["tcpdump", "-i", interface, "-c", count]


    # Add the filter to the command ONLY if the user provided one
    if bpf_filter:
        command.extend(bpf_filter.split())

    command.extend(["-w", filename])


    print(f"\nStarting packet capture with command: {' '.join(command)}")
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        stdout, stderr = process.communicate() # -> Means the process will wait

        print("tcpdump finished.")
        if stderr:
            print(f"tcpdump output:\n{stderr.strip()}")

        if process.returncode != 0:
            print(f"tcpdump exited with an error (code {process.returncode}).")
            return False

    except PermissionError:
        print("Permission denied. You might need to run the script with sudo or as root.")
    except KeyboardInterrupt:
        print("\nStopping traffic monitoring.")


    return True


def analyze_pcap(pcap_file):
    """
    Reads a pcap file and prints a summary of each packet.
    """

    print("analysing")

    try:
        packets = rdpcap(pcap_file)
        for packet in packets:
            print(packet.summary())
    except FileNotFoundError:
        print(f"Error: The file '{pcap_file}' was not found.")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="A simple packet capture and analysis tool using tcpdump and Scapy.",
        epilog="Example: sudo python3 analyzer.py -c 50 -f 'tcp port 443'"
    )

    parser.add_argument("-i", "--interface", default="any", help="Network interface to capture on (e.g., 'eth0'). Default: any")
    parser.add_argument("-c", "--count", default="10", help="Number of packets to capture. Default: 10")
    parser.add_argument("-f", "--filter", default="", help="BPF filter string for tcpdump (e.g., 'icmp', 'tcp port 80').")
    parser.add_argument("-o", "--output", default="traffic.pcap", help="The name of the output pcap file. Default: traffic.pcap")

    args = parser.parse_args()

    print(f"Capturing on interface: {args.interface}")
    print(f"Packet count: {args.count}")
    print(f"Output file: {args.output}")

    if save_pcap(args.output, args.interface, args.count, args.filter):
        analyze_pcap()