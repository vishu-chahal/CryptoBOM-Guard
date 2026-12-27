package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"
)

// tls-capture sniffs live network traffic with libpcap (Npcap on Windows) and saves it
// to a pcap file. The file is then analysed by tls-fingerprinter-go.

func main() {
	list := flag.Bool("list", false, "list the network interfaces and exit")
	iface := flag.String("i", "", "interface number from -list, or the interface name")
	seconds := flag.Int("t", 15, "how many seconds to capture")
	out := flag.String("o", "tls-fingerprinter/captures/live.pcap", "pcap file to write")
	filter := flag.String("f", "tcp port 443", "BPF capture filter")
	analyser := flag.String("run", "", "path of tls-fingerprinter-go to run on the capture afterwards")
	flag.Parse()

	devices, err := pcap.FindAllDevs()
	if err != nil {
		fmt.Println("Could not list the network interfaces:", err)
		fmt.Println("On Windows, install Npcap first (it is also installed together with Wireshark).")
		os.Exit(1)
	}

	if *list || *iface == "" {
		for i, d := range devices {
			fmt.Printf("%d) %s\n", i, d.Description)
			fmt.Printf("   name: %s\n", d.Name)
			for _, a := range d.Addresses {
				fmt.Printf("   address: %s\n", a.IP)
			}
		}
		if !*list {
			fmt.Println("\nChoose one with -i <number>")
		}
		return
	}

	name := *iface
	if n, err := strconv.Atoi(*iface); err == nil && n >= 0 && n < len(devices) {
		name = devices[n].Name
	}

	handle, err := pcap.OpenLive(name, 65535, false, 500*time.Millisecond)
	if err != nil {
		fmt.Println("Could not open the interface:", err)
		fmt.Println("If it says access denied, run VS Code as administrator.")
		os.Exit(1)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(*filter); err != nil {
		fmt.Println("Bad capture filter:", err)
		os.Exit(1)
	}

	file, err := os.Create(*out)
	if err != nil {
		fmt.Println("Could not create", *out, ":", err)
		os.Exit(1)
	}
	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, handle.LinkType()); err != nil {
		fmt.Println("Could not write the pcap header:", err)
		os.Exit(1)
	}

	fmt.Printf("Capturing for %d seconds on %s with filter %q ...\n", *seconds, name, *filter)
	fmt.Println("Open a website or run curl.exe https://example.com in another window now.")

	count := 0
	deadline := time.Now().Add(time.Duration(*seconds) * time.Second)
	for time.Now().Before(deadline) {
		data, info, err := handle.ReadPacketData()
		if err == pcap.NextErrorTimeoutExpired {
			continue
		}
		if err != nil {
			break
		}
		if err := writer.WritePacket(info, data); err != nil {
			break
		}
		count++
	}
	file.Close()
	fmt.Printf("Captured %d packets, saved to %s\n", count, *out)

	if *analyser != "" {
		fmt.Println()
		cmd := exec.Command(*analyser, *out)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Println("Could not run the analyser:", err)
		}
	} else {
		fmt.Println("Now analyse it: tls-fingerprinter-go <that file>")
	}
}
