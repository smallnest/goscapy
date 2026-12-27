package packetlist

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/pcap"
)

// ReadOptions configures PCAP decoding into a PacketList.
type ReadOptions struct {
	// Registry dissects captured packets. Nil uses packet.DefaultRegistry.
	Registry *packet.Registry
}

// PcapWriteMode selects which representation of an Entry is written.
type PcapWriteMode uint8

const (
	// PcapWriteOriginal writes cached capture bytes when Entry.Data is present
	// and builds Entry.Packet otherwise. It is the default compatibility mode.
	PcapWriteOriginal PcapWriteMode = iota
	// PcapWriteRebuilt always builds Entry.Packet, so field changes made after
	// capture are reflected in the output.
	PcapWriteRebuilt
)

func (m PcapWriteMode) valid() bool {
	return m == PcapWriteOriginal || m == PcapWriteRebuilt
}

// ReadPcap reads an entire pcap/pcapng file into a PacketList, dissecting each
// record with the file's link-layer type. It mirrors Scapy's rdpcap(). Records
// that fail to dissect are skipped. The list's name is set to the file path.
func ReadPcap(path string) (*PacketList, error) {
	return ReadPcapWithOptions(path, ReadOptions{})
}

// ReadPcapWithOptions reads a pcap/pcapng file using opts.
func ReadPcapWithOptions(path string, opts ReadOptions) (*PacketList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	pl, err := ReadPcapReaderWithOptions(f, opts)
	if err != nil {
		return nil, err
	}
	pl.name = path
	return pl, nil
}

// ReadPcapReader reads all packets from an io.Reader (pcap or pcapng) into a
// PacketList. Undissectable records are skipped.
func ReadPcapReader(r io.Reader) (*PacketList, error) {
	return ReadPcapReaderWithOptions(r, ReadOptions{})
}

// ReadPcapReaderWithOptions reads all packets from r using opts.
// Undissectable records are skipped.
func ReadPcapReaderWithOptions(r io.Reader, opts ReadOptions) (*PacketList, error) {
	rd, err := pcap.NewReader(r)
	if err != nil {
		return nil, err
	}
	pl := New("")
	for {
		rec, err := rd.ReadPacket()
		if err != nil {
			if err == io.EOF {
				break
			}
			return pl, err
		}
		pkt, err := rec.PacketWithRegistry(opts.Registry)
		if err != nil {
			continue // skip undissectable records
		}
		pl.entries = append(pl.entries, Entry{
			Packet: pkt,
			Time:   rec.Timestamp,
			Data:   rec.Data,
		})
	}
	return pl, nil
}

// WritePcap writes the list to a pcap file in [PcapWriteOriginal] mode.
func (pl *PacketList) WritePcap(path string, linkType uint32) error {
	return pl.WritePcapMode(path, linkType, PcapWriteOriginal)
}

// WritePcapMode writes the list to a pcap file using mode. An invalid mode is
// rejected before the output file is created.
func (pl *PacketList) WritePcapMode(path string, linkType uint32, mode PcapWriteMode) error {
	if !mode.valid() {
		return fmt.Errorf("packetlist: invalid PCAP write mode %d", mode)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return pl.WritePcapWriterMode(f, linkType, mode)
}

// WritePcapWriter writes the list to an io.Writer in [PcapWriteOriginal] mode.
func (pl *PacketList) WritePcapWriter(w io.Writer, linkType uint32) error {
	return pl.WritePcapWriterMode(w, linkType, PcapWriteOriginal)
}

// WritePcapWriterMode writes the list to an io.Writer as a pcap stream.
// Entries with a zero timestamp are written at time.Now().
func (pl *PacketList) WritePcapWriterMode(w io.Writer, linkType uint32, mode PcapWriteMode) error {
	if !mode.valid() {
		return fmt.Errorf("packetlist: invalid PCAP write mode %d", mode)
	}
	wr, err := pcap.NewWriter(w, linkType, 65535)
	if err != nil {
		return err
	}
	for i, e := range pl.entries {
		ts := e.Time
		if ts.IsZero() {
			ts = time.Now()
		}
		data, err := pcapEntryData(i, e, mode)
		if err != nil {
			return err
		}
		if err := wr.WritePacket(data, ts); err != nil {
			return err
		}
	}
	return nil
}

func pcapEntryData(index int, entry Entry, mode PcapWriteMode) ([]byte, error) {
	if mode == PcapWriteOriginal && entry.Data != nil {
		return entry.Data, nil
	}
	if entry.Packet == nil {
		if mode == PcapWriteRebuilt {
			return nil, fmt.Errorf("packetlist: entry %d has no packet to rebuild", index)
		}
		return nil, fmt.Errorf("packetlist: entry %d has neither packet nor data", index)
	}
	data, err := entry.Packet.Build()
	if err != nil {
		return nil, fmt.Errorf("packetlist: build entry %d: %w", index, err)
	}
	return data, nil
}
