package relay

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/recorder"
	"github.com/go-gost/relay"
	xchain "github.com/go-gost/x/chain"
	xlogger "github.com/go-gost/x/logger"
	xmetadata "github.com/go-gost/x/metadata"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/miekg/dns"
)

const testClientID = "com.example.app"

type memoryRecorder struct {
	mutex sync.Mutex
	rows  []xrecorder.HandlerRecorderObject
}

func (r *memoryRecorder) Record(ctx context.Context, b []byte, opts ...recorder.RecordOption) error {
	var row xrecorder.HandlerRecorderObject
	if err := json.Unmarshal(b, &row); err != nil {
		return err
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.rows = append(r.rows, row)
	return nil
}

func (r *memoryRecorder) recordedRows() []xrecorder.HandlerRecorderObject {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return append([]xrecorder.HandlerRecorderObject(nil), r.rows...)
}

// startUDPServer answers each datagram with answer(datagram); a nil answer drops the datagram.
func startUDPServer(t *testing.T, answer func([]byte) []byte) string {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, maxDNSMessageSize)
		for {
			size, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			if reply := answer(buffer[:size]); reply != nil {
				server.WriteTo(reply, peer)
			}
		}
	}()
	return server.LocalAddr().String()
}

func answerWithAddress(datagram []byte) []byte {
	query := &dns.Msg{}
	if err := query.Unpack(datagram); err != nil {
		return []byte("not dns")
	}
	reply := (&dns.Msg{}).SetReply(query)
	record, _ := dns.NewRR(query.Question[0].Name + " 60 IN A 192.0.2.7")
	reply.Answer = append(reply.Answer, record)
	packed, _ := reply.Pack()
	return packed
}

// openUDPRelay starts a relay handler with sniffing.dns and opens a UDP relay connection to serverAddress, as the
// Android VPN app does for each query. Handle's result arrives on the returned channel.
func openUDPRelay(t *testing.T, serverAddress string, rows *memoryRecorder) (net.Conn, chan error) {
	t.Helper()
	relayHandler := NewHandler(
		handler.RouterOption(xchain.NewRouter(chain.LoggerRouterOption(xlogger.Nop()))),
		handler.RecordersOption(recorder.RecorderObject{Recorder: rows, Record: xrecorder.RecorderServiceHandler}),
		handler.LoggerOption(xlogger.Nop()),
		handler.ServiceOption("relay-server-udp"),
	)
	if err := relayHandler.Init(xmetadata.NewMetadata(map[string]any{"nodelay": true, "sniffing.dns": true})); err != nil {
		t.Fatal(err)
	}

	clientSide, handlerSide := net.Pipe()
	handled := make(chan error, 1)
	go func() { handled <- relayHandler.Handle(context.Background(), handlerSide) }()

	host, portText, _ := net.SplitHostPort(serverAddress)
	port, _ := strconv.Atoi(portText)
	request := relay.Request{
		Version: relay.Version1,
		Cmd:     relay.CmdConnect | relay.FUDP,
		Features: []relay.Feature{
			&relay.UserAuthFeature{Username: testClientID},
			&relay.AddrFeature{AType: relay.AddrIPv4, Host: host, Port: uint16(port)},
		},
	}
	if _, err := request.WriteTo(clientSide); err != nil {
		t.Fatal(err)
	}
	response := relay.Response{}
	if _, err := response.ReadFrom(clientSide); err != nil {
		t.Fatal(err)
	}
	if response.Status != relay.StatusOK {
		t.Fatalf("relay status %d", response.Status)
	}
	return clientSide, handled
}

func writeDatagram(t *testing.T, conn net.Conn, datagram []byte) {
	t.Helper()
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(datagram)))
	if _, err := conn.Write(append(framed, datagram...)); err != nil {
		t.Fatal(err)
	}
}

func readDatagram(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		t.Fatal(err)
	}
	datagram := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, datagram); err != nil {
		t.Fatal(err)
	}
	return datagram
}

func packedQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	query := (&dns.Msg{}).SetQuestion(dns.Fqdn(name), dns.TypeA)
	query.Id = id
	packed, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func closeAndWait(t *testing.T, clientSide net.Conn, handled chan error) {
	t.Helper()
	clientSide.Close()
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not end after the client closed")
	}
}

// Each query on a UDP relay gets its own row with the relay's client ID; the connection gets none.
func TestRelayDNSRecordsEachQueryWithTheClientID(t *testing.T) {
	rows := &memoryRecorder{}
	serverAddress := startUDPServer(t, answerWithAddress)
	clientSide, handled := openUDPRelay(t, serverAddress, rows)

	for index, name := range []string{"example.com", "example.org"} {
		writeDatagram(t, clientSide, packedQuery(t, uint16(100+index), name))
		answer := &dns.Msg{}
		if err := answer.Unpack(readDatagram(t, clientSide)); err != nil {
			t.Fatal(err)
		}
		if answer.Id != uint16(100+index) || len(answer.Answer) != 1 {
			t.Fatalf("answer %d: %v", index, answer)
		}
	}
	closeAndWait(t, clientSide, handled)

	recorded := rows.recordedRows()
	if len(recorded) != 2 {
		t.Fatalf("got %d rows, want 2 query rows and no connection row: %+v", len(recorded), recorded)
	}
	for index, name := range []string{"example.com.", "example.org."} {
		row := recorded[index]
		if row.ClientID != testClientID || row.Service != "relay-server-udp" || row.Network != "udp" || row.Proto != "dns" {
			t.Errorf("row %d: clientID %q service %q network %q proto %q", index, row.ClientID, row.Service, row.Network, row.Proto)
		}
		if row.DNS == nil || row.DNS.Name != name || row.DNS.Type != "A" || row.DNS.Class != "IN" || row.DNS.ID != 100+index {
			t.Fatalf("row %d dns: %+v", index, row.DNS)
		}
		if row.DNS.Answer == "" || row.Err != "" || row.InputBytes == 0 || row.OutputBytes == 0 {
			t.Errorf("row %d: answer %q err %q bytes %d/%d", index, row.DNS.Answer, row.Err, row.InputBytes, row.OutputBytes)
		}
		if row.DstAddr != serverAddress || row.SrcAddr == "" {
			t.Errorf("row %d: src %q dst %q", index, row.SrcAddr, row.DstAddr)
		}
	}
}

// A query that has no answer when the relay ends still gets a row, with an error.
func TestRelayDNSRecordsAQueryWithNoAnswer(t *testing.T) {
	rows := &memoryRecorder{}
	serverAddress := startUDPServer(t, func([]byte) []byte { return nil })
	clientSide, handled := openUDPRelay(t, serverAddress, rows)

	// net.Pipe returns from the write once the relay has read the query.
	writeDatagram(t, clientSide, packedQuery(t, 7, "lost.example.com"))
	closeAndWait(t, clientSide, handled)

	recorded := rows.recordedRows()
	if len(recorded) != 1 || recorded[0].DNS == nil || recorded[0].DNS.Name != "lost.example.com." {
		t.Fatalf("rows: %+v", recorded)
	}
	if recorded[0].Err != errNoDNSAnswer.Error() || recorded[0].DNS.Answer != "" || recorded[0].ClientID != testClientID {
		t.Errorf("row: err %q answer %q clientID %q", recorded[0].Err, recorded[0].DNS.Answer, recorded[0].ClientID)
	}
}

// A UDP relay whose first datagram is not DNS is relayed unread and gets its connection row, as before.
func TestRelayDNSLeavesOtherUDPUnread(t *testing.T) {
	rows := &memoryRecorder{}
	serverAddress := startUDPServer(t, func(datagram []byte) []byte { return append([]byte("echo "), datagram...) })
	clientSide, handled := openUDPRelay(t, serverAddress, rows)

	writeDatagram(t, clientSide, []byte("ping"))
	if reply := string(readDatagram(t, clientSide)); reply != "echo ping" {
		t.Fatalf("reply %q", reply)
	}
	closeAndWait(t, clientSide, handled)

	recorded := rows.recordedRows()
	if len(recorded) != 1 || recorded[0].DNS != nil || recorded[0].Proto == "dns" || recorded[0].ClientID != testClientID {
		t.Fatalf("want one connection row with no dns: %+v", recorded)
	}
}
