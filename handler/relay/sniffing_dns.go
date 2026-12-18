package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/common/bufpool"
	"github.com/go-gost/core/logger"
	xnet "github.com/go-gost/x/internal/net"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/miekg/dns"
)

// The largest DNS message over UDP.
const maxDNSMessageSize = 65535

var errNoDNSAnswer = errors.New("dns: no answer before the relay ended")

func isUDPNetwork(network string) bool {
	return network == "udp" || network == "udp4" || network == "udp6"
}

type openDNSQuery struct {
	message   *dns.Msg
	sizeBytes int
	startTime time.Time
}

// relayDNS relays a UDP connection with sniffing.dns. When its first datagram is a DNS query, it records one row
// per query and its answer, with the relay's client ID, as HTTP sniffing records one row per request; the
// connection itself then gets no row. Other datagrams pass unread.
func (h *relayHandler) relayDNS(ctx context.Context, conn, cc net.Conn, ro *xrecorder.HandlerRecorderObject, log logger.Logger) error {
	firstDatagram := bufpool.Get(maxDNSMessageSize)
	defer bufpool.Put(firstDatagram)
	firstSize, err := conn.Read(firstDatagram)
	if err != nil {
		return err
	}
	firstQuery := parseDNSQuery(firstDatagram[:firstSize])
	if firstQuery == nil {
		if _, err := cc.Write(firstDatagram[:firstSize]); err != nil {
			return err
		}
		return xnet.Pipe(ctx, conn, cc)
	}

	queryRowTemplate := *ro
	queryRowTemplate.Proto = "dns"
	// Like HTTP sniffing: the query rows replace the connection row.
	ro.Time = time.Time{}

	var openQueriesMutex sync.Mutex
	openQueries := map[uint16]openDNSQuery{}
	recordQuery := func(query openDNSQuery, answer *dns.Msg, answerSizeBytes int, endTime time.Time, recordErr error) {
		row := queryRowTemplate
		row.Time = query.startTime
		row.Duration = endTime.Sub(query.startTime)
		row.InputBytes = uint64(query.sizeBytes)
		row.OutputBytes = uint64(answerSizeBytes)
		row.DNS = dnsRecorderObject(query.message, answer)
		if recordErr != nil {
			row.Err = recordErr.Error()
		}
		if err := row.Record(ctx, h.recorder.Recorder); err != nil {
			log.Errorf("record: %v", err)
		}
	}
	sendQuery := func(datagram []byte, query *dns.Msg) error {
		if query != nil {
			openQueriesMutex.Lock()
			earlierQuery, hasEarlierQuery := openQueries[query.Id]
			openQueries[query.Id] = openDNSQuery{message: query, sizeBytes: len(datagram), startTime: time.Now()}
			openQueriesMutex.Unlock()
			if hasEarlierQuery {
				recordQuery(earlierQuery, nil, 0, time.Now(), errNoDNSAnswer)
			}
		}
		_, err := cc.Write(datagram)
		return err
	}

	if err := sendQuery(firstDatagram[:firstSize], firstQuery); err != nil {
		return err
	}

	var loops sync.WaitGroup
	loops.Add(2)
	clientDone := make(chan error, 1)
	go func() {
		defer loops.Done()
		datagram := bufpool.Get(maxDNSMessageSize)
		defer bufpool.Put(datagram)
		for {
			size, err := conn.Read(datagram)
			if err != nil {
				clientDone <- err
				return
			}
			if err := sendQuery(datagram[:size], parseDNSQuery(datagram[:size])); err != nil {
				clientDone <- err
				return
			}
		}
	}()

	serverDone := make(chan error, 1)
	go func() {
		defer loops.Done()
		datagram := bufpool.Get(maxDNSMessageSize)
		defer bufpool.Put(datagram)
		for {
			size, err := cc.Read(datagram)
			if err != nil {
				serverDone <- err
				return
			}
			answerTime := time.Now()
			var answeredQuery openDNSQuery
			answer := parseDNSAnswer(datagram[:size])
			isAnswerToOpenQuery := false
			if answer != nil {
				openQueriesMutex.Lock()
				answeredQuery, isAnswerToOpenQuery = openQueries[answer.Id]
				delete(openQueries, answer.Id)
				openQueriesMutex.Unlock()
			}
			_, writeErr := conn.Write(datagram[:size])
			if isAnswerToOpenQuery {
				recordQuery(answeredQuery, answer, size, answerTime, nil)
			}
			if writeErr != nil {
				serverDone <- writeErr
				return
			}
		}
	}()

	// Either side ends the relay; closing both ends the other loop.
	var relayErr error
	select {
	case relayErr = <-clientDone:
	case relayErr = <-serverDone:
	case <-ctx.Done():
	}
	conn.Close()
	cc.Close()
	loops.Wait()

	endTime := time.Now()
	for _, query := range openQueries {
		recordQuery(query, nil, 0, endTime, errNoDNSAnswer)
	}

	if relayErr == nil || errors.Is(relayErr, io.EOF) || errors.Is(relayErr, net.ErrClosed) {
		return nil
	}
	return relayErr
}

// parseDNSQuery returns the datagram as a DNS query with a question, or nil.
func parseDNSQuery(datagram []byte) *dns.Msg {
	message := &dns.Msg{}
	if err := message.Unpack(datagram); err != nil {
		return nil
	}
	if message.Response || len(message.Question) == 0 {
		return nil
	}
	return message
}

// parseDNSAnswer returns the datagram as a DNS response, or nil.
func parseDNSAnswer(datagram []byte) *dns.Msg {
	message := &dns.Msg{}
	if err := message.Unpack(datagram); err != nil {
		return nil
	}
	if !message.Response {
		return nil
	}
	return message
}

// dnsRecorderObject fills the fields that the dns handler writes, from the query and its answer (nil: none).
func dnsRecorderObject(query, answer *dns.Msg) *xrecorder.DNSRecorderObject {
	question := query.Question[0]
	recorded := &xrecorder.DNSRecorderObject{
		ID:       int(query.Id),
		Name:     question.Name,
		Class:    dns.Class(question.Qclass).String(),
		Type:     dns.Type(question.Qtype).String(),
		Question: query.String(),
	}
	if answer != nil {
		recorded.Answer = answer.String()
	}
	return recorded
}
