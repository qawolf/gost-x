package sniffing

import (
	"bufio"
	"bytes"
	"net/http"
	"net/url"
)

// readRequest is http.ReadRequest, but it accepts a target that url.Parse refuses, such as /100%. Servers accept
// these, and the sniffer must not decide for them. The target goes to the server unchanged.
func readRequest(reader *bufio.Reader) (*http.Request, error) {
	if _, err := reader.Peek(1); err != nil {
		return nil, err
	}
	target := peekTarget(reader)
	isPath := len(target) > 0 && target[0] == '/'
	if !isPath || bytes.HasPrefix(target, []byte("//")) { // Request.Write changes an Opaque that starts with //
		return http.ReadRequest(reader)
	}
	if _, err := url.ParseRequestURI(string(target)); err == nil {
		return http.ReadRequest(reader)
	}

	original := string(target)
	// Peek returns the reader's own buffer: hide the target from http.ReadRequest.
	for i := range target[1:] {
		target[1+i] = 'x'
	}
	req, err := http.ReadRequest(reader)
	if err != nil {
		return nil, err
	}
	req.RequestURI = original
	req.URL = &url.URL{Opaque: original} // Request.Write sends Opaque as it is
	return req, nil
}

// peekTarget returns the target in the request line, or nothing if the reader does not have the whole line yet.
func peekTarget(reader *bufio.Reader) []byte {
	buffered, _ := reader.Peek(reader.Buffered())
	line, _, found := bytes.Cut(buffered, []byte("\n"))
	if !found {
		return nil
	}
	_, rest, _ := bytes.Cut(line, []byte(" "))
	end := bytes.LastIndexByte(rest, ' ')
	if end < 0 {
		return nil
	}
	return rest[:end]
}
