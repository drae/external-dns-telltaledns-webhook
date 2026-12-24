// Command source feeds ExternalDNS's "connector" source from a JSON file, so
// that the end-to-end test needs no Kubernetes cluster.
package main

import (
	"encoding/gob"
	"encoding/json"
	"log"
	"net"
	"os"

	"sigs.k8s.io/external-dns/endpoint"
)

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:9999") //nolint:noctx // Runs until it's killed.
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if err := send(conn, os.Args[1]); err != nil {
			log.Print(err)
		}
	}
}

func send(conn net.Conn, file string) error {
	defer func() { _ = conn.Close() }()
	data, err := os.ReadFile(file) //nolint:gosec // A test fixture.
	if err != nil {
		return err
	}
	var endpoints []*endpoint.Endpoint
	if err := json.Unmarshal(data, &endpoints); err != nil {
		return err
	}
	return gob.NewEncoder(conn).Encode(endpoints)
}
