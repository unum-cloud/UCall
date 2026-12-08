// File: golang/example_test.go
// Author: Ash Vardanian
// Date: November 18, 2026

package ucall_test

import (
	"fmt"
	"log"
	"runtime"
	"sync"

	ucall "github.com/unum-cloud/ucall/golang"
)

// The README Quickstart: a server answers on loopback, and a client calls it.
func Example() {
	server, err := ucall.NewServer([]ucall.Interface{ucall.NewInterface("127.0.0.1:0")}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	err = server.Get("/hello/{name}", func(server *ucall.Server, request *ucall.Request) {
		name, _ := server.RequestPathParameter(request, "name")
		greeting := append([]byte("Hello, "), name...)
		_ = server.ReplyContent(request, ucall.HTTPStatusOK, []string{"content-type: text/plain"}, greeting)
	})
	if err != nil {
		log.Fatal(err)
	}
	address, _ := server.Address(0)
	var polling sync.WaitGroup
	for eventLoop := range server.EventLoops() {
		polling.Add(1)
		go func() {
			defer polling.Done()
			runtime.LockOSThread() // one OS thread per loop, as a ForkUnion worker owns one
			_ = server.TakeCalls(eventLoop)
		}()
	}

	client, err := ucall.NewClient(&ucall.ClientOptions{Connections: 1})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get("http://" + address + "/hello/world")
	server.Stop()
	polling.Wait()
	if err != nil {
		log.Fatal(err)
	}
	defer response.Close()
	body, err := response.Body()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))
	// Output: Hello, world
}
