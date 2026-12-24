package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/dgraph-io/ristretto/z"
	"github.com/gorilla/websocket"
)

const (
	chanBufSize = 10
)

// clients is a map from client id to Client structs.
// It contains all current connected clients. Each client is identified by 64-bit ID.
var clients map[uint64]*Client
var clientsMutex sync.RWMutex

// Use atomic operation to increase this value.
var nextClientID uint64 = 1

// subscriptions maps repo IDs to subscriptions keyed by client ID.
var subscriptions map[string]map[uint64]Subscription

// subMutex protects subscriptions and each client's Repos map.
var subMutex sync.RWMutex

// Client contains information about a client.
type Client struct {
	// The ID of this client
	ID uint64
	// Websocket connection.
	conn *websocket.Conn
	// WCh queues messages for the single WebSocket data writer.
	WCh chan *Message

	// Repos maps subscribed repo IDs to token expiration times.
	Repos map[string]int64
	// Alive holds the time.Time when the last pong was received.
	Alive      atomic.Value
	ConnCloser *z.Closer
	// Addr is the address of client.
	Addr string
}

type Subscription struct {
	Client *Client
	User   string
}

// Init inits clients and subscriptions.
func Init() {
	clients = make(map[uint64]*Client)
	subscriptions = make(map[string]map[uint64]Subscription)
}

// NewClient creates a new client.
func NewClient(conn *websocket.Conn, addr string) *Client {
	client := new(Client)
	client.ID = atomic.AddUint64(&nextClientID, 1)
	client.conn = conn
	client.WCh = make(chan *Message, chanBufSize)
	client.Repos = make(map[string]int64)
	client.Alive.Store(time.Now())
	client.Addr = addr
	client.ConnCloser = z.NewCloser(0)

	return client
}

// Register adds the client to the list of clients.
func RegisterClient(client *Client) {
	clientsMutex.Lock()
	clients[client.ID] = client
	clientsMutex.Unlock()
}

// Unregister deletes the client from the list of clients.
func UnregisterClient(client *Client) {
	clientsMutex.Lock()
	delete(clients, client.ID)
	clientsMutex.Unlock()
}
