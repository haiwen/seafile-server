package main

import (
	"encoding/json"
	"fmt"
	"runtime/debug"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
)

const (
	writeWait = 1 * time.Second
	pongWait  = 5 * time.Second
	// Send pings to peer with this period. Must be less than pongWait.
	pingPeriod = 1 * time.Second

	checkTokenPeriod = 1 * time.Hour
	maxMessageSize   = 1 << 20
)

// Message is the message communicated between clients and server.
type Message struct {
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content"`
}

type SubList struct {
	Repos []Repo `json:"repos"`
}

type UnsubList struct {
	Repos []Repo `json:"repos"`
}

type Repo struct {
	RepoID string `json:"id"`
	Token  string `json:"jwt_token"`
}

type myClaims struct {
	Exp      int64  `json:"exp"`
	RepoID   string `json:"repo_id"`
	UserName string `json:"username"`
	jwt.RegisteredClaims
}

func (*myClaims) Valid() error {
	return nil
}

func (client *Client) Close() {
	client.conn.Close()
}

func (client *Client) recoverWrapper(f func()) {
	defer func() {
		client.ConnCloser.Done()
		client.ConnCloser.Signal()
		if err := recover(); err != nil {
			log.Printf("panic: %v\n%s", err, debug.Stack())
		}
	}()

	f()
}

// HandleMessages connects to the client to process message.
func (client *Client) HandleMessages() {
	client.conn.SetReadLimit(maxMessageSize)
	// Set keep alive.
	client.conn.SetPongHandler(func(string) error {
		client.Alive.Store(time.Now())
		return nil
	})

	client.ConnCloser.AddRunning(4)
	go client.recoverWrapper(client.readMessages)
	go client.recoverWrapper(client.writeMessages)
	go client.recoverWrapper(client.checkTokenExpired)
	go client.recoverWrapper(client.keepAlive)
	<-client.ConnCloser.HasBeenClosed()
	client.Close()
	client.ConnCloser.Wait()
	UnregisterClient(client)
	client.unsubscribeAll()
}

func (client *Client) readMessages() {
	conn := client.conn

	for {
		select {
		case <-client.ConnCloser.HasBeenClosed():
			return
		default:
		}
		var msg Message
		err := conn.ReadJSON(&msg)
		if err != nil {
			log.Debugf("failed to read json data from client: %s: %v", client.Addr, err)
			return
		}

		err = client.handleMessage(&msg)
		if err != nil {
			log.Debugf("%v", err)
			return
		}
	}
}

func checkToken(tokenString, repoID string) (string, int64, bool) {
	if len(tokenString) == 0 {
		return "", -1, false
	}
	claims := new(myClaims)
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		return []byte(privateKey), nil
	})
	if err != nil {
		return "", -1, false
	}

	if !token.Valid {
		return "", -1, false
	}

	now := time.Now()
	if claims.RepoID != repoID || claims.Exp <= now.Unix() {
		return "", -1, false
	}

	return claims.UserName, claims.Exp, true
}

func (client *Client) handleMessage(msg *Message) error {
	content := msg.Content

	if msg.Type == "subscribe" {
		var list SubList
		err := json.Unmarshal(content, &list)
		if err != nil {
			return err
		}
		for _, repo := range list.Repos {
			user, exp, valid := checkToken(repo.Token, repo.RepoID)
			if !valid {
				client.notifJWTExpired(repo.RepoID)
				continue
			}
			client.subscribe(repo.RepoID, user, exp)
		}
	} else if msg.Type == "unsubscribe" {
		var list UnsubList
		err := json.Unmarshal(content, &list)
		if err != nil {
			return err
		}
		for _, r := range list.Repos {
			client.unsubscribe(r.RepoID)
		}
	} else {
		err := fmt.Errorf("recv unexpected type of message: %s", msg.Type)
		return err
	}

	return nil
}

// subscribe subscribes to notifications of repos.
func (client *Client) subscribe(repoID, user string, exp int64) {
	subMutex.Lock()
	defer subMutex.Unlock()

	client.Repos[repoID] = exp
	subscribers := subscriptions[repoID]
	if subscribers == nil {
		subscribers = make(map[uint64]Subscription)
		subscriptions[repoID] = subscribers
	}
	subscribers[client.ID] = Subscription{Client: client, User: user}
}

func (client *Client) unsubscribe(repoID string) {
	subMutex.Lock()
	defer subMutex.Unlock()

	client.unsubscribeOne(repoID)
}

func (client *Client) unsubscribeAll() {
	subMutex.Lock()
	defer subMutex.Unlock()

	for repoID := range client.Repos {
		client.unsubscribeOne(repoID)
	}
}

// unsubscribeOne requires the subMutex lock.
func (client *Client) unsubscribeOne(repoID string) {
	delete(client.Repos, repoID)
	subscribers := subscriptions[repoID]
	if subscribers == nil {
		return
	}

	delete(subscribers, client.ID)
	if len(subscribers) == 0 {
		delete(subscriptions, repoID)
	}
}

func (client *Client) writeMessages() {
	for {
		select {
		case msg := <-client.WCh:
			client.conn.SetWriteDeadline(time.Now().Add(writeWait))
			err := client.conn.WriteJSON(msg)
			if err != nil {
				log.Debugf("failed to send notification to client: %v", err)
				return
			}
			log.Debugf("send %s event to client %d: %s", msg.Type, client.ID, string(msg.Content))
		case <-client.ConnCloser.HasBeenClosed():
			return
		}
	}
}

func (client *Client) keepAlive() {
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if time.Since(client.Alive.Load().(time.Time)) > pongWait {
				log.Debugf("disconnected because no pong was received for more than %v", pongWait)
				return
			}
			// WriteControl can run concurrently with the JSON data writer.
			err := client.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait))
			if err != nil {
				log.Debugf("failed to send ping message to client: %v", err)
				return
			}
		case <-client.ConnCloser.HasBeenClosed():
			return
		}
	}
}

func (client *Client) checkTokenExpired() {
	ticker := time.NewTicker(checkTokenPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			for _, repoID := range client.removeExpiredSubscriptions(time.Now().Unix()) {
				client.notifJWTExpired(repoID)
			}
		case <-client.ConnCloser.HasBeenClosed():
			return
		}
	}
}

func (client *Client) removeExpiredSubscriptions(now int64) []string {
	subMutex.Lock()
	defer subMutex.Unlock()

	var expiredRepos []string
	for repoID, exp := range client.Repos {
		if exp >= now {
			continue
		}
		client.unsubscribeOne(repoID)
		expiredRepos = append(expiredRepos, repoID)
	}
	return expiredRepos
}

func (client *Client) notifJWTExpired(repoID string) {
	msg := new(Message)
	msg.Type = "jwt-expired"
	content := fmt.Sprintf("{\"repo_id\":\"%s\"}", repoID)
	msg.Content = []byte(content)

	select {
	case <-client.ConnCloser.HasBeenClosed():
		return
	case client.WCh <- msg:
		return
	}
}
