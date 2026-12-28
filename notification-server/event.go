package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	log "github.com/sirupsen/logrus"
)

type RepoUpdateEvent struct {
	RepoID   string `json:"repo_id"`
	CommitID string `json:"commit_id"`
}

type FileLockEvent struct {
	RepoID      string `json:"repo_id"`
	Path        string `json:"path"`
	ChangeEvent string `json:"change_event"`
	LockUser    string `json:"lock_user"`
}

type FolderPermEvent struct {
	RepoID      string `json:"repo_id"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	ChangeEvent string `json:"change_event"`
	User        string `json:"user"`
	Group       int    `json:"group"`
	Perm        string `json:"perm"`
}

type CommentEvent struct {
	RepoID   string `json:"repo_id"`
	Type     string `json:"type"`
	FileUUID string `json:"file_uuid"`
	FilePath string `json:"file_path"`
}

func Notify(msg *Message) {
	var repoID string
	// userList is the list of users who need to be notified, if it is nil, all subscribed users will be notified.
	var userList map[string]struct{}

	content := msg.Content
	switch msg.Type {
	case "repo-update":
		var event RepoUpdateEvent
		err := json.Unmarshal(content, &event)
		if err != nil {
			log.Warn(err)
			return
		}
		repoID = event.RepoID
	case "file-lock-changed":
		var event FileLockEvent
		err := json.Unmarshal(content, &event)
		if err != nil {
			log.Warn(err)
			return
		}
		repoID = event.RepoID
	case "folder-perm-changed":
		var event FolderPermEvent
		err := json.Unmarshal(content, &event)
		if err != nil {
			log.Warn(err)
			return
		}
		repoID = event.RepoID
		if event.User != "" {
			userList = make(map[string]struct{})
			userList[event.User] = struct{}{}
		} else if event.Group != -1 {
			userList, err = getGroupMembers(event.Group)
			if err != nil {
				return
			}
		}
	case "comment-update":
		var event CommentEvent
		err := json.Unmarshal(content, &event)
		if err != nil {
			log.Warn(err)
			return
		}
		repoID = event.RepoID
	default:
		return
	}

	subMutex.RLock()
	subscribers := subscriptions[repoID]
	if subscribers == nil {
		subMutex.RUnlock()
		return
	}
	clients := make([]*Client, 0, len(subscribers))
	for _, subscription := range subscribers {
		if needToNotif(userList, subscription.User) {
			clients = append(clients, subscription.Client)
		}
	}
	subMutex.RUnlock()

	if len(clients) == 0 {
		return
	}

	enqueueNotifications(msg, clients)
}

func enqueueNotifications(msg *Message, clients []*Client) {
	// reflect.Select limits the number of cases in each batch.
	const maxSelectCases = 1024
	var pending []reflect.SelectCase
	value := reflect.ValueOf(msg)

	for _, client := range clients {
		closed := client.ConnCloser.HasBeenClosed()
		select {
		case <-closed:
			continue
		default:
		}
		select {
		case <-closed:
		case client.WCh <- msg:
		default:
			pending = append(pending,
				reflect.SelectCase{Dir: reflect.SelectSend, Chan: reflect.ValueOf(client.WCh), Send: value},
				reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(closed)},
			)
			if len(pending) == maxSelectCases {
				go sendPendingNotifications(pending)
				pending = nil
			}
		}
	}
	if len(pending) != 0 {
		go sendPendingNotifications(pending)
	}
}

func sendPendingNotifications(cases []reflect.SelectCase) {
	const casesPerClient = 2
	for len(cases) != 0 {
		start, _, _ := reflect.Select(cases)
		if start%casesPerClient != 0 {
			start--
		}
		cases = append(cases[:start], cases[start+casesPerClient:]...)
	}
}

func getGroupMembers(group int) (map[string]struct{}, error) {
	query := `SELECT user_name FROM GroupUser WHERE group_id = ?`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	stmt, err := ccnetDB.PrepareContext(ctx, query)
	if err != nil {
		log.Printf("failed to prepare sql: %s：%v", query, err)
		return nil, err
	}
	defer stmt.Close()

	rows, err := stmt.QueryContext(ctx, group)
	if err != nil {
		log.Printf("failed to query sql: %v", err)
		return nil, err
	}
	defer rows.Close()

	userList := make(map[string]struct{})
	var userName sql.NullString

	for rows.Next() {
		if err := rows.Scan(&userName); err != nil {
			log.Printf("failed to scan group member: %v", err)
			return nil, err
		}
		if userName.Valid {
			userList[userName.String] = struct{}{}
		}
	}

	if err := rows.Err(); err != nil {
		log.Printf("failed to scan sql rows: %v", err)
		return nil, err
	}

	return userList, nil
}

func needToNotif(userList map[string]struct{}, user string) bool {
	if userList == nil {
		return true
	}

	_, ok := userList[user]
	return ok
}
