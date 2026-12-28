// seahub-idle holds Seahub's loopback port while the compatibility server
// sleeps. Forward raw connections to preserve nginx's HTTP framing and
// streaming behavior. No request bytes are replayed after a failure.
package main

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type backend struct {
	mu       sync.Mutex
	idle     time.Duration
	last     time.Time
	active   int
	proc     *exec.Cmd
	done     chan struct{}
	stopping bool
}

func (b *backend) start() error {
	if b.proc != nil {
		select {
		case <-b.done:
			b.proc = nil
		default:
			return nil
		}
	}
	cmd := exec.Command(os.Args[1], os.Args[2:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	b.proc, b.done = cmd, done
	b.last = time.Now()
	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("Gunicorn exited: %v", err)
		}
		close(done)
	}()
	return nil
}

// Always called under mu. New arrivals queue until the old master releases
// the socket and pidfile. Never terminate an in-flight exchange for idleness.
func (b *backend) stop() {
	if b.proc == nil {
		return
	}
	_ = b.proc.Process.Signal(syscall.SIGTERM)
	select {
	case <-b.done:
	case <-time.After(35 * time.Second):
		_ = b.proc.Process.Kill()
		<-b.done
	}
	b.proc = nil
}

func (b *backend) connect() (net.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopping {
		return nil, errors.New("shutting down")
	}
	if err := b.start(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", "/run/seafile-native/seahub.sock", time.Second)
		if err == nil {
			b.active++
			return conn, nil
		}
		select {
		case <-b.done:
			return nil, errors.New("Gunicorn exited during startup")
		case <-time.After(40 * time.Millisecond):
		}
	}
	return nil, errors.New("Gunicorn startup timed out")
}

func (b *backend) serve(client net.Conn) {
	defer client.Close()
	upstream, err := b.connect()
	if err != nil {
		log.Print(err)
		return
	}
	defer func() {
		upstream.Close()
		b.mu.Lock()
		b.active--
		b.last = time.Now()
		b.mu.Unlock()
	}()
	go func() {
		io.Copy(upstream, client)
		upstream.(*net.UnixConn).CloseWrite()
	}()
	io.Copy(client, upstream)
}

func main() {
	if len(os.Args) < 3 {
		log.Fatal("invalid Seahub idle configuration")
	}
	seconds, err := strconv.Atoi(os.Getenv("SEAHUB_IDLE_SECONDS"))
	if err != nil || seconds < 1 || seconds > 86400 {
		// The shell guard launches us for any non-zero value. A typo must
		// not strand port 8000, so run the child directly instead.
		log.Printf("Invalid SEAHUB_IDLE_SECONDS %q, running Seahub directly", os.Getenv("SEAHUB_IDLE_SECONDS"))
		if err := syscall.Exec(os.Args[1], os.Args[1:], os.Environ()); err != nil {
			log.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:8000")
	if err != nil {
		log.Fatal(err)
	}
	b := &backend{idle: time.Duration(seconds) * time.Second}
	// Boot once for the settings export and initial readiness checks.
	conn, err := b.connect()
	if err != nil {
		log.Fatal(err)
	}
	conn.Close()
	b.active = 0
	b.last = time.Now()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-signals:
				listener.Close()
				return
			case <-ticker.C:
				b.mu.Lock()
				if b.active == 0 && b.proc != nil && time.Since(b.last) >= b.idle {
					b.stop()
				}
				b.mu.Unlock()
			}
		}
	}()
	for {
		client, err := listener.Accept()
		if err != nil {
			break
		}
		go b.serve(client)
	}
	b.mu.Lock()
	b.stopping = true
	b.stop()
	b.mu.Unlock()
}
