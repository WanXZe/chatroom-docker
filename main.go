package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
)

var jwtSecret []byte

func init() {
	secret, err := loadJWTSecret()
	if err != nil {
		log.Fatal(err)
	}
	jwtSecret = []byte(secret)
	log.Printf("JWT secret loaded (first 8 chars: %s...)", secret[:min(8, len(secret))])
}

func loadJWTSecret() (string, error) {
	// 1. 环境变量优先
	if envSecret := os.Getenv("JWT_SECRET"); envSecret != "" {
		log.Println("JWT secret from env JWT_SECRET")
		return envSecret, nil
	}

	// 2. 和 Flask 共享的 secretKey.txt
	var candidates []string

	// 从当前工作目录查找
	candidates = append(candidates, "secretKey.txt")

	// 从可执行文件目录查找
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "secretKey.txt"))
	}

	// 从当前文件目录查找（用于 go run）
	candidates = append(candidates, filepath.Join(filepath.Dir("."), "secretKey.txt"))

	for _, p := range candidates {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		secret := strings.TrimSpace(string(content))
		if secret != "" {
			log.Printf("JWT secret loaded from %s", p)
			return secret, nil
		}
	}

	return "", fmt.Errorf("JWT secret not found: set JWT_SECRET env or place secretKey.txt in work dir")
}

type AuthClaims struct {
	UserID string `json:"userID"`
	jwt.RegisteredClaims
}

type Client struct {
	hub  *Hub
	conn *websocket.Conn
	user string
	send chan []byte
}

type Hub struct {
	clients    map[*Client]bool
	register   chan *Client
	unregister chan *Client
	broadcast  chan []byte
}

func newHub() *Hub {
	return &Hub{
		clients:    make(map[*Client]bool),
		register:   make(chan *Client, 10),
		unregister: make(chan *Client, 10),
		broadcast:  make(chan []byte, 256),
	}
}

func (h *Hub) run() {
	for {
		select {
		case client := <-h.register:
			h.clients[client] = true
			h.broadcast <- []byte(fmt.Sprintf(`{"type":"system","msg":"%s 加入了聊天室"}`, client.user))
			log.Printf("[+] %s connected (%d online)", client.user, len(h.clients))
		case client := <-h.unregister:
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
				h.broadcast <- []byte(fmt.Sprintf(`{"type":"system","msg":"%s 离开了聊天室"}`, client.user))
				log.Printf("[-] %s disconnected (%d online)", client.user, len(h.clients))
			}
		case msg := <-h.broadcast:
			for client := range h.clients {
				select {
				case client.send <- msg:
				default:
					close(client.send)
					delete(h.clients, client)
				}
			}
		}
	}
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func getTokenFromRequest(r *http.Request) string {
	// 1. Cookie
	if cookie, err := r.Cookie("token"); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return cookie.Value
	}
	// 2. Authorization header
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	// 3. Query param (WebSocket URL)
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	return ""
}

func verifyJWT(r *http.Request) (*AuthClaims, error) {
	tokenString := getTokenFromRequest(r)
	if tokenString == "" {
		return nil, errors.New("missing token (check cookie/header/query)")
	}

	claims := &AuthClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %s", token.Header["alg"])
		}
		return jwtSecret, nil
	})
	if err != nil {
		log.Printf("JWT parse failed: %v", err)
		return nil, fmt.Errorf("invalid token: %w", err)
	}
	if !token.Valid {
		return nil, errors.New("token not valid")
	}
	if strings.TrimSpace(claims.UserID) == "" {
		return nil, errors.New("token missing userID claim")
	}
	return claims, nil
}

func (h *Hub) websocketHandler(w http.ResponseWriter, r *http.Request) {
	claims, err := verifyJWT(r)
	if err != nil {
		log.Printf("WebSocket auth rejected: %v", err)
		http.Error(w, `{"error":"unauthorized","detail":"`+err.Error()+`"}`, http.StatusUnauthorized)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed: %v", err)
		return
	}

	client := &Client{
		hub:  h,
		conn: conn,
		user: claims.UserID,
		send: make(chan []byte, 256),
	}

	client.hub.register <- client
	log.Printf("client authenticated: %s", client.user)

	go client.writePump()
	go client.readPump()
}

func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()
	for {
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			break
		}

		// 尝试解析 JSON 指令
		var cmd struct {
			Type string `json:"type"`
			Code string `json:"code"`
		}
		if json.Unmarshal(raw, &cmd) == nil {
			switch cmd.Type {
			case "run_code":
				// 在本客户端执行 Python，结果只发给自己
				result := executePython(cmd.Code)
				c.send <- []byte(fmt.Sprintf(`{"type":"code_result","output":"%s"}`, escapeJSON(result)))
				continue

			case "code_sync":
				// 广播代码变更给所有人（含自己，前端会过滤）
				sync := fmt.Sprintf(`{"type":"code_sync","user":"%s","code":"%s"}`, c.user, escapeJSON(cmd.Code))
				c.hub.broadcast <- []byte(sync)
				continue
			}
		}

		// 默认：普通聊天消息，广播给所有人
		msg := fmt.Sprintf(`{"type":"chat","user":"%s","msg":"%s"}`, c.user, escapeJSON(string(raw)))
		c.hub.broadcast <- []byte(msg)
	}
}

func (c *Client) writePump() {
	defer c.conn.Close()
	for msg := range c.send {
		if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			return
		}
	}
}

// executePython 在子进程中运行 Python 代码，限制 5 秒超时
func executePython(code string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	f, err := os.CreateTemp("", "chatroom-*.py")
	if err != nil {
		return "创建临时文件失败: " + err.Error()
	}
	defer os.Remove(f.Name())

	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "写入代码失败: " + err.Error()
	}
	f.Close()

	cmd := exec.CommandContext(ctx, "python3", f.Name())
	output, err := cmd.CombinedOutput()

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "⏰ 执行超时 (超过 5 秒)，已终止"
		}
		return string(output) + "\n[错误] " + err.Error()
	}
	if len(output) == 0 {
		return "(无输出)"
	}
	return string(output)
}

func escapeJSON(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	return s
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

func main() {
	hub := newHub()
	go hub.run()

	mainMux := http.NewServeMux()
	apiRoute := http.NewServeMux()

	apiRoute.HandleFunc("/websocket", hub.websocketHandler)
	apiRoute.HandleFunc("/health", healthHandler)

	mainMux.Handle("/api/", http.StripPrefix("/api", apiRoute))
	mainMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	log.Println("=== Go WebSocket server starting on :5001 ===")
	if err := http.ListenAndServe(":5001", mainMux); err != nil {
		log.Fatal(err)
	}
}
