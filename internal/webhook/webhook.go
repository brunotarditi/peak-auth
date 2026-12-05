package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"peak-auth/internal/util"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	EventUserCreated      = "user.created"
	EventUserRevoked      = "user.revoked"
	EventAppSecretRotated = "app.secret.rotated"

	HeaderEvent     = "X-PeakAuth-Event"
	HeaderDelivery  = "X-PeakAuth-Delivery"
	HeaderTimestamp = "X-PeakAuth-Timestamp"
	HeaderSignature = "X-PeakAuth-Signature"
)

// Envelope representa la estructura JSON estándar enviada en cada webhook.
type Envelope struct {
	ID         string                 `json:"id"`
	Event      string                 `json:"event"`
	OccurredAt string                 `json:"occurred_at"`
	Actor      string                 `json:"actor,omitempty"`
	Data       map[string]interface{} `json:"data"`
}

// Dispatcher gestiona la firma HMAC-SHA256 y el envío seguro de webhooks salientes.
type Dispatcher struct {
	endpointURL   string
	secret        string
	allowLoopback bool
	httpClient    *http.Client
	queue         chan Envelope
	wg            sync.WaitGroup
	closeOnce     sync.Once
}

var (
	defaultMu         sync.RWMutex
	defaultDispatcher *Dispatcher
)

// NewDispatcher valida el destino y construye un emisor de webhooks protegido contra SSRF y redirecciones abiertas.
func NewDispatcher(endpointURL, secret string, allowLoopback bool) (*Dispatcher, error) {
	endpointURL = strings.TrimSpace(endpointURL)
	secret = strings.TrimSpace(secret)
	if endpointURL == "" {
		return nil, errors.New("webhook URL vacía")
	}
	if secret == "" {
		return nil, errors.New("WEBHOOK_SECRET es obligatorio cuando WEBHOOK_URL está configurada")
	}

	if err := ValidateTargetURL(endpointURL, allowLoopback); err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   4 * time.Second,
		KeepAlive: 15 * time.Second,
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no se pudo resolver %s", host)
			}
			for _, ipAddr := range ips {
				if isBlockedWebhookIP(ipAddr.IP, allowLoopback) {
					return nil, fmt.Errorf("dirección IP de destino bloqueada por política anti-SSRF: %s", ipAddr.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout: 4 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
	}

	d := &Dispatcher{
		endpointURL:   endpointURL,
		secret:        secret,
		allowLoopback: allowLoopback,
		httpClient: &http.Client{
			Timeout:   5 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queue: make(chan Envelope, 128),
	}

	d.wg.Add(1)
	go d.worker()
	return d, nil
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for env := range d.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := d.DeliverSync(ctx, env); err != nil {
			log.Printf("⚠️ [Webhook] Error entregando evento %s (%s): %v", env.Event, env.ID, err)
		}
		cancel()
	}
}

// Close cierra la cola y espera a que finalicen los envíos en curso.
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.closeOnce.Do(func() {
		close(d.queue)
		d.wg.Wait()
	})
}

// Enqueue encola un evento de forma no bloqueante para su entrega asíncrona.
func (d *Dispatcher) Enqueue(event, actor string, data map[string]interface{}) bool {
	if d == nil {
		return false
	}
	env := newEnvelope(event, actor, data)
	select {
	case d.queue <- env:
		return true
	default:
		log.Printf("⚠️ [Webhook] Cola saturada; descartando evento %s", event)
		return false
	}
}

// DeliverSync serializa, firma con HMAC-SHA256 y envía inmediatamente el evento al endpoint configurado.
func (d *Dispatcher) DeliverSync(ctx context.Context, env Envelope) error {
	if d == nil {
		return nil
	}
	if env.ID == "" {
		env = newEnvelope(env.Event, env.Actor, env.Data)
	}

	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("error serializando webhook: %w", err)
	}

	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := SignPayload(d.secret, ts, body)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpointURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "PeakAuth-Webhook/1.0")
	req.Header.Set(HeaderEvent, env.Event)
	req.Header.Set(HeaderDelivery, env.ID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("respuesta no exitosa del receptor: HTTP %d", resp.StatusCode)
	}
	return nil
}

// SignPayload calcula "sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + rawBody)).
func SignPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature comprueba en tiempo constante la firma HMAC-SHA256 de un webhook recibido.
func VerifySignature(secret, timestamp, signatureHeader string, body []byte) bool {
	if secret == "" || timestamp == "" || !strings.HasPrefix(signatureHeader, "sha256=") {
		return false
	}
	expected := SignPayload(secret, timestamp, body)
	return hmac.Equal([]byte(expected), []byte(signatureHeader))
}

// ValidateTargetURL valida que el destino del webhook utilice HTTPS (o HTTP loopback en desarrollo)
// y no apunte a direcciones IP privadas, link-local o servicios de metadatos cloud.
func ValidateTargetURL(rawURL string, allowLoopback bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return errors.New("WEBHOOK_URL inválida")
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return errors.New("WEBHOOK_URL no debe incluir credenciales embebidas ni fragmentos")
	}

	scheme := strings.ToLower(parsed.Scheme)
	host := parsed.Hostname()

	if ip := net.ParseIP(host); ip != nil {
		if isBlockedWebhookIP(ip, allowLoopback) {
			return fmt.Errorf("WEBHOOK_URL apunta a una dirección restringida (%s)", host)
		}
		if scheme == "http" && (!allowLoopback || !ip.IsLoopback()) {
			return errors.New("WEBHOOK_URL debe usar HTTPS para destinos no loopback")
		}
	} else {
		isLocalHost := strings.EqualFold(host, "localhost")
		if isLocalHost && !allowLoopback {
			return errors.New("WEBHOOK_URL no permite localhost en producción")
		}
		if scheme == "http" && (!allowLoopback || !isLocalHost) {
			return errors.New("WEBHOOK_URL debe usar HTTPS")
		}
	}

	if scheme != "https" && scheme != "http" {
		return errors.New("WEBHOOK_URL debe usar esquema https")
	}
	return nil
}

func isBlockedWebhookIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	return false
}

func newEnvelope(event, actor string, data map[string]interface{}) Envelope {
	randBytes := make([]byte, 12)
	_, _ = rand.Read(randBytes)
	if data == nil {
		data = map[string]interface{}{}
	}
	return Envelope{
		ID:         "evt_" + hex.EncodeToString(randBytes),
		Event:      event,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
		Actor:      actor,
		Data:       data,
	}
}

// InitFromEnv inicializa el emisor global de webhooks si WEBHOOK_URL y WEBHOOK_SECRET están definidos.
func InitFromEnv() {
	rawURL := strings.TrimSpace(os.Getenv("WEBHOOK_URL"))
	secret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))

	defaultMu.Lock()
	if defaultDispatcher != nil {
		defaultDispatcher.Close()
		defaultDispatcher = nil
	}
	defaultMu.Unlock()

	if rawURL == "" {
		return
	}
	d, err := NewDispatcher(rawURL, secret, !util.IsProduction())
	if err != nil {
		log.Printf("⚠️ [Webhook] Configuración omitida: %v", err)
		return
	}

	defaultMu.Lock()
	defaultDispatcher = d
	defaultMu.Unlock()
}

// Emit publica un evento asíncrono si existe un Dispatcher global activo; de lo contrario retorna sin costo.
func Emit(event, actor string, data map[string]interface{}) {
	defaultMu.RLock()
	d := defaultDispatcher
	defaultMu.RUnlock()
	if d != nil {
		d.Enqueue(event, actor, data)
	}
}
