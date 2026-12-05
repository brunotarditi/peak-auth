package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// MaxLogoSize define el tamaño máximo permitido para logos de aplicaciones (5 MB).
	MaxLogoSize int64 = 5 * 1024 * 1024
	// MaxFaviconSize define el tamaño máximo para favicons (2 MB).
	MaxFaviconSize int64 = 2 * 1024 * 1024
	// MaxAvatarSize define el tamaño máximo para avatares de usuario (5 MB).
	MaxAvatarSize int64 = 5 * 1024 * 1024
	// MaxFileSize define el tamaño máximo genérico por defecto (5 MB).
	MaxFileSize int64 = 5 * 1024 * 1024

	// Folders válidos para almacenamiento
	FolderLogos   = "logos"
	FolderAvatars = "avatars"
	FolderFavicon = "favicons"
)

var (
	ErrFileTooLarge    = errors.New("el archivo excede el tamaño máximo permitido")
	ErrLogoTooLarge    = errors.New("el logo excede el tamaño máximo permitido de 5 MB")
	ErrFaviconTooLarge = errors.New("el favicon excede el tamaño máximo permitido de 2 MB")
	ErrAvatarTooLarge  = errors.New("el avatar excede el tamaño máximo permitido de 5 MB")
	ErrInvalidFileType = errors.New("formato de imagen no permitido. Solo se aceptan PNG, JPG, WebP e ICO")
	ErrEmptyFile       = errors.New("el archivo está vacío")
	ErrInvalidFolder   = errors.New("directorio de almacenamiento inválido")
)

// AllowedMIMETypes mapea tipos MIME raster admitidos a su extensión canónica.
// Nota de seguridad: image/svg+xml está excluido deliberadamente para impedir Stored XSS en mismo origen.
var AllowedMIMETypes = map[string]string{
	"image/jpeg":               ".jpg",
	"image/png":                ".png",
	"image/webp":               ".webp",
	"image/x-icon":             ".ico",
	"image/vnd.microsoft.icon": ".ico",
}

// StorageService define la interfaz para el almacenamiento de archivos (logos, avatares, favicons).
type StorageService interface {
	Upload(ctx context.Context, r io.Reader, originalFilename string, folder string) (string, error)
	Delete(ctx context.Context, fileURL string) error
}

// LocalStorageService implementa StorageService almacenando en el sistema de archivos local.
type LocalStorageService struct {
	baseDir string
	mu      sync.RWMutex
}

// NewLocalStorageService crea una nueva instancia de almacenamiento local.
func NewLocalStorageService(baseDir string) (*LocalStorageService, error) {
	if baseDir == "" {
		baseDir = filepath.Join("web", "static", "uploads")
	}

	for _, folder := range []string{FolderLogos, FolderAvatars, FolderFavicon} {
		p := filepath.Join(baseDir, folder)
		if err := os.MkdirAll(p, 0755); err != nil {
			return nil, fmt.Errorf("no se pudo inicializar directorio de uploads %s: %w", p, err)
		}
	}

	return &LocalStorageService{baseDir: baseDir}, nil
}

// parseAndValidateFolder soporta carpetas raíz ("logos") o con alcance de propietario ("logos/my-app", "avatars/42").
func parseAndValidateFolder(folder string) (baseFolder string, normalizedFolder string, err error) {
	trimmed := strings.Trim(strings.TrimSpace(folder), "/")
	if trimmed == "" || strings.Contains(trimmed, "\\") || strings.Contains(trimmed, "..") {
		return "", "", ErrInvalidFolder
	}

	parts := strings.Split(trimmed, "/")
	if len(parts) > 2 {
		return "", "", ErrInvalidFolder
	}

	base := parts[0]
	if base != FolderLogos && base != FolderAvatars && base != FolderFavicon {
		return "", "", ErrInvalidFolder
	}

	if len(parts) == 2 {
		scope := parts[1]
		if scope == "" || !isSafeScopeSegment(scope) {
			return "", "", ErrInvalidFolder
		}
		return base, base + "/" + scope, nil
	}

	return base, base, nil
}

func isSafeScopeSegment(seg string) bool {
	if len(seg) > 128 {
		return false
	}
	for _, r := range seg {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ScopedFolder construye una ruta de carpeta aislada por propietario (tenant o usuario).
func ScopedFolder(baseFolder, ownerScope string) string {
	scope := strings.TrimSpace(ownerScope)
	if scope == "" || !isSafeScopeSegment(scope) {
		return baseFolder
	}
	return baseFolder + "/" + scope
}

// IsOwnedAssetURL verifica si una URL de asset almacenado pertenece específicamente al folder y scope indicados.
func IsOwnedAssetURL(fileURL, baseFolder, ownerScope string) bool {
	trimmed := strings.TrimSpace(fileURL)
	if trimmed == "" || ownerScope == "" || !isSafeScopeSegment(ownerScope) {
		return false
	}

	expectedSegment := "/" + baseFolder + "/" + ownerScope + "/"

	if strings.HasPrefix(trimmed, "/static/uploads/") {
		if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
			return false
		}
		prefix := "/static/uploads" + expectedSegment
		if !strings.HasPrefix(trimmed, prefix) {
			return false
		}
		rest := strings.TrimPrefix(trimmed, prefix)
		return rest != "" && !strings.Contains(rest, "/")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return false
	}
	if strings.Contains(parsed.Path, "..") || strings.Contains(parsed.Path, "\\") {
		return false
	}
	idx := strings.Index(parsed.Path, expectedSegment)
	if idx == -1 {
		return false
	}
	rest := parsed.Path[idx+len(expectedSegment):]
	return rest != "" && !strings.Contains(rest, "/")
}

func getFolderLimit(baseFolder string) (int64, error) {
	switch baseFolder {
	case FolderLogos:
		return MaxLogoSize, ErrLogoTooLarge
	case FolderFavicon:
		return MaxFaviconSize, ErrFaviconTooLarge
	case FolderAvatars:
		return MaxAvatarSize, ErrAvatarTooLarge
	default:
		return MaxFaviconSize, ErrFileTooLarge
	}
}

// ValidatedUpload contiene los datos y metadatos de un archivo validado y listo para persistir.
type ValidatedUpload struct {
	Data     []byte
	MIMEType string
	Filename string
	Folder   string
}

// ValidateAndPrepareUpload valida carpetas, límites de tamaño y tipos MIME,
// generando un nombre único con entropía criptográfica para prevenir path traversal y colisiones entre tenants.
func ValidateAndPrepareUpload(r io.Reader, originalFilename, folder string) (*ValidatedUpload, error) {
	baseFolder, normalizedFolder, err := parseAndValidateFolder(folder)
	if err != nil {
		return nil, err
	}

	maxLimit, limitErr := getFolderLimit(baseFolder)

	limitedReader := io.LimitReader(r, maxLimit+1)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("error al leer el archivo: %w", err)
	}

	if len(data) == 0 {
		return nil, ErrEmptyFile
	}
	if int64(len(data)) > maxLimit {
		return nil, limitErr
	}

	mimeType := detectMIMEType(data, originalFilename)
	ext, ok := AllowedMIMETypes[mimeType]
	if !ok {
		return nil, ErrInvalidFileType
	}

	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		return nil, fmt.Errorf("error generando identificador aleatorio de archivo: %w", err)
	}
	filename := hex.EncodeToString(randBytes) + ext

	return &ValidatedUpload{
		Data:     data,
		MIMEType: mimeType,
		Filename: filename,
		Folder:   normalizedFolder,
	}, nil
}

// Upload valida el archivo, verifica sus magic bytes y lo guarda en disco de manera segura.
func (s *LocalStorageService) Upload(ctx context.Context, r io.Reader, originalFilename string, folder string) (string, error) {
	upload, err := ValidateAndPrepareUpload(r, originalFilename, folder)
	if err != nil {
		return "", err
	}

	targetDir := filepath.Join(s.baseDir, filepath.FromSlash(upload.Folder))
	targetPath := filepath.Join(targetDir, upload.Filename)

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return "", fmt.Errorf("error al crear directorio de destino: %w", err)
	}

	if err := os.WriteFile(targetPath, upload.Data, 0644); err != nil {
		return "", fmt.Errorf("error al guardar archivo en disco: %w", err)
	}

	publicURL := fmt.Sprintf("/static/uploads/%s/%s", upload.Folder, upload.Filename)
	return publicURL, nil
}

// Delete elimina un archivo previamente subido si se encuentra dentro del directorio de uploads.
func (s *LocalStorageService) Delete(ctx context.Context, fileURL string) error {
	if !strings.HasPrefix(fileURL, "/static/uploads/") {
		// URLs externas o no locales se ignoran de forma segura
		return nil
	}

	relPath := strings.TrimPrefix(fileURL, "/static/uploads/")
	if strings.Contains(relPath, "..") || strings.Contains(relPath, "\\") {
		return errors.New("ruta de archivo inválida")
	}
	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if strings.HasPrefix(cleanRel, "..") || cleanRel == "." {
		return errors.New("ruta de archivo inválida")
	}

	fullPath := filepath.Join(s.baseDir, cleanRel)

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("error eliminando archivo local: %w", err)
	}

	return nil
}

// detectMIMEType inspecciona los magic bytes del archivo y la extensión para identificar el MIME exacto.
func detectMIMEType(data []byte, filename string) string {
	head := data
	if len(head) > 512 {
		head = head[:512]
	}

	detected := http.DetectContentType(head)
	lowerName := strings.ToLower(filename)

	// DetectContentType a menudo detecta .ico como "image/x-icon" o "application/octet-stream"
	if strings.HasSuffix(lowerName, ".ico") {
		if bytes.HasPrefix(head, []byte{0x00, 0x00, 0x01, 0x00}) {
			return "image/x-icon"
		}
	}

	// Truncar parámetros como "; charset=utf-8"
	if idx := strings.Index(detected, ";"); idx != -1 {
		detected = detected[:idx]
	}

	return detected
}

// NewStorageService instancia el proveedor de almacenamiento según la configuración de entorno.
func NewStorageService() (StorageService, error) {
	driver := strings.ToLower(strings.TrimSpace(os.Getenv("STORAGE_DRIVER")))
	uploadsDir := strings.TrimSpace(os.Getenv("UPLOADS_DIR"))

	switch driver {
	case "r2", "s3":
		accountID := strings.TrimSpace(os.Getenv("R2_ACCOUNT_ID"))
		accessKey := strings.TrimSpace(os.Getenv("R2_ACCESS_KEY_ID"))
		secretKey := strings.TrimSpace(os.Getenv("R2_SECRET_ACCESS_KEY"))
		bucket := strings.TrimSpace(os.Getenv("R2_BUCKET_NAME"))
		publicURL := strings.TrimSpace(os.Getenv("R2_PUBLIC_URL"))

		if accountID != "" && accessKey != "" && secretKey != "" && bucket != "" {
			return NewR2StorageService(accountID, accessKey, secretKey, bucket, publicURL)
		}
		log.Println("⚠️ STORAGE_DRIVER configurado como R2/S3 pero faltan credenciales; usando almacenamiento local como fallback.")
		return NewLocalStorageService(uploadsDir)
	default:
		return NewLocalStorageService(uploadsDir)
	}
}
