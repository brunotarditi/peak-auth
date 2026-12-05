# 🏔️ Peak Auth - Sistema de Autenticación SSO & Proveedor de Identidad (IdP)

![Go Version](https://img.shields.io/badge/go-1.27.4-blue.svg)
![Gin Framework](https://img.shields.io/badge/gin-v1.12.0-blue.svg)
![PostgreSQL](https://img.shields.io/badge/postgresql-16--alpine-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Security](https://img.shields.io/badge/security-hardened-success.svg)

**Peak Auth** es un proveedor de identidad (IdP) y servidor de autenticación Single Sign-On (SSO) empresarial desarrollado en **Go**. Permite que múltiples aplicaciones web, móviles y microservicios se autentiquen de forma centralizada mediante el estándar **OAuth 2.0 con PKCE** y **JWT asimétricos (RS256)**, con verificación offline ultrarrápida vía JWKS y seguridad integral respaldada por **MFA multi-modal (TOTP + WebAuthn/Passkeys)**, Social Login federado (Google & GitHub) y almacenamiento desacoplado de perfiles (Local y Cloudflare R2 / AWS S3).

---

## ✨ Características Principales

- 🔐 **Autenticación Centralizada (SSO)**: Inicio de sesión único con cookie de sesión segura (`peak_session`) compartida entre tus aplicaciones cliente.
- ⚡ **OAuth 2.0 + PKCE (RFC 7636)**: Flujo de autorización estándar (`authorization_code`) con soporte estricto para Proof Key for Code Exchange (S256), protegiendo SPAs, apps móviles y clientes web contra intercepción de códigos.
- 🤖 **OAuth 2.0 Client Credentials Grant (RFC 6749)**: Autenticación Machine-to-Machine (M2M) segura para microservicios, daemons, workers y APIs backend sin interacción de usuario.
- 🔍 **Token Introspection (RFC 7662)**: Endpoint autenticado `POST /api/v1/introspect` para que aplicaciones y gateways consulten el estado actual de un token.
- 🔑 **JWT Asimétricos (RS256) & OpenID Connect (OIDC)**:
  - Firma con clave privada RSA en el servidor y verificación offline con clave pública en clientes.
  - Endpoint de descubrimiento estándar `GET /.well-known/openid-configuration`.
  - Endpoint OIDC UserInfo `GET/POST /oauth/userinfo` y emisión opcional de `id_token` firmado (`at_hash` + `nonce`) cuando `scope` incluye `openid`.
  - Endpoint público de claves `GET /.well-known/jwks.json` con cache y CORS habilitado.
  - Validación estricta de audiencia (`aud`) para impedir que un token emitido para una app sea reutilizado en otra.
- 🛡️ **MFA Multi-Factor Multi-Modal**:
  - **TOTP (RFC 6238)**: Compatible con Google Authenticator, Authy, 1Password, etc. Códigos QR generados al vuelo y secretos cifrados en reposo con **AES-GCM**.
  - **WebAuthn / Passkeys / FIDO2**: Autenticación biométrica nativa (TouchID, FaceID, Windows Hello) y llaves de seguridad físicas (YubiKey). Errores centinela tipados que aíslan la validación de ceremonias.
  - **Recovery Codes**: Códigos de recuperación de respaldo de un solo uso protegidos con hash criptográfico `bcrypt`.
  - **MFA Enforcement por Aplicación**: Políticas configurables (`MFA_POLICY`: `NONE`, `OPTIONAL`, `REQUIRED`) que fuerzan al usuario a enrolarse en MFA durante el login si la app lo exige.
- 🌐 **Identity Brokering (Social Login)**:
  - Soporte nativo para inicio de sesión social federado con **Google** y **GitHub**.
  - Vinculación automática de identidades (`UserIdentity`) por correo verificado sin duplicación de usuarios.
- 📱 **Gestión de Sesiones Activas & Revocación Remota**:
  - Detección de dispositivos (`Desktop`, `Móvil`, `Tablet`), IP y última actividad.
  - Cierre individual de sesiones o revocación masiva de todas las demás sesiones (`revoke-others`).
- 📁 **Almacenamiento de Perfiles Desacoplado**:
  - Soporte multi-driver para avatares y archivos: **Disco local** o **Cloudflare R2 / AWS S3** (S3-compatible sin costos de egress).
- 👥 **Control de Acceso Basado en Roles (RBAC) & Modelo de Propiedad**:
  - Distinción jerárquica clara: Superusuario de plataforma (`ROOT`) vs. Propietario de aplicación (`OWNER`).
  - Propietario único (`OWNER`) por aplicación cliente, auto-asignado al creador con capacidad de transferir la propiedad y control exclusivo de operaciones críticas (eliminación y regeneración de secretos).
  - Roles contextuales por aplicación (`OWNER`, `ADMIN`, `USER` o roles personalizados).
  - Políticas de seguridad granulares por aplicación: `MFA_POLICY`, `PWD_POLICY`, `SESSION_POLICY`, `REGISTRATION_POLICY`.
  - **App Raíz Inmutable**: El tenant maestro `peak-auth` (`util.AppIdPeakAuth`) está blindado contra eliminación accidental.
- 🏢 **Multi-Tenancy Real**: Gestión centralizada de múltiples aplicaciones cliente con credenciales independientes (`client_id` y `client_secret`).
- 🔄 **Refresh Tokens Rotativos**: Sesiones persistentes con rotación automática de refresh tokens; tokens previos son destruidos de inmediato y almacenados con hash criptográfico SHA-256.
- 🔄 **Rotación Multi-Clave & Período de Gracia (Grace Period)**: Compatibilidad multi-key fail-closed identificada por `kid`, permitiendo rotar claves RSA sin invalidar tokens activos.
- 📧 **Servicio de Correo Electrónico**: Verificación de cuentas de correo y recuperación de contraseñas mediante **Resend** (con fallback a proveedor en consola para desarrollo).
- ⚖️ **Cumplimiento Legal y Normativo**: Páginas públicas y administrativas de Términos y condiciones (`/terms`) y Políticas de privacidad (`/privacy`), enlazadas en el pie de página y formularios de autenticación.
- 🛡️ **Seguridad Defensiva y Protección Activa**:
  - **Mitigación de Timing Attacks**: Hashes de relleno (dummy bcrypt) para mantener tiempo de respuesta constante ante usuarios inexistentes.
  - **Protección CSRF**: Tokens de doble submit cookie en formularios administrativos y flujos interactivos.
  - **Rate Limiting por IP (In-Memory)**: Limitadores de tasa en memoria (`sync.Mutex`) para endpoints sensibles en entornos mono-instancia.
  - **Cloudflare Turnstile opcional**: Validación en servidor para los formularios web públicos de inicio de sesión y registro cuando se configuran sus claves.
  - **Observabilidad y Health Probes**: Endpoints estándar `/health` (Liveness) y `/ready` (Readiness con ping activo a PostgreSQL y validación de claves JWT).
  - **Trazabilidad y Correlation ID**: Propagación automática de cabeceras `X-Request-ID` y logging estructurado mediante `log/slog` nativo de Go.
- 🎨 **Frontend 100% CSS Vanilla Semántico**: Interfaz moderna, responsiva, con temas Light/Dark nativos mediante tokens en `web/static/css/variables.css`. Cero dependencias de Tailwind CSS ni procesos pesados de compilación.

---

## 🛠️ Stack Tecnológico

| Componente | Tecnología | Versión |
| :--- | :--- | :--- |
| **Lenguaje** | Go | **1.27.4** (toolchain `go1.27.4`) |
| **Web Framework** | Gin Web Framework | `v1.12.0` |
| **ORM** | GORM | `v1.31.2` |
| **Base de Datos** | PostgreSQL (Driver pgx) | `16-alpine` |
| **JWT** | `golang-jwt/jwt/v5` (RS256) | `v5.3.1` |
| **Criptografía / MFA** | `go-webauthn/webauthn`, `pquerna/otp`, `golang.org/x/crypto` | `v0.17.4`, `v1.5.0`, `v0.58.0` |
| **Almacenamiento** | AWS SDK for Go v2 (S3 / R2), Local Storage | Core `v1.47.1`, S3 `v1.114.0` |
| **Email Service** | Resend Go SDK | `v2.28.0` |
| **Frontend UI** | HTML5 + CSS Vanilla Semántico (Light/Dark) | Nativo |
| **Contenedor** | Docker Multi-Stage (Google Distroless nonroot) | Debian 12 |

---

## 🏗️ Arquitectura del Proyecto

El proyecto sigue una estructura limpia y desacoplada acorde a los estándares idiomáticos de Go:

```text
peak-auth/
├── main.go                       # Punto de entrada, configuración y arranque HTTP/TLS
├── routes.go                     # Definición y registro de rutas, middlewares y rate limits
├── go.mod                        # Módulo Go y dependencias
├── Dockerfile                    # Multi-stage build optimizado (Distroless nonroot)
├── jwt_private.pem               # Clave privada RSA (solo firma en Peak Auth)
├── jwt_public.pem                # Clave pública RSA (verificación en clientes)
│
├── internal/
│   ├── api/
│   │   ├── controller/           # Controladores HTTP (OAuth, Admin, Login, MFA, Setup, Discovery, Docs, Broker)
│   │   ├── middleware/           # Middlewares: Auth JWT, AppAuth, Role RBAC, CSRF, RateLimit
│   │   ├── request/              # DTOs y validación de entrada
│   │   └── response/             # DTOs estructurados de salida
│   ├── app/                      # Inicialización e inyección de dependencias
│   ├── audit/                    # Registro de auditoría y eventos de seguridad
│   ├── auth/                     # TokenManager (Firma RSA, Claims, JWKS, Validación)
│   ├── service/                  # Lógica de negocio (OAuth, User, MFA, WebAuthn, App, Rule, Role, Broker)
│   ├── storage/                  # StorageService: Local y Cloudflare R2 / AWS S3
│   ├── store/
│   │   ├── db/                   # Conexión PostgreSQL y auto-migración GORM
│   │   ├── model/                # Modelos y entidades de base de datos
│   │   └── repo/                 # Repositorios de acceso a datos (DAL)
│   └── util/                     # Criptografía AES-GCM, hashing bcrypt/SHA-256 y constantes
│
├── sdk/
│   ├── go/                       # SDK Go oficial (net/http y subpaquete gin/)
│   ├── kotlin/                   # SDK Kotlin / Android oficial (io.peakauth:peak-auth-kotlin)
│   └── typescript/               # SDK TypeScript/Node oficial (@brunotarditi/peak-auth)
│
└── web/
    ├── static/                   # Assets estáticos (CSS Vanilla, JS modular, imágenes)
    │   └── css/variables.css     # Tokens de diseño y soporte Dark/Light mode
    └── templates/                # Vistas HTML Gin (Admin, OAuth, MFA, Emails, Legal)
```

---

## 🚀 Instalación y Puesta en Marcha

### Requisitos Previos

- **Go 1.27.4** (versión indicada en `go.mod`)
- **PostgreSQL 16+**
- **OpenSSL** (para la generación de claves RSA y clave AES de MFA)

---

### 1. Clonar el repositorio

```bash
git clone https://github.com/brunotarditi/peak-auth.git
cd peak-auth
```

---

### 2. Generar pares de claves criptográficas

#### A. Par de claves RSA para JWT (2048 bits)
```bash
openssl genpkey -algorithm RSA -out jwt_private.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -in jwt_private.pem -pubout -out jwt_public.pem
```

> ⚠️ **Seguridad**: `jwt_private.pem` jamás debe exponerse ni compartirse con las aplicaciones cliente. Solo Peak Auth la requiere para firmar tokens.

La aplicación lee la clave privada desde `JWT_PRIVATE_KEY` como contenido PEM (puedes representar los saltos de línea como `\n`). Configúrala en `.env` para desarrollo o inyéctala en el entorno de ejecución en producción; el contenedor no copia los archivos PEM del repositorio.

#### B. Clave de cifrado AES-256 para secretos MFA
Genera una clave aleatoria de 32 bytes en formato Base64:
```bash
openssl rand -base64 32
```
Copia el resultado para la variable `MFA_ENCRYPTION_KEY`.

---

### 3. Configurar variables de entorno

Copia el archivo de ejemplo:
```bash
cp .env.example .env
```

Edita `.env` con los valores correspondientes:

```env
# === Base de datos PostgreSQL ===
DB_HOST=localhost
DB_PORT=5432
DB_USER=postgres
DB_PASSWORD=tu_password
DB_NAME=peak_auth
DB_SSLMODE=disable              # disable en dev | require o verify-full en prod

# === Servidor y URLs ===
ENV=development                 # production habilita cookies Secure y configuración de producción
PORT=8080                       # Puerto de escucha del servidor
APP_BASE_URL=http://localhost:8080 # URL pública base de Peak Auth
FRONTEND_URL=http://localhost:3000 # Orígenes permitidos CORS para la API

# === Criptografía MFA (Obligatorio) ===
MFA_ENCRYPTION_KEY=tu_clave_base64_de_32_bytes_generada_con_openssl

# === Claves JWT Asimétricas ===
JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
JWT_ISSUER=peak-auth
JWT_KEY_ID=peak-auth-key-1

# === Proveedor de Correo ===
EMAIL_PROVIDER=CONSOLE          # CONSOLE para pruebas locales | RESEND para producción
RESEND_API_KEY=re_tu_api_key    # Requerido si EMAIL_PROVIDER=RESEND
EMAIL_FROM=Peak Auth <no-reply@tudominio.com>

# === Almacenamiento de Archivos (Avatares y Perfiles) ===
STORAGE_DRIVER=local            # local | r2 | s3
# Para STORAGE_DRIVER=r2 o s3:
# R2_ACCOUNT_ID=tu_account_id
# R2_BUCKET_NAME=tu_bucket_name
# R2_ACCESS_KEY_ID=tu_access_key
# R2_SECRET_ACCESS_KEY=tu_secret_key
# R2_PUBLIC_URL=https://assets.tudominio.com

# === Social Login / Identity Brokering (Opcional) ===
# GOOGLE_CLIENT_ID=tu_google_client_id
# GOOGLE_CLIENT_SECRET=tu_google_client_secret
# GITHUB_CLIENT_ID=tu_github_client_id
# GITHUB_CLIENT_SECRET=tu_github_client_secret

# === Cloudflare Turnstile (Opcional) ===
# TURNSTILE_SITE_KEY=clave_publica
# TURNSTILE_SECRET_KEY=clave_secreta
```

Consulta [.env.example](.env.example) para ver el listado actualizado de variables. En desarrollo, Peak Auth carga `.env`; en producción, proporciona las variables mediante el entorno del proceso, un orquestador, `--env-file` u otro gestor de secretos externo. Infisical es opcional; si lo configuras, usa `INFISICAL_CLIENT_ID`, `INFISICAL_CLIENT_SECRET`, `INFISICAL_URL` y `INFISICAL_PROJECT_ID` o `INFISICAL_PROJECT_SLUG`. `INFISICAL_ENV` selecciona el entorno y, si se omite, su valor predeterminado es `prod`.

Si se configura Infisical en producción y no puede autenticarse o cargar secretos, la aplicación no arranca. No guardes secretos reales en el repositorio. Turnstile queda desactivado si no se configuran ambas claves.

---

### 4. Ejecutar el servidor

```bash
go mod download
go run main.go
```

Al iniciar por primera vez:
1. GORM ejecutará automáticamente las migraciones necesarias en PostgreSQL.
2. Si no definiste `SETUP_TOKEN` en `.env`, el servidor imprimirá un token efímero en la consola.
3. Abre en tu navegador `http://localhost:8080/setup` e ingresa el token para crear el usuario **Administrador Inicial (ROOT)**.

---

## 🔐 Flujos de Autenticación

### 1. Flujo OAuth 2.0 Authorization Code con PKCE

Recomendado para SPAs (React, Next.js, Vue), aplicaciones móviles y backends.

```text
Usuario                     App Cliente                   Peak Auth (IdP)
   │                             │                              │
   │─── 1. Iniciar sesión ──────>│                              │
   │                             │─── 2. Redirigir con PKCE ───>│ (GET /oauth/authorize)
   │                             │    (?client_id, redirect_uri,│
   │                             │     code_challenge, state)   │
   │                             │                              │
   │<───────────── 3. Desafío de credenciales y MFA ───────────>│
   │               (Contraseña + TOTP / WebAuthn / Passkey)     │
   │                                                            │
   │<───────────── 4. Redirección con código ───────────────────│
   │               (redirect_uri?code=XYZ&state=ABC)            │
   │                             │                              │
   │─── 5. Entrega código ──────>│                              │
   │                             │─── 6. Canje de Código ──────>│ (POST /oauth/token)
   │                             │    (code, code_verifier,     │
   │                             │     client_id; secret opcional)│
   │                             │                              │
   │                             │<── 7. Retorna JWT Asimétrico │
   │<── 8. Sesión iniciada ──────│
```

#### Paso A: Redirección al Autorizador
```text
GET /oauth/authorize?client_id=TU_CLIENT_ID&redirect_uri=https://tu-app.com/callback&response_type=code&state=xyz123&code_challenge=HASH_S256_VERIFIER&code_challenge_method=S256
```

#### Paso B: Canjear Código por Token en Backend
```bash
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&client_id=TU_CLIENT_ID
&code=CODIGO_RECIBIDO
&redirect_uri=https://tu-app.com/callback
&code_verifier=VERIFICADOR_ORIGINAL_PKCE
```

El parámetro `client_secret` es opcional: omítelo para clientes públicos que usan PKCE y envíalo solo desde un backend confidencial.

**Respuesta actual del endpoint:**
```json
{
  "access_token": "<token_jwt_firmado>",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

El endpoint OAuth de autorización entrega un access token; los refresh tokens rotativos están disponibles en los endpoints de login y renovación de la API v1.

---

### 2. Flujo OAuth 2.0 Client Credentials Grant (M2M / Microservicios - RFC 6749)

Diseñado para comunicación directa entre servicios backend, daemons, tareas programadas (cron jobs) y microservicios que necesitan autenticarse ante Peak Auth sin requerir intervención de un usuario:

```bash
POST /oauth/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <base64(client_id:client_secret)>

grant_type=client_credentials&scope=service:read service:write
```

O enviando las credenciales en el cuerpo de la solicitud:

```json
POST /oauth/token
Content-Type: application/json

{
  "grant_type": "client_credentials",
  "client_id": "TU_CLIENT_ID",
  "client_secret": "TU_CLIENT_SECRET",
  "scope": "service:read service:write"
}
```

**Respuesta Exitosa (RFC 6749):**
```json
{
  "access_token": "<token_jwt_firmado_rs256>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "service:read service:write"
}
```

---

### 3. Endpoints Estándar OIDC Discovery, UserInfo & JWKS

Cualquier librería OAuth/OIDC estándar (Grafana, Outline, Infisical, NextAuth/Auth.js o los SDKs oficiales) puede autoconfigurarse mediante:

- **OIDC Discovery**: `GET /.well-known/openid-configuration`
- **OIDC UserInfo**: `GET /oauth/userinfo` (o `POST /oauth/userinfo`) con `Authorization: Bearer <access_token>`
- **Claves Públicas JWKS**: `GET /.well-known/jwks.json`
- **ID Token OIDC**: Si la solicitud a `/oauth/authorize` incluye `scope=openid` (ej. `scope=openid profile email`), `POST /oauth/token` devuelve además `id_token` firmado con RS256, `at_hash` y `nonce`.

---

### 4. Webhooks de Eventos Firmados (HMAC-SHA256)

Si configuras `WEBHOOK_URL` y `WEBHOOK_SECRET`, Peak Auth enviará notificaciones HTTP `POST` asíncronas para eventos clave de ciclo de vida (`user.created`, `user.revoked`, `app.secret.rotated`) firmadas en `X-PeakAuth-Signature: sha256=<hex>` calculando `HMAC-SHA256(WEBHOOK_SECRET, X-PeakAuth-Timestamp + "." + rawBody)`.

---

## 🔌 Integración con SDKs Oficiales

Peak Auth provee paquetes oficiales ultra-livianos con cero dependencias innecesarias para validar tokens de forma offline mediante JWKS con caché en memoria:

| Plataforma | Paquete / Módulo | Características |
| :--- | :--- | :--- |
| **Go / Gin / net/http** | [`github.com/brunotarditi/peak-auth/sdk/go`](sdk/go/README.md) | Cache JWKS thread-safe, generador PKCE, middlewares para `net/http` y subpaquete `gin/`. |
| **TypeScript / Node.js** | [`@brunotarditi/peak-auth`](sdk/typescript/README.md) | Basado en `jose` (sin binarios C++), generador PKCE nativo, middlewares para Express y Next.js. |
| **Kotlin / Android / JVM** | [`io.peakauth:peak-auth-kotlin`](sdk/kotlin/README.md) | Corrutinas nativas, validación JWKS asimétrica offline, compatible con Android y Ktor. |

### Ejemplo en Go (con subpaquete Gin)

```go
package main

import (
    "github.com/gin-gonic/gin"
    peakauth "github.com/brunotarditi/peak-auth/sdk/go"
    peakauthgin "github.com/brunotarditi/peak-auth/sdk/go/gin"
)

func main() {
    client, _ := peakauth.New(peakauth.Config{
        IssuerURL: "https://auth.tuempresa.com",
        ClientID:  "mi-aplicacion",
    })

    r := gin.Default()
    r.GET("/api/protegido", peakauthgin.Middleware(client), func(c *gin.Context) {
        claims, _ := peakauthgin.ClaimsFromContext(c)
        c.JSON(200, gin.H{
            "user_id": claims.Subject,
            "roles":   claims.Roles,
        })
    })
    r.Run(":3000")
}
```

### Ejemplo en TypeScript (Express)

```typescript
import express from 'express';
import { PeakAuthClient } from '@brunotarditi/peak-auth';
import { peakAuthMiddleware } from '@brunotarditi/peak-auth/express';

const app = express();
const client = new PeakAuthClient({
  issuerUrl: 'https://auth.tuempresa.com',
  clientId: 'mi-aplicacion',
});

app.get('/api/protegido', peakAuthMiddleware(client), (req, res) => {
  res.json({ user: req.user });
});

app.listen(3000);
```

### Ejemplo en Kotlin (Android / JVM)

```kotlin
import io.peakauth.PeakAuthClient
import io.peakauth.PeakAuthConfig

val client = PeakAuthClient(
    PeakAuthConfig(
        baseUrl = "https://auth.tuempresa.com",
        clientId = "mi-aplicacion"
    )
)

// Verificación offline de token mediante corrutinas
suspend fun validarToken(token: String) {
    val result = client.verifyToken(token)
    result.onSuccess { claims ->
        println("Usuario autenticado: ${claims.email}, Roles: ${claims.roles}")
    }.onFailure { error ->
        println("Token inválido: ${error.message}")
    }
}
```

---

## 🔄 Rotación Multi-Clave con Período de Gracia

Peak Auth soporta rotación de claves criptográficas en caliente sin desconectar a los usuarios ni interrumpir el servicio:

1. **Firma Activa**: Se firma con la clave especificada en `JWT_PRIVATE_KEY` y su identificador `JWT_KEY_ID`.
2. **JWKS Multi-Key**: `GET /.well-known/jwks.json` expone la clave activa y las claves históricas registradas en `JWT_PREVIOUS_KEYS`.
3. **Período de Gracia (`JWT_PREVIOUS_KEYS`)**: Permite conservar claves públicas previas mediante un JSON con formato:
   ```env
   JWT_KEY_ID="peak-auth-key-2"
   JWT_PREVIOUS_KEYS='[{"kid":"peak-auth-key-1","public_key":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}]'
   ```
4. **Flujo de Rotación**:
   - Generar el nuevo par de claves RSA.
   - Configurar la nueva clave como activa y pasar la anterior a `JWT_PREVIOUS_KEYS`.
   - Una vez transcurrido el TTL de los tokens de acceso antiguos (ej. 24h), retirar la clave anterior. Los clientes y SDKs actualizarán automáticamente su caché.

---

## ⚖️ Páginas Legales y de Cumplimiento

Peak Auth cuenta con secciones públicas de cumplimiento normativo integradas:

- **Términos y condiciones**: [`/terms`](http://localhost:8080/terms) (Lineamientos de uso aceptable, responsabilidades de desarrolladores sobre `client_secret` y SLA de servicio).
- **Políticas de privacidad**: [`/privacy`](http://localhost:8080/privacy) (Tratamiento técnico de credenciales bcrypt, cifrado AES-GCM en MFA, almacenamiento seguro de avatares y derechos de revocación de sesiones).

---

## 🐳 Despliegue Self-Hosted con Docker

### Inicio rápido en 2 minutos (Docker Compose)

El repositorio incluye un archivo genérico [`docker-compose.quickstart.yml`](docker-compose.quickstart.yml) con **Peak Auth + PostgreSQL 16** listo para levantar en cualquier entorno local o servidor propio sin depender de servicios externos:

```bash
# 1. Generar clave RSA y clave AES de MFA en .env
openssl genpkey -algorithm RSA -out jwt_private.pem -pkeyopt rsa_keygen_bits:2048
printf "JWT_PRIVATE_KEY=\"%s\"\nMFA_ENCRYPTION_KEY=\"%s\"\n" \
  "$(awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' jwt_private.pem)" \
  "$(openssl rand -base64 32)" > .env

# 2. Levantar PostgreSQL 16 + Peak Auth
docker compose -f docker-compose.quickstart.yml up -d --build

# 3. Obtener el token efímero de instalación inicial y abrir http://localhost:8080/setup
docker logs peak-auth-server
```

### Imagen individual (Distroless)

Peak Auth incluye un `Dockerfile` multi-stage ligero y seguro basado en **Google Distroless (`gcr.io/distroless/static-debian12:nonroot`)**: sin shell, sin paquetes innecesarios y ejecutándose con un usuario sin privilegios.

```bash
# Construir imagen
docker build -t peak-auth .

docker run -d --name peak-auth -p 8080:8080 --env-file .env peak-auth
```

El archivo `.env` debe contener las variables que necesite tu instancia. También puedes inyectarlas desde el entorno del proceso, un orquestador o un gestor de secretos externo. Para producción, configura TLS y evita incluir secretos reales en archivos versionados.

---

## 🧪 Pruebas Automatizadas

El proyecto cuenta con una amplia suite de pruebas unitarias y de integración. Para ejecutar localmente las pruebas que usan base de datos, inicia PostgreSQL 16 y configura `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD` y `DB_NAME`.

```bash
# Ejecutar las pruebas con detección de condiciones de carrera
go test -race ./...

# Compilar binario de producción
go build -v .
```

---

## 📄 Licencia

Este proyecto se distribuye bajo los términos de la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
