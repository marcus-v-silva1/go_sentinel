# 🛡️ GoSentinel

**Automated Web Application Security Scanner** — Um DAST (Dynamic Application Security Testing) híbrido (passivo e ativo), rápido e modular, escrito em Go.

GoSentinel faz crawling de aplicações web e executa análises de segurança passivas (identificando headers mal configurados, cookies inseguros, secrets vazados no código-fonte) e testes ativos opt-in (SQL Injection, XSS, etc.) simulando ataques reais para encontrar vulnerabilidades críticas.

---

## ✨ Features

- 🕷️ **Web Crawler** assíncrono com extração de parâmetros e formulários (powered by [Colly](https://github.com/gocolly/colly))
- 🔒 **9 Scanners de Segurança** (4 Passivos e 5 Ativos) com arquitetura de plugins
- 📊 **Security Score** de 0 a 100 com grades (A–F)
- 📋 **3 formatos de relatório**: Terminal (colorido), JSON, HTML (dark mode)
- 🛡️ **SSRF Protection** — Bloqueia resoluções para IPs internos/privados
- ⚡ **Rate Limiting** — Previne sobrecarga acidental no alvo
- 🔧 **Worker Pool** concorrente com suporte a cancelamento via context

---

## 📦 Requisitos

- [Go](https://go.dev/dl/) 1.21 ou superior

---

## 🚀 Instalação

```bash
# Clone o repositório
git clone https://github.com/marcus/gosentinel.git
cd gosentinel

# Build
go build -o gosentinel ./cmd/gosentinel-cli/

# Verificar
./gosentinel --help
```

---

## 📖 Uso

### Scan Passivo (Seguro / Padrão)
Realiza apenas checagens não-intrusivas (headers, cookies, expostos no body, TLS).
```bash
./gosentinel scan --target https://example.com
```

### Scan Ativo (DAST / Intrusivo)
⚠️ **Atenção:** Envia payloads maliciosos (`'`, `<script>`) nos parâmetros. Utilize apenas com autorização!
```bash
./gosentinel scan --target https://example.com --active
```

### Todas as Opções

| Flag | Alias | Padrão | Descrição |
|------|-------|--------|-----------|
| `--target` | `-t` | *(obrigatório)* | URL alvo para escanear |
| `--active` | `-a` | `false` | Habilita os scanners ativos (envia payloads para o alvo) |
| `--rate` | `-r` | `10` | Limite de requisições por segundo |
| `--workers` | `-w` | `5` | Número de workers concorrentes |
| `--json` | `-j` | — | Caminho para exportar relatório JSON |
| `--html` | `-o` | — | Caminho para exportar relatório HTML |

### Exemplos

```bash
# Scan completo (ativo) com exportação HTML
./gosentinel scan -t https://meusite.com.br -a -o relatorio.html

# Scan passivo agressivo (mais workers)
./gosentinel scan -t https://meusite.com.br -r 50 -w 20
```

---

## 🔌 Scanners Incluídos

### 🛡️ Scanners Passivos (Sempre habilitados)
Não alteram o estado da aplicação nem enviam payloads maliciosos.

| Scanner | Descrição |
|---------|-----------|
| **Headers** | Verifica ausência de HSTS, CSP, X-Frame-Options, X-Content-Type-Options. |
| **Cookies** | Verifica falta das flags `Secure` e `HttpOnly`. |
| **Secrets** | Busca AWS Keys, Google API Keys, GitHub Tokens, JWTs, Private Keys, etc. expostos no corpo da resposta usando Regex. |
| **TLS** | Analisa certificados (expirado, self-signed), hostname mismatch, versão de TLS legada e redirecionamento HTTP→HTTPS. |

### ⚔️ Scanners Ativos (Exigem flag `--active`)
Enviam payloads nos `query parameters` e formulários descobertos pelo crawler.

| Scanner | Descrição | Severidade Base |
|---------|-----------|-----------------|
| **SQL Injection** | Injeta payloads (`'`, `"`, `' OR 1=1`) e busca erros de sintaxe (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) refletidos na resposta. | CRITICAL |
| **Reflected XSS** | Injeta payloads (`<script>`, eventos onload) e verifica se o código é refletido sem HTML encoding. | HIGH |
| **Open Redirect** | Testa parâmetros comuns (`url`, `redirect`, `next`) com um domínio externo malicioso e avalia o header `Location`. | MEDIUM |
| **CORS Misconfig** | Testa spoofing no header `Origin` (`null`, `evil.com`) e verifica se a resposta o reflete incorretamente no `Access-Control-Allow-Origin`. | HIGH/MEDIUM |
| **Port Scanner** | Nmap-style: Tenta conexão TCP nas top 50 portas mais comuns e avisa sobre serviços perigosos expostos (ex: MySQL 3306, Redis 6379, RDP). | CRITICAL/HIGH |

---

## 📊 Security Score

O score é calculado com base nas findings, partindo de 100 pontos:

| Severidade | Penalidade |
|------------|-----------|
| CRITICAL | -25 pts |
| HIGH | -15 pts |
| MEDIUM | -8 pts |
| LOW | -3 pts |
| INFO | 0 pts |

| Score | Grade | Rating |
|-------|-------|--------|
| 90–100 | **A** | Excellent |
| 75–89 | **B** | Good |
| 60–74 | **C** | Fair |
| 40–59 | **D** | Poor |
| 0–39 | **F** | Critical |

---

## ⚠️ Aviso Legal

> **Este software é destinado exclusivamente para testes de segurança autorizados.**
> Scanners ativos geram tráfego anômalo que pode causar comportamentos imprevisíveis no backend, lotar logs e acionar sistemas de defesa (WAFs/IDS).
> Apenas utilize o GoSentinel com a flag `--active` contra aplicações que você possui ou tem autorização explícita para testar. O uso não autorizado pode violar leis locais e internacionais.

---

## 📄 Licença
MIT License
