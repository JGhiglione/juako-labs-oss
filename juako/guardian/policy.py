"""Política técnica de JUAKO Guardian: denegar por defecto.

- Red: una API remota solo por HTTPS; HTTP únicamente hacia esta PC (localhost).
- Costos: proveedores facturables bloqueados salvo autorización expresa del dueño (setting `allow_billable`).
  OpenRouter solo con modelos `:free`. Nunca se cambia en silencio a un proveedor pago.
- Git: archivos sensibles fuera de los repos administrados y escaneo de secretos antes de cada commit.
- Archivos: un agente de código solo puede dejar cambios dentro de su worktree y fuera de rutas sensibles.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlparse

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

# Proveedores que cobran por uso (o pueden cobrar a la tarjeta asociada a la clave).
BILLABLE_HOSTS = ("api.openai.com", "api.anthropic.com", "api.meta.ai", "api.llama.com", "api.mistral.ai", "api.deepseek.com",
                  "api.x.ai", "api.cohere.com", "api.cohere.ai", "api.together.xyz", "api.fireworks.ai", "api.perplexity.ai",
                  "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "openai.azure.com",
                  "bedrock-runtime", "api.replicate.com", "api.deepinfra.com", "api.moonshot.ai", "api.cerebras.ai")
# Con capa gratuita y sin cobro automático (siguen sujetos a sus límites): NVIDIA build, Groq, OpenRouter :free.
FREE_TIER_HOSTS = ("integrate.api.nvidia.com", "api.groq.com", "openrouter.ai")

SENSITIVE_GLOBS = (".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.keystore", "*.jks", "id_rsa*", "id_ed25519*",
                   "*.kdbx", "credentials*.json", "client_secret*.json", "service-account*.json", "*.secret",
                   ".npmrc", ".pypirc", ".netrc", "*.sqlite", "*.sqlite3", "*.db", "auth.json", "token.json")
PROTECTED_PATHS = (".git/*", ".github/workflows/*")
GITIGNORE_BLOCK = "\n# JUAKO Guardian: nunca subir secretos ni bases privadas\n" + "\n".join(SENSITIVE_GLOBS) + "\n"

SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple((n, re.compile(p)) for n, p in (
    ("OpenAI", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),
    ("Anthropic", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("GitHub", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}"),
    ("Google", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("NVIDIA", r"\bnvapi-[A-Za-z0-9_-]{30,}"),
    ("Groq", r"\bgsk_[A-Za-z0-9]{40,}"),
    ("OpenRouter", r"\bsk-or-v1-[a-f0-9]{40,}"),
    ("AWS", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("Stripe", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("Clave privada", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Asignación de secreto", r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"][^'\"\s]{16,}['\"]"),
))


_ALLOW_BILLABLE = False  # lo sincroniza el motor con el ajuste `allow_billable` (solo se activa con confirmación CRITICAL)


def set_allow_billable(value: bool) -> None:
    global _ALLOW_BILLABLE
    _ALLOW_BILLABLE = value is True


def billable_allowed() -> bool:
    return _ALLOW_BILLABLE


class PolicyError(ValueError):
    """Acción denegada por la política. El mensaje es para la persona."""


def host_of(url: str) -> str:
    return (urlparse(url or "").hostname or "").lower()


def is_local(url: str) -> bool:
    return host_of(url) in LOCAL_HOSTS


def check_remote_url(url: str) -> None:
    p = urlparse(url or "")
    if p.scheme not in ("http", "https") or not p.netloc:
        raise PolicyError("La URL debe empezar con https://")
    if p.scheme == "http" and not is_local(url):
        raise PolicyError("Por seguridad, una API remota solo se acepta por https:// (http solo para modelos en esta PC).")
    if p.username or p.password:
        raise PolicyError("No pongas usuario o clave dentro de la URL; usá el campo de clave.")


def is_billable(url: str) -> bool:
    h = host_of(url)
    return any(h == b or h.endswith("." + b) or (b in h and "." not in b) for b in BILLABLE_HOSTS)


# Lista de autorizados (costo cero): todo lo que no esté acá se BLOQUEA por defecto.
# - FREE_TIER_HOSTS: planes gratuitos conocidos (con sus reglas de modelo abajo).
# - _OWNER_HOSTS: hosts que el dueño autorizó explícitamente (acción CRITICAL, ventana nativa).
# - Modelos locales (localhost) siempre: no cobran.
_OWNER_HOSTS: set = set()


def set_owner_hosts(hosts: Iterable[str]) -> None:
    global _OWNER_HOSTS
    _OWNER_HOSTS = {str(h).strip().lower() for h in (hosts or []) if str(h).strip()}


def owner_hosts() -> List[str]:
    return sorted(_OWNER_HOSTS)


def _in(h: str, hosts: Iterable[str]) -> bool:
    return any(h == b or h.endswith("." + b) for b in hosts)


def is_authorized_host(url: str) -> bool:
    h = host_of(url)
    return is_local(url) or _in(h, FREE_TIER_HOSTS) or _in(h, _OWNER_HOSTS)


def check_cost(url: str, allow_billable: bool) -> None:
    if is_billable(url) and not allow_billable:
        raise PolicyError(f"{host_of(url)} cobra por uso. JUAKO lo bloquea: costo adicional cero. "
                          "Solo se habilita con tu autorización expresa en Ajustes.")
    if not allow_billable and not is_authorized_host(url):
        raise PolicyError(f"{host_of(url) or url} no está en la lista de servicios autorizados (costo cero). JUAKO bloquea "
                          "todo servicio desconocido: autorizalo vos en Guardian (aprobación nativa) si sabés que es gratis.")


# Modelos gratis por proveedor. Sin autorización de gasto, cualquier otro modelo se bloquea.
# La regla se elige por el dominio real (base_url), no por el nombre que le pusiste al agente: un agente personalizado
# "nv" que apunta a NVIDIA queda bajo la regla de NVIDIA.
_PAID_EXTRAS_GROQ = re.compile(r"compound|batch|whisper|tts|playai|orpheus", re.I)
FREE_MODEL_RULES = {
    "openrouter": lambda m: m.endswith(":free"),
    "opencode": lambda m: m.endswith("-free") or m.startswith("ollama/"),
    # Groq: plan gratuito sin tarjeta, solo modelos de chat. "compound" usa herramientas (búsqueda, código) con costo
    # propio; audio y batch no los usa JUAKO. Todo eso queda afuera.
    "groq": lambda m: bool(re.fullmatch(r"[A-Za-z0-9._/:-]+", m)) and not _PAID_EXTRAS_GROQ.search(m),
    # NVIDIA build: créditos de prueba, solo "Free Endpoint" con id organización/modelo. Además el agente exige que el
    # modelo figure en el catálogo en vivo del servicio (custom_agents), así no se llama a nada fuera de él.
    "nvidia": lambda m: bool(re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._:-]+", m)),
}
_RULE_BY_HOST = {"openrouter.ai": "openrouter", "api.groq.com": "groq", "integrate.api.nvidia.com": "nvidia"}
_RULE_NAMES = {"openrouter": "OpenRouter", "groq": "Groq", "nvidia": "NVIDIA", "opencode": "OpenCode"}


def model_rule(provider_id: str, base_url: Optional[str] = None) -> Optional[str]:
    if base_url:
        h = host_of(base_url)
        for host, rule in _RULE_BY_HOST.items():
            if h == host or h.endswith("." + host):
                return rule
    return provider_id if provider_id in FREE_MODEL_RULES else None


def check_model_cost(provider_id: str, model: Optional[str], allow_billable: bool, base_url: Optional[str] = None) -> None:
    key = model_rule(provider_id, base_url)
    if not key or allow_billable:
        return
    m = (model or "").strip()
    if not m or not FREE_MODEL_RULES[key](m):
        if key == "openrouter":
            raise PolicyError(f"OpenRouter: el modelo '{m}' es pago. JUAKO solo usa modelos ':free' sin tu autorización.")
        raise PolicyError(f"{_RULE_NAMES[key]}: el modelo '{m}' no está en la lista de modelos gratis. JUAKO lo bloquea "
                          "(costo adicional cero).")


def scan_text(text: str) -> List[str]:
    """Nombres de los tipos de secreto encontrados (sin devolver el secreto)."""
    found = []
    for name, rx in SECRET_PATTERNS:
        if rx.search(text or ""):
            found.append(name)
    return found


def scan_diff(diff: str) -> List[str]:
    """Escanea solo las líneas agregadas de un diff unificado."""
    added = "\n".join(l[1:] for l in (diff or "").splitlines() if l.startswith("+") and not l.startswith("+++"))
    return scan_text(added)


def _match(path: str, globs: Iterable[str]) -> bool:
    p = path.replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(p, g) for g in globs)


def sensitive_file(path: str) -> bool:
    return _match(path, SENSITIVE_GLOBS)


def forbidden_changes(paths: Iterable[str], allowed_internal: Iterable[str] = ()) -> List[str]:
    """Rutas que un agente no puede crear ni modificar (secretos, .git, workflows de CI, rutas fuera del repo)."""
    bad = []
    internal = set(allowed_internal)
    for raw in paths:
        p = raw.replace("\\", "/").strip()
        if not p or p in internal:
            continue
        if p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in p.split("/"):
            bad.append(p)
        elif sensitive_file(p) or _match(p, PROTECTED_PATHS):
            bad.append(p)
    return bad


def normalize_owned(paths: Iterable[str]) -> List[str]:
    """Valida las rutas que una tarea puede tocar. Rechaza absolutas, con '..', sensibles o protegidas."""
    out: List[str] = []
    for raw in paths or []:
        p = str(raw).replace("\\", "/").strip()
        if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
            raise PolicyError(f"Ruta no permitida para una tarea: {raw}")
        p = p.strip("/")
        if p in ("", "."):
            return ["."]
        if p.startswith("./"):
            p = p[2:]
        if forbidden_changes([p]) or any(c in p for c in "*?[]"):
            raise PolicyError(f"Ruta no permitida para una tarea: {raw}")
        if p not in out:
            out.append(p)
    return out or ["."]


def outside_owned(paths: Iterable[str], owned: Iterable[str]) -> List[str]:
    """Archivos cambiados fuera de las rutas asignadas a la tarea (owned_paths). ['.'] = todo el repo."""
    owned = [o.replace("\\", "/").strip("/") for o in (owned or ["."])]
    if not owned or "." in owned or "" in owned:
        return []
    bad = []
    for raw in paths:
        p = raw.replace("\\", "/").strip()
        if p and not any(p == o or p.startswith(o + "/") for o in owned):
            bad.append(p)
    return bad


def link_entries(raw_diff: str) -> List[str]:
    """De `git diff --raw`: archivos agregados/modificados como enlace simbólico (120000) o submódulo (160000)."""
    bad = []
    for line in (raw_diff or "").splitlines():
        if not line.startswith(":"):
            continue
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) >= 2 and parts[1] in ("120000", "160000"):
            bad.append(path.split("\t")[-1])
    return bad
