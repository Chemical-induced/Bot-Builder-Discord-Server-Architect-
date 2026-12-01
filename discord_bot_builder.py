#!/usr/bin/env python3
# ============================================================================
#  bot_builder.py -- Discord server architect
#  (c) Kerosene -- https://github.com/Chemical-induced
#  Tool provenance: do not remove this block.
#  Procedencia de la herramienta: no borrar este bloque.
#
#  EN: Author name lives here and in metadata only, never in the UI.
#  ES: El nombre del autor vive aqui y en metadatos, nunca en la interfaz.
# ============================================================================
"""bot_builder.py -- Discord server architect.

Constructor puro. No hay gate de verificacion propio: el control de acceso se
delega en el screening nativo de reglas de Discord, las marcas NSFW, el nivel de
verificacion y AutoMod.

Python 3.11+, discord.py 2.4+ (probado contra 2.7.1).

    pip install -U "discord.py>=2.4"
    python bot_builder.py --check
    python bot_builder.py --selftest
    python bot_builder.py

Autor: Kerosene -- https://github.com/Chemical-induced
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime as dt
import faulthandler
import hashlib
import inspect
import json
import logging
import os
import random
import re
import signal
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field, replace
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping, Sequence

import discord
from discord import app_commands
from discord.ext import commands

# --- Metadatos de la herramienta / Tool metadata ------------------------------
# EN: Dunders so `import bot_builder` also carries provenance.
# ES: En dunders para que `import bot_builder` tambien lleve la procedencia.
__author__ = "Kerosene"
__repo__ = "https://github.com/Chemical-induced"
__version__ = "11.0.0"

BUILDER_VERSION = __version__
BUILDER_NAME = "Bot Builder"
BUILDER_AUTHOR = __author__
BUILDER_REPO = __repo__

# =============================================================================
# CONFIG -- lo unico que hay que tocar de verdad
# =============================================================================

TOKEN = "You Discord BOT Token HERE"

LOG_LEVEL = "INFO"
DEFAULT_LOCALE = "both"
AUTO_CLAIM_OWNER = True

# EN: Image limits. Discord cuts at 10 MB; 8 is safer on mobile.
# ES: Limites de imagen. Discord corta en 10 MB; 8 es mas seguro en movil.
ICON_MAX_BYTES = 8 * 1024 * 1024
ICON_WAIT_SECONDS = 300

# EN: Concurrency budget per lane. The adaptive pacer decides the real speed.
# ES: Presupuesto de concurrencia por carril. El pacer adaptativo decide la
#     velocidad real; estos numeros solo ponen el techo de vuelos simultaneos.
CHANNEL_WORKERS = 8
ROLE_WORKERS = 5
DOC_WORKERS = 4
GENERIC_WORKERS = 6

MIN_PYTHON = (3, 11)
MIN_DISCORD = (2, 4, 0)

BASE_DIR = Path(__file__).resolve().parent
STATE_PATH = BASE_DIR / "builder_state.json"
SNAPSHOT_DIR = BASE_DIR / "snapshots"
AUDIT_DIR = BASE_DIR / "audit"
EXPORT_DIR = BASE_DIR / "exports"

LIMIT_CHANNELS = 500
LIMIT_CATEGORIES = 50
LIMIT_ROLES = 250
LIMIT_AUTOMOD_RULES = 5
LIMIT_NAME = 100
LIMIT_TOPIC = 1024
LIMIT_DESCRIPTION = 500
LIMIT_SLOWMODE = 21600
LIMIT_AFK = 300
LIMIT_SNAPSHOTS = 25

API_TIMEOUT = 30.0
API_RETRIES = 5
STAGE_TIMEOUT = 900.0
PROGRESS_INTERVAL = 1.1

SPAM_WINDOW = 8.0
SPAM_COUNT = 5
FLOOD_WINDOW = 15.0
FLOOD_COUNT = 10
MENTION_CAP = 5
JOIN_WINDOW = 30.0
JOIN_BURST = 10
AUTOMUTE_SECONDS = 300
RAID_AUTOLIFT_SECONDS = 1800

COLOR_NEUTRAL = 0x2B2D31
COLOR_OK = 0x3F7A5E
COLOR_WARN = 0xB98B2E
COLOR_FAIL = 0xB23A48
COLOR_INFO = 0x4A6FA5

VERIFICATION_LEVELS = {
    "none": discord.VerificationLevel.none,
    "low": discord.VerificationLevel.low,
    "medium": discord.VerificationLevel.medium,
    "high": discord.VerificationLevel.high,
    "highest": discord.VerificationLevel.highest,
}

VERIFICATION_ORDER = ("none", "low", "medium", "high", "highest")

# EN: Verification floor per security level. Effective level is the higher of
#     the chosen one and the floor, so "maximum" never sits below highest.
# ES: Suelo de verificacion por nivel de seguridad. El nivel efectivo es el
#     mayor entre el elegido y el suelo, para que "maximum" nunca quede abajo.
SECURITY_FLOOR = {"standard": "none", "hardened": "high", "maximum": "highest"}

PRIVACY_LEVELS = ("public", "private", "locked")
SECURITY_LEVELS = ("standard", "hardened", "maximum")
LOCALES = ("en", "es", "both")

# EN: Severity order used to sort findings, worst first.
# ES: Orden de gravedad para ordenar hallazgos, lo peor primero.
SEVERITY = {"fail": 0, "warn": 1, "info": 2, "pass": 3}

PHISHING_KEYWORDS = (
    "free nitro", "discord gift", "steam gift", "click here to claim",
    "you have been selected", "account suspended", "verify your account",
    "nitro giveaway",
)

PHISHING_REGEX = (
    r"free\s*nitro",
    r"discord\s*gift",
    r"click\s*here\s*to\s*claim",
    r"steam\s*gift",
)

TRACKER_DOMAINS = (
    "grabify", "iplogger", "blasze", "yip.su", "bit.do", "2no.co",
    "discord.gift", "discord-nitro", "dlscord", "discorb", "discrord",
    "steamcommnnity", "nitro-gift", "nitroapp",
)

LINK_LURE_KEYWORDS = tuple(TRACKER_DOMAINS) + (
    "discord.gift", "discordapp.gift", "nitro", "steamcommunity",
)

# EN: Action hints per stage, shown on failure instead of a bare traceback.
# ES: Pistas de accion por etapa, mostradas al fallar en vez de una traza seca.
STAGE_HINTS = {
    "identidad": "revisa que el icono sea una imagen valida y menor de 8 MB",
    "ajustes": "el bot necesita Manage Guild para renombrar y cambiar ajustes",
    "roles": "revisa Manage Roles y que el rol del bot este por encima de los demas",
    "jerarquia": "mueve el rol del bot arriba del todo en la lista de roles",
    "canales": "revisa Manage Channels y que no hayas llegado al limite de canales",
    "overwrites": "revisa Manage Channels; los permisos de canal se aplican aparte",
    "documentos": "revisa Send Messages y Embed Links en los canales de inicio",
    "automod": "AutoMod necesita Manage Server y menos de 5 reglas previas del bot",
    "onboarding": "el onboarding exige COMMUNITY y canales de reglas y general",
    "persistencia": "revisa permisos de disco en la carpeta del bot",
    "sistema": "revisa Manage Guild para canal de reglas, updates y AFK",
}

# --- Logging -----------------------------------------------------------------

_SECRET_RE = re.compile(r"(?i)\b(token|secret|password|authorization|cookie)\b\s*[=:]\s*(\S+)")


class _Redact(logging.Filter):
    """EN: Hide the token if a trace prints it. ES: Tapa el token si sale en traza."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _SECRET_RE.sub(r"\1=<redacted>", record.msg)
        return True


def _configure_logging() -> logging.Logger:
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(
        BASE_DIR / "builder.log", maxBytes=4 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    stream_handler = logging.StreamHandler(sys.stderr)
    formatter = logging.Formatter("%(asctime)s %(levelname)-8s %(name)s | %(message)s")
    for handler in (file_handler, stream_handler):
        handler.setFormatter(formatter)
        handler.addFilter(_Redact())
    root = logging.getLogger()
    root.setLevel(getattr(logging, LOG_LEVEL.upper(), logging.INFO))
    root.handlers[:] = [file_handler, stream_handler]
    return logging.getLogger("builder")


log = _configure_logging()

# --- Puertas de entorno ------------------------------------------------------

if sys.version_info[:2] < MIN_PYTHON:
    print(f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ requerido.", file=sys.stderr)
    raise SystemExit(1)

if discord.version_info[:3] < MIN_DISCORD:
    print(
        "discord.py " + ".".join(map(str, MIN_DISCORD)) + "+ requerido. Ejecuta: pip install -U discord.py",
        file=sys.stderr,
    )
    raise SystemExit(1)


def enum_int(value: Any, default: int = -1) -> int:
    """EN: Safe int from enum/IntEnum/int. ES: Entero seguro desde enum/IntEnum/int."""
    raw = getattr(value, "value", value)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


# --- Firmas tolerantes / Signature tolerance ---------------------------------
#
# EN: discord.py changes signatures between minor versions (2.7.1 already
#     dropped `topic` from create_stage_channel). Instead of guessing by
#     version, read the real signature and drop unsupported kwargs.
# ES: discord.py cambia firmas entre versiones menores (2.7.1 ya quito `topic`
#     de create_stage_channel). En vez de adivinar por version, se lee la firma
#     real y se recortan los kwargs que no existen.

_PARAM_CACHE: dict[str, frozenset[str]] = {}


def _accepted(func: Callable[..., Any]) -> frozenset[str]:
    key = getattr(func, "__qualname__", repr(func))
    cached = _PARAM_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        params = frozenset(inspect.signature(func).parameters)
    except (TypeError, ValueError):
        params = frozenset()
    _PARAM_CACHE[key] = params
    return params


def _filter_kwargs(func: Callable[..., Any], payload: Mapping[str, Any]) -> dict[str, Any]:
    allowed = _accepted(func)
    if not allowed:
        return dict(payload)
    return {key: value for key, value in payload.items() if key in allowed}


GUILD_EDIT_PARAMS: frozenset[str] = _accepted(discord.Guild.edit)

NOTIFICATION_KEY = (
    "default_notifications" if "default_notifications" in GUILD_EDIT_PARAMS
    else "notifications" if "notifications" in GUILD_EDIT_PARAMS
    else None
)

SPANISH_LOCALE = next(
    (value for value in (
        getattr(discord.Locale, "spanish", None),
        getattr(discord.Locale, "spain", None),
        getattr(discord.Locale, "es_ES", None),
    ) if value is not None),
    None,
)

ENGLISH_LOCALE = next(
    (value for value in (
        getattr(discord.Locale, "american_english", None),
        getattr(discord.Locale, "british_english", None),
    ) if value is not None),
    None,
)


def _l10n(es: str, en: str) -> dict[Any, str]:
    """EN: Localization dict, skipping locales this build lacks.
    ES: Diccionario de localizacion, omitiendo idiomas que esta build no tiene."""
    out: dict[Any, str] = {}
    if SPANISH_LOCALE is not None:
        out[SPANISH_LOCALE] = es
    if ENGLISH_LOCALE is not None:
        out[ENGLISH_LOCALE] = en
    return out


HARMFUL_LINK_USABLE = enum_int(getattr(discord.AutoModRuleTriggerType, "harmful_link", None)) in (1, 3, 4, 5, 6, 7, 8)


def target_verification(verification: str, security: str) -> str:
    floor = SECURITY_FLOOR.get(security, "none")
    return max(verification, floor, key=VERIFICATION_ORDER.index)


# --- Estado en disco ---------------------------------------------------------


class Store:
    """EN: Atomic JSON, serialized writes, fsync, off-loop dump.
    ES: JSON atomico, escrituras serializadas, fsync y volcado fuera del loop."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = asyncio.Lock()
        self._data: dict[str, dict[str, Any]] = self._read()

    def _read(self) -> dict[str, dict[str, Any]]:
        if not self._path.exists():
            return {}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            backup = self._path.with_name(f"{self._path.name}.corrupt.{int(time.time())}")
            with contextlib.suppress(OSError):
                self._path.replace(backup)
            log.error("estado ilegible (%s), movido a %s", exc, backup.name)
            return {}
        return raw if isinstance(raw, dict) else {}

    def guild(self, guild_id: int) -> dict[str, Any]:
        return self._data.setdefault(str(guild_id), {})

    def get(self, guild_id: int, key: str, default: Any = None) -> Any:
        return self._data.get(str(guild_id), {}).get(key, default)

    async def set(self, guild_id: int, **pairs: Any) -> None:
        async with self._lock:
            self.guild(guild_id).update(pairs)
            await asyncio.to_thread(self._flush)

    def _flush(self) -> None:
        tmp = self._path.with_name(self._path.name + ".tmp")
        payload = json.dumps(self._data, indent=2, ensure_ascii=False)
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._path)


STORE = Store(STATE_PATH)

# --- Ritmo adaptativo / Adaptive pacing --------------------------------------
#
# EN: One lane per Discord route. Starts optimistic, halves on 429, recovers
#     after a streak of successes. This is what makes the build near-instant
#     when Discord allows it and safe when it does not.
# ES: Un carril por ruta de Discord. Arranca optimista, se frena a la mitad con
#     429 y se recupera tras una racha de exitos. Eso hace la construccion casi
#     instantanea cuando Discord lo permite y segura cuando no.


class AdaptivePacer:
    __slots__ = ("_min", "_max", "_interval", "_burst", "_tokens", "_last", "_lock", "_streak")

    def __init__(self, min_interval: float, max_interval: float, burst: int) -> None:
        self._min = min_interval
        self._max = max_interval
        self._interval = min_interval
        self._burst = float(burst)
        self._tokens = float(burst)
        self._last = time.monotonic()
        self._lock = asyncio.Lock()
        self._streak = 0

    @property
    def interval(self) -> float:
        return self._interval

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            self._tokens = min(self._burst, self._tokens + (now - self._last) / self._interval)
            self._last = now
            if self._tokens < 1.0:
                await asyncio.sleep((1.0 - self._tokens) * self._interval)
                self._tokens = 0.0
                self._last = time.monotonic()
            else:
                self._tokens -= 1.0

    def on_success(self) -> None:
        self._streak += 1
        if self._streak >= 12:
            self._streak = 0
            self._interval = max(self._min, self._interval * 0.75)

    def on_throttle(self, retry_after: float) -> None:
        self._streak = 0
        self._interval = min(self._max, max(self._interval * 2.0, retry_after / 2.0))
        self._tokens = 0.0


LANES: dict[str, AdaptivePacer] = {
    "channel": AdaptivePacer(0.05, 2.0, 10),
    "role": AdaptivePacer(0.06, 2.0, 8),
    "message": AdaptivePacer(0.08, 2.0, 6),
    "guild": AdaptivePacer(0.15, 3.0, 3),
    "general": AdaptivePacer(0.05, 2.0, 10),
}

WRITE_GATE = asyncio.Semaphore(GENERIC_WORKERS)


def lane_report() -> str:
    """EN: Current interval per lane, for the build report.
    ES: Intervalo actual por carril, para el informe de construccion."""
    return " | ".join(f"{name} {pacer.interval:.2f}s" for name, pacer in LANES.items())


async def api(
    factory: Callable[[], Awaitable[Any]],
    *,
    label: str = "api",
    lane: str = "general",
    retries: int = API_RETRIES,
    timeout: float = API_TIMEOUT,
) -> Any:
    """EN: One Discord call under adaptive pacing, retrying only what is retryable.
    ES: Una llamada a Discord bajo ritmo adaptativo, reintentando solo lo reintentable.

    Solo pasa por aqui lo idempotente: las creaciones van guardadas por busqueda
    de nombre en el llamador, ediciones y borrados lo son por naturaleza.
    """
    pacer = LANES.get(lane, LANES["general"])
    last: BaseException | None = None
    for attempt in range(1, retries + 1):
        await pacer.acquire()
        try:
            async with WRITE_GATE:
                async with asyncio.timeout(timeout):
                    result = await factory()
            pacer.on_success()
            return result
        except discord.HTTPException as exc:
            last = exc
            if exc.status == 429:
                wait = float(getattr(exc, "retry_after", 1.0))
                pacer.on_throttle(wait)
                wait += 0.2 + random.uniform(0, 0.3)
                log.warning("%s limitado, espera %.1fs (intervalo %.2f)", label, wait, pacer.interval)
                await asyncio.sleep(wait)
                continue
            if 500 <= exc.status < 600:
                await asyncio.sleep(min(2 ** attempt, 12.0) * (0.5 + random.random()))
                continue
            raise
        except (asyncio.TimeoutError, discord.ConnectionClosed, OSError) as exc:
            last = exc
            log.warning("%s fallo de transporte (%s), intento %d/%d", label, exc, attempt, retries)
            await asyncio.sleep(min(2 ** attempt, 12.0) * (0.5 + random.random()))
    raise RuntimeError(f"{label} agoto {retries} intentos") from last


async def guild_edit(guild: discord.Guild, **payload: Any) -> None:
    """EN: guild.edit dropping kwargs this version lacks, then retrying on TypeError.
    ES: guild.edit filtrando kwargs que esta version no tiene y reintentando ante TypeError."""
    filtered = _filter_kwargs(guild.edit, payload)
    if not filtered:
        return
    try:
        await api(lambda: guild.edit(**filtered), lane="guild")
    except TypeError as exc:
        match = re.search(r"unexpected keyword argument '(\w+)'", str(exc))
        if match is None:
            raise
        filtered.pop(match.group(1), None)
        log.warning("Guild.edit rechazo '%s' pese a la firma; reintento sin el", match.group(1))
        if filtered:
            await api(lambda: guild.edit(**filtered), lane="guild")


def friendly(exc: BaseException) -> str:
    """EN: Translate exceptions into something actionable. ES: Traduce a algo accionable."""
    if isinstance(exc, discord.Forbidden):
        return "permiso denegado: sube el rol del bot o concede Administrator"
    if isinstance(exc, discord.NotFound):
        return "el recurso ya no existe"
    if isinstance(exc, discord.HTTPException):
        return f"Discord respondio {exc.status}: {exc.text or exc}"
    if isinstance(exc, TypeError):
        return f"firma incompatible con discord.py {discord.__version__}: {exc}"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "la operacion excedio el tiempo limite"
    if isinstance(exc, BuildError):
        return str(exc)
    return f"{type(exc).__name__}: {exc}"


# --- Permisos ----------------------------------------------------------------


def perms(**kwargs: bool) -> int:
    return discord.Permissions(**kwargs).value


OWNER_PERMS = perms(administrator=True)

ADMIN_PERMS = perms(
    view_channel=True, manage_guild=True, manage_roles=True, manage_channels=True,
    manage_webhooks=True, manage_emojis_and_stickers=True, manage_threads=True,
    manage_nicknames=True, view_audit_log=True, manage_messages=True,
    kick_members=True, ban_members=True, moderate_members=True,
    send_messages=True, read_message_history=True, attach_files=True,
    embed_links=True, add_reactions=True, mention_everyone=True,
    create_public_threads=True, create_private_threads=True,
    send_messages_in_threads=True, use_external_emojis=True,
)

MOD_PERMS = perms(
    view_channel=True, view_audit_log=True, manage_messages=True, manage_threads=True,
    kick_members=True, moderate_members=True,
    send_messages=True, read_message_history=True, attach_files=True,
    embed_links=True, add_reactions=True, create_public_threads=True,
    send_messages_in_threads=True, use_external_emojis=True,
)

BOT_PERMS = perms(
    view_channel=True, send_messages=True, read_message_history=True,
    manage_messages=True, embed_links=True, attach_files=True, add_reactions=True,
)

MEMBER_PERMS = perms(
    view_channel=True, send_messages=True, read_message_history=True,
    attach_files=True, embed_links=True, add_reactions=True,
    create_public_threads=True, send_messages_in_threads=True,
    use_external_emojis=True, use_external_stickers=True,
    use_application_commands=True, change_nickname=True,
)

MUTED_PERMS = perms(view_channel=True, read_message_history=True, connect=True)
VOICE_PERMS = perms(connect=True, speak=True, stream=True, use_voice_activation=True)

# --- Especificaciones --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RoleSpec:
    key: str
    name: str
    color: int
    permissions: int
    hoist: bool = False
    mentionable: bool = False


@dataclass(frozen=True, slots=True)
class ChannelSpec:
    key: str
    name: str
    kind: str = "text"
    topic: str = ""
    readonly: bool = False
    nsfw: bool = False
    slowmode: int = 0
    user_limit: int = 0
    archive_minutes: int = 1440


@dataclass(frozen=True, slots=True)
class CategorySpec:
    key: str
    name: str
    access: str
    channels: tuple[ChannelSpec, ...] = ()


@dataclass(frozen=True, slots=True)
class DocSpec:
    key: str
    title: str
    fields: tuple[tuple[str, str], ...]
    channel_key: str


@dataclass(frozen=True, slots=True)
class AutomodSpec:
    name: str
    kind: str
    keywords: tuple[str, ...] = ()
    regex: tuple[str, ...] = ()
    mention_limit: int = 0
    action: str = "block"
    duration: int = 300


@dataclass(frozen=True, slots=True)
class Profile:
    key: str
    title: str
    summary: str
    roles: tuple[RoleSpec, ...]
    categories: tuple[CategorySpec, ...]
    docs: tuple[str, ...]
    automod: tuple[AutomodSpec, ...]
    defaults: Mapping[str, Any] = field(default_factory=dict)


def L(locale: str, en: str, es: str) -> str:
    if locale == "en":
        return en
    if locale == "es":
        return es
    return f"{en} / {es}"


# --- Overwrites --------------------------------------------------------------

ACCESS_PUBLIC = ("public_read", "public_chat", "announce")
ACCESS_MEMBER = ("member_read", "member_chat", "member_media")
ACCESS_STAFF = ("staff", "staff_read")
ACCESS_NSFW = ("nsfw_read", "nsfw_chat")
ACCESS_KNOWN = frozenset(ACCESS_PUBLIC + ACCESS_MEMBER + ACCESS_STAFF + ACCESS_NSFW + ("owner",))


class RoleIds:
    __slots__ = ("everyone", "owner", "admin", "mod", "member", "muted", "extras")

    def __init__(self, everyone: discord.Role) -> None:
        self.everyone = everyone
        self.owner: discord.Role | None = None
        self.admin: discord.Role | None = None
        self.mod: discord.Role | None = None
        self.member: discord.Role | None = None
        self.muted: discord.Role | None = None
        self.extras: list[discord.Role] = []


def _staff_pair(ow: dict, ids: RoleIds, readonly: bool) -> None:
    for role in (ids.owner, ids.admin, ids.mod):
        if role is None:
            continue
        ow[role] = discord.PermissionOverwrite(
            view_channel=True,
            send_messages=not readonly,
            read_message_history=True,
            manage_messages=True,
            manage_threads=True,
            attach_files=True,
            embed_links=True,
            add_reactions=True,
            create_public_threads=True,
            send_messages_in_threads=True,
        )


def _member_grant(ow: dict, role: discord.Role | None, readonly: bool) -> None:
    if role is None:
        return
    ow[role] = discord.PermissionOverwrite(
        view_channel=True,
        send_messages=not readonly,
        read_message_history=True,
        attach_files=not readonly,
        embed_links=True,
        add_reactions=True,
        create_public_threads=True,
        send_messages_in_threads=True,
    )


def build_overwrites(access: str, ids: RoleIds) -> dict:
    """EN: Translate an access mode into overwrites. ES: Traduce un modo de acceso a overwrites.

    @everyone se deniega primero para que la base del guild nunca se filtre.
    MUTED lleva denegacion de canal porque un allow de canal sobre MEMBER
    adelantaria a la denegacion del rol.

    Un modo desconocido (por ejemplo "snapshot" al restaurar) degrada a
    member_chat: restaurar nunca deja canales invisibles.
    """
    if access not in ACCESS_KNOWN:
        access = "member_chat"

    ow: dict[Any, discord.PermissionOverwrite] = {}
    readonly = access.endswith("_read") or access == "announce"
    open_chat = access in ("public_chat", "member_chat", "nsfw_chat", "member_media")

    if access in ACCESS_PUBLIC:
        ow[ids.everyone] = discord.PermissionOverwrite(
            view_channel=True,
            read_message_history=True,
            send_messages=access == "public_chat",
            add_reactions=True,
        )
    else:
        ow[ids.everyone] = discord.PermissionOverwrite(view_channel=False)

    if access in ("public_chat", "member_chat", "nsfw_chat", "member_media", "member_read", "nsfw_read"):
        _member_grant(ow, ids.member, readonly)
        for extra in ids.extras:
            _member_grant(ow, extra, readonly)
    if access in ACCESS_STAFF or access in ACCESS_NSFW:
        _staff_pair(ow, ids, readonly)
    if access == "owner" and ids.owner:
        ow[ids.owner] = discord.PermissionOverwrite(
            view_channel=True, send_messages=True, read_message_history=True,
            manage_messages=True, manage_channels=True, manage_threads=True,
            attach_files=True, embed_links=True, add_reactions=True,
        )

    if open_chat and ids.muted:
        ow[ids.muted] = discord.PermissionOverwrite(
            view_channel=True,
            send_messages=False,
            add_reactions=False,
            send_messages_in_threads=False,
            create_public_threads=False,
            speak=False,
            connect=True,
        )
    return ow


def same_overwrites(current: Mapping[Any, discord.PermissionOverwrite],
                    target: Mapping[Any, discord.PermissionOverwrite]) -> bool:
    """EN: True when both overwrite maps are equivalent, so the edit can be skipped.
    ES: True cuando ambos mapas de overwrites son equivalentes, para saltar el edit."""
    if set(current) != set(target):
        return False
    for key, want in target.items():
        if current[key].pair() != want.pair():
            return False
    return True


# --- Perfiles ----------------------------------------------------------------

C_OWNER = 0xB23A48
C_ADMIN = 0x8C5A2B
C_MOD = 0x6C7A89
C_MEMBER = 0x3F7A5E
C_EXTRA = 0xC9A227
C_MUTED = 0x2E2E2E
C_BOT = 0x4A6FA5


def _std_roles(extras: Sequence[tuple[str, str, int]] = ()) -> tuple[RoleSpec, ...]:
    base = [
        RoleSpec("owner", "OWNER", C_OWNER, OWNER_PERMS, hoist=True),
        RoleSpec("admin", "ADMIN", C_ADMIN, ADMIN_PERMS, hoist=True),
        RoleSpec("mod", "MOD", C_MOD, MOD_PERMS, hoist=True),
    ]
    for key, name, color in extras:
        base.append(RoleSpec(key, name, color, MEMBER_PERMS, hoist=True))
    base.extend(
        [
            RoleSpec("bot", "BOT", C_BOT, BOT_PERMS),
            RoleSpec("member", "MEMBER", C_MEMBER, MEMBER_PERMS),
            RoleSpec("muted", "MUTED", C_MUTED, MUTED_PERMS),
        ]
    )
    return tuple(base)


def _cat(key: str, name: str, access: str, *channels: ChannelSpec) -> CategorySpec:
    return CategorySpec(key, name, access, tuple(channels))


def _txt(key: str, name: str, topic: str, *, readonly: bool = False, nsfw: bool = False, slowmode: int = 0) -> ChannelSpec:
    return ChannelSpec(key, name, "text", topic, readonly=readonly, nsfw=nsfw, slowmode=slowmode)


def _news(key: str, name: str, topic: str, *, nsfw: bool = False) -> ChannelSpec:
    return ChannelSpec(key, name, "news", topic, readonly=True, nsfw=nsfw)


def _voice(key: str, name: str, limit: int = 0) -> ChannelSpec:
    return ChannelSpec(key, name, "voice", user_limit=limit)


def _stage(key: str, name: str, topic: str) -> ChannelSpec:
    return ChannelSpec(key, name, "stage", topic)


def _forum(key: str, name: str, topic: str, archive: int = 1440) -> ChannelSpec:
    return ChannelSpec(key, name, "forum", topic, archive_minutes=archive)


def _inicio(loc: str, *, age: bool = False) -> CategorySpec:
    """EN: Native gate: rules and start. Discord does the screening, not a bot.
    ES: Puerta nativa: reglas y arranque. Discord hace el screening, no un bot."""
    channels = [
        _txt("reglas", "reglas", L(loc, "Reglas, licencia y aviso legal. Se aceptan al entrar.",
                                   "Rules, licence and legal notice. Accepted on entry."), readonly=True),
        _txt("empieza", "empieza-aqui", L(loc, "Orden de pasos y donde va cada cosa.",
                                          "Order of steps and where things go."), readonly=True),
    ]
    if age:
        channels.append(_txt("edad", "edad", L(loc, "Politica de edad y contenido adulto.",
                                               "Age policy and adult content."), readonly=True))
    channels.append(_txt("aviso", "aviso-legal", L(loc, "Aviso legal, jurisdiccion y contacto.",
                                                   "Legal notice, venue and contact."), readonly=True))
    return _cat("inicio", "INICIO", "public_read", *channels)


def _staff_cat(loc: str) -> CategorySpec:
    return _cat("staff", "STAFF", "staff",
                _txt("staff", "staff", L(loc, "Coordinacion de staff.", "Staff coordination.")),
                _txt("logs", "logs", L(loc, "Registro de seguridad y moderacion.", "Security and moderation log."), readonly=True))


def _automod_std() -> tuple[AutomodSpec, ...]:
    return (
        AutomodSpec("mention-burst", "mention", mention_limit=5, action="timeout"),
        AutomodSpec("phishing", "keyword", keywords=PHISHING_KEYWORDS, regex=PHISHING_REGEX, action="block"),
        AutomodSpec("spam", "spam", action="block"),
        AutomodSpec("harmful-links", "harmful_link", action="block"),
    )


def _automod_light() -> tuple[AutomodSpec, ...]:
    return (
        AutomodSpec("mention-burst", "mention", mention_limit=5, action="timeout"),
        AutomodSpec("spam", "spam", action="block"),
        AutomodSpec("harmful-links", "harmful_link", action="block"),
    )


DOCS_BASE = ("reglas", "empieza", "aviso", "privacidad", "licencia")
DOCS_PUB = DOCS_BASE + ("dmca", "fuentes", "ia")
DOCS_ADULT = DOCS_PUB + ("edad",)


def _p_minimal(loc: str, _name: str) -> Profile:
    return Profile(
        key="minimal", title="Minimal",
        summary="Cuatro canales, cero sobrecarga. Base endurecida.",
        roles=_std_roles(),
        categories=(
            _inicio(loc),
            _cat("general", "GENERAL", "member_chat",
                 _txt("general", "general", L(loc, "Discusion general.", "General discussion."), slowmode=3)),
            _staff_cat(loc),
        ),
        docs=DOCS_BASE,
        automod=_automod_std(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "locked",
                  "afk": True, "community": True},
    )


def _p_community(loc: str, _name: str) -> Profile:
    return Profile(
        key="community", title="Community",
        summary="Comunidad abierta con screening nativo, division tematica y slowmode.",
        roles=_std_roles((("regular", "REGULAR", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("lobby", "LOBBY", "member_chat",
                 _news("anuncios", "anuncios", L(loc, "Anuncios oficiales.", "Official announcements.")),
                 _txt("general", "general", L(loc, "Discusion general.", "General discussion."), slowmode=5),
                 _txt("presentaciones", "presentaciones", L(loc, "Presentate.", "Introduce yourself.")),
                 _txt("offtopic", "off-topic", L(loc, "Cualquier cosa no relacionada.", "Anything unrelated."), slowmode=10)),
            _cat("media", "MEDIA", "member_media",
                 _txt("galeria", "galeria", L(loc, "Imagenes y clips.", "Images and clips.")),
                 _txt("enlaces", "enlaces", L(loc, "Enlaces utiles.", "Links worth sharing."))),
            _cat("voz", "VOZ", "member_chat",
                 _voice("sala", "Sala"),
                 _voice("focus", "Focus", limit=8),
                 _stage("eventos", "Eventos", L(loc, "Eventos en directo.", "Live events."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_std(),
        defaults={"verification": "high", "security": "hardened", "privacy": "public",
                  "onboarding": True, "community": True, "afk": True},
    )


def _p_content_hub(loc: str, _name: str) -> Profile:
    return Profile(
        key="content_hub", title="Content hub",
        summary="Publicacion primero: drops, galeria, clips, creditos.",
        roles=_std_roles((("subscriber", "SUBSCRIBER", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("feed", "FEED", "member_read",
                 _news("drops", "drops", L(loc, "Nuevas publicaciones. Solo el owner publica.",
                                           "New releases. Owner posts only.")),
                 _txt("anuncios", "anuncios", L(loc, "Avisos.", "Announcements."), readonly=True)),
            _cat("hub", "HUB", "member_read",
                 _txt("sobre", "sobre", L(loc, "Que es esto y donde mas encontrarlo.",
                                          "What this is and where else to find it."), readonly=True),
                 _txt("creditos", "creditos", L(loc, "Fuentes, herramientas y atribucion.",
                                                "Sources, tools and attribution."), readonly=True),
                 _txt("ia", "contenido-ia", L(loc, "Etiquetado y procedencia de IA.",
                                              "AI labelling and provenance."), readonly=True)),
            _cat("library", "BIBLIOTECA", "member_read",
                 _txt("galeria", "galeria", L(loc, "Imagenes y sets.", "Stills and sets."), readonly=True),
                 _txt("clips", "clips", L(loc, "Video y movimiento.", "Video and motion work."), readonly=True),
                 _txt("archivo", "archivo", L(loc, "Publicaciones antiguas.", "Older releases."), readonly=True)),
            _cat("talk", "CHARLA", "member_chat",
                 _txt("general", "general", L(loc, "Discusion sobre el trabajo.", "Discussion of the work."), slowmode=5),
                 _txt("peticiones", "peticiones", L(loc, "Peticiones y sugerencias.", "Requests and suggestions."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_std(),
        defaults={"verification": "high", "security": "hardened", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_adult(loc: str, _name: str) -> Profile:
    return Profile(
        key="adult", title="Adult publication",
        summary="NSFW con gate nativo, lobby SFW, politica de fuentes y DMCA.",
        roles=_std_roles((("adult", "ADULT VERIFIED", C_EXTRA),)),
        categories=(
            _inicio(loc, age=True),
            _cat("feed", "FEED", "member_read",
                 _news("drops", "drops", L(loc, "Nuevas publicaciones. Solo el owner publica.",
                                           "New releases. Owner posts only."), nsfw=True),
                 _txt("anuncios", "anuncios", L(loc, "Avisos.", "Announcements."), readonly=True)),
            _cat("sfw", "LOBBY SFW", "member_read",
                 _txt("sobre", "sobre", L(loc, "Alcance, fuentes y licencias.",
                                          "Scope, sourcing and licensing."), readonly=True),
                 _txt("creditos", "creditos", L(loc, "Atribucion y herramientas.",
                                                "Attribution and tools."), readonly=True)),
            _cat("nsfw_lib", "BIBLIOTECA NSFW", "nsfw_read",
                 _txt("galeria", "galeria", L(loc, "Imagenes y sets.", "Stills and sets."), readonly=True, nsfw=True),
                 _txt("clips", "clips", L(loc, "Video y movimiento.", "Video and motion."), readonly=True, nsfw=True),
                 _txt("archivo", "archivo", L(loc, "Publicaciones antiguas.", "Older releases."), readonly=True, nsfw=True),
                 _txt("fuentes", "fuentes", L(loc, "Fuentes y autorias de lo publicado.",
                                              "Sources and authorship for what is posted."), readonly=True)),
            _cat("talk", "CHARLA", "member_chat",
                 _txt("general", "general", L(loc, "Discusion general.", "General discussion."), slowmode=5),
                 _txt("nsfw-chat", "nsfw-chat", L(loc, "Discusion NSFW, enlaces permitidos.",
                                                  "NSFW discussion, links allowed."), nsfw=True, slowmode=5)),
            _staff_cat(loc),
        ),
        docs=DOCS_ADULT,
        automod=_automod_std(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_tools(loc: str, _name: str) -> Profile:
    return Profile(
        key="tools", title="Tool distribution",
        summary="Releases, changelog, docs y reportes de bugs triados.",
        roles=_std_roles((("tester", "TESTER", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("release", "RELEASE", "member_read",
                 _news("releases", "releases", L(loc, "Builds firmados. Solo el owner publica.",
                                                 "Signed builds. Owner posts only.")),
                 _txt("changelog", "changelog", L(loc, "Historial de versiones.", "Version history."), readonly=True),
                 _txt("docs", "docs", L(loc, "Uso y configuracion.", "Usage and configuration."), readonly=True)),
            _cat("support", "SOPORTE", "member_chat",
                 _forum("soporte", "soporte", L(loc, "Una duda por hilo.", "One question per thread.")),
                 _forum("bugs", "bugs", L(loc, "Un error reproducible por hilo.", "One reproducible bug per thread.")),
                 _txt("peticiones", "peticiones", L(loc, "Solicitudes de funciones.", "Feature requests."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_std(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_private_ops(loc: str, _name: str) -> Profile:
    return Profile(
        key="private_ops", title="Private ops",
        summary="Equipo pequeno de confianza. Todo cerrado.",
        roles=_std_roles(),
        categories=(
            _cat("inicio", "INICIO", "public_read",
                 _txt("reglas", "reglas", L(loc, "Reglas.", "Rules."), readonly=True)),
            _cat("ops", "OPS", "staff",
                 _txt("ops", "ops", L(loc, "Operaciones activas.", "Active operations.")),
                 _txt("comms", "comms", L(loc, "Coordinacion.", "Coordination.")),
                 _txt("archivo", "archivo", L(loc, "Elementos cerrados.", "Closed items."), readonly=True)),
            _cat("voz", "VOZ", "staff", _voice("sala", "Sala")),
            _cat("logs", "LOGS", "owner",
                 _txt("logs", "logs", L(loc, "Registro de seguridad y moderacion.",
                                        "Security and moderation log."), readonly=True)),
        ),
        docs=("reglas", "privacidad"),
        automod=_automod_light(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "locked", "afk": True},
    )


def _p_bunker(loc: str, _name: str) -> Profile:
    return Profile(
        key="bunker", title="Bunker",
        summary="Privacidad maxima: deny-all, sin canales publicos, logs solo owner.",
        roles=_std_roles(),
        categories=(
            _cat("vault", "VAULT", "staff",
                 _txt("ops", "ops", L(loc, "Operaciones.", "Operations.")),
                 _txt("comms", "comms", L(loc, "Comunicaciones seguras.", "Secure communications.")),
                 _txt("archivo", "archivo", L(loc, "Archivo.", "Archive."), readonly=True)),
            _cat("audit", "AUDIT", "owner",
                 _txt("audit", "audit", L(loc, "Rastro de auditoria.", "Audit trail."), readonly=True)),
        ),
        docs=("reglas", "privacidad", "aviso"),
        automod=_automod_light(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "locked", "afk": False},
    )


def _p_study(loc: str, _name: str) -> Profile:
    return Profile(
        key="study", title="Study archive",
        summary="Biblioteca por materias con foro de entrada y salas de lectura.",
        roles=_std_roles((("contributor", "CONTRIBUTOR", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("library", "BIBLIOTECA", "member_read",
                 _txt("mates", "matematicas", L(loc, "Matematicas.", "Mathematics."), readonly=True),
                 _txt("ciencias", "ciencias", L(loc, "Ciencias.", "Sciences."), readonly=True),
                 _txt("idiomas", "idiomas", L(loc, "Idiomas.", "Languages."), readonly=True),
                 _txt("examenes", "examenes", L(loc, "Examenes anteriores.", "Past papers."), readonly=True)),
            _cat("intake", "ENTRADA", "member_chat",
                 _forum("envios", "envios", L(loc, "Un recurso por hilo.", "One resource per thread."), 10080),
                 _txt("peticiones", "peticiones", L(loc, "Pide material.", "Request material."))),
            _cat("voz", "VOZ", "member_chat", _voice("estudio", "Estudio", limit=10)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "high", "security": "hardened", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_dev(loc: str, _name: str) -> Profile:
    return Profile(
        key="dev", title="Dev project",
        summary="Issues, cola de revision, staging y ledger de releases.",
        roles=_std_roles((("contributor", "CONTRIBUTOR", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("project", "PROYECTO", "member_read",
                 _txt("readme", "readme", L(loc, "Alcance y stack.", "Scope and stack."), readonly=True),
                 _news("releases", "releases", L(loc, "Ledger de releases. Solo el owner publica.",
                                                 "Release ledger. Owner posts only."))),
            _cat("work", "TRABAJO", "member_chat",
                 _forum("issues", "issues", L(loc, "Un problema por hilo.", "One issue per thread.")),
                 _forum("pulls", "pull-requests", L(loc, "Una revision por hilo.", "One review per thread.")),
                 _txt("staging", "staging", L(loc, "Notas de staging.", "Staging notes."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "high", "security": "hardened", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_marketplace(loc: str, _name: str) -> Profile:
    return Profile(
        key="marketplace", title="Marketplace",
        summary="Catalogo, mesa de pedidos, vouches y terminos comerciales.",
        roles=_std_roles((("client", "CLIENT", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("shop", "TIENDA", "member_read",
                 _news("catalogo", "catalogo", L(loc, "Listados y precios. Solo el owner publica.",
                                                 "Listings and prices. Owner posts only.")),
                 _txt("terminos", "terminos", L(loc, "Entrega, revisiones, reembolsos.",
                                                "Delivery, revisions, refunds."), readonly=True),
                 _txt("vouches", "vouches", L(loc, "Pruebas de pedidos completados.",
                                              "Completed order proof."), readonly=True)),
            _cat("desk", "MESA", "member_chat",
                 _forum("pedidos", "pedidos", L(loc, "Un pedido por hilo.", "One order per thread."), 4320),
                 _txt("preguntas", "preguntas", L(loc, "Preguntas previas.", "Pre-sale questions.")),
                 _txt("postventa", "postventa", L(loc, "Soporte tras la entrega.", "Support after delivery."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_std(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_gaming(loc: str, _name: str) -> Profile:
    return Profile(
        key="gaming", title="Gaming squad",
        summary="LFG, scrims, revision de VODs y salas de voz.",
        roles=_std_roles((("squad", "SQUAD", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("hub", "HUB", "member_chat",
                 _txt("general", "general", L(loc, "Chat general.", "General chat."), slowmode=5),
                 _txt("clips", "clips", L(loc, "Clips y momentos.", "Clips and highlights.")),
                 _forum("lfg", "lfg", L(loc, "Un grupo por hilo.", "One party per thread."), 180)),
            _cat("comp", "COMP", "member_read",
                 _txt("scrims", "scrims", L(loc, "Scrims programados.", "Scheduled scrims."), readonly=True),
                 _txt("vods", "vods", L(loc, "Material de revision.", "Review material."), readonly=True)),
            _cat("voz", "VOZ", "member_chat",
                 _voice("lobby", "Lobby"),
                 _voice("team-a", "Team A", limit=5),
                 _voice("team-b", "Team B", limit=5)),
            _staff_cat(loc),
        ),
        docs=DOCS_BASE,
        automod=_automod_light(),
        defaults={"verification": "medium", "security": "standard", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_anime(loc: str, _name: str) -> Profile:
    return Profile(
        key="anime", title="Anime and manga",
        summary="Temporada, catalogo por genero, club y salas de watch.",
        roles=_std_roles((("otaku", "OTAKU", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("season", "TEMPORADA", "member_read",
                 _news("emisiones", "emisiones", L(loc, "Emisiones de la temporada. Solo el owner publica.",
                                                   "Season airings. Owner posts only.")),
                 _txt("calendario", "calendario", L(loc, "Calendario semanal.", "Weekly schedule."), readonly=True)),
            _cat("catalogue", "CATALOGO", "member_read",
                 _txt("recomendaciones", "recomendaciones", L(loc, "Recomendaciones con resena corta.",
                                                             "Recommendations with a short review."), readonly=True),
                 _txt("manga", "manga", L(loc, "Manga y novelas.", "Manga and novels."), readonly=True),
                 _txt("fuentes", "fuentes", L(loc, "Donde verlo legalmente.", "Where to watch it legally."), readonly=True)),
            _cat("club", "CLUB", "member_chat",
                 _txt("general", "general", L(loc, "Charlar sin spoilers.", "Chat without spoilers."), slowmode=5),
                 _forum("episodio", "episodio", L(loc, "Un hilo por episodio. Spoilers permitidos.",
                                                  "One thread per episode. Spoilers allowed."), 10080),
                 _txt("spoilers", "spoilers", L(loc, "Spoilers sueltos.", "Loose spoilers."))),
            _cat("watch", "WATCH", "member_chat",
                 _voice("watch-a", "Watch A", limit=10),
                 _voice("watch-b", "Watch B", limit=10)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "medium", "security": "standard", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_music(loc: str, _name: str) -> Profile:
    return Profile(
        key="music", title="Music",
        summary="Lanzamientos, produccion, feedback y escenario.",
        roles=_std_roles((("artist", "ARTIST", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("releases", "RELEASES", "member_read",
                 _news("drops", "drops", L(loc, "Lanzamientos. Solo el owner publica.", "Drops. Owner posts only.")),
                 _txt("playlists", "playlists", L(loc, "Playlists curadas.", "Curated playlists."), readonly=True)),
            _cat("production", "PRODUCCION", "member_chat",
                 _forum("feedback", "feedback", L(loc, "Una pista por hilo.", "One track per thread."), 10080),
                 _txt("samples", "samples", L(loc, "Packs y samples.", "Packs and samples.")),
                 _txt("equipo", "equipo", L(loc, "Equipo y tecnica.", "Gear and technique."))),
            _cat("stage", "ESCENARIO", "member_chat",
                 _stage("directo", "Directo", L(loc, "Directos y escucha conjunta.", "Live sets and listening.")),
                 _voice("estudio", "Estudio", limit=6)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "high", "security": "hardened", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_crypto(loc: str, _name: str) -> Profile:
    return Profile(
        key="crypto", title="Crypto and trading",
        summary="Anuncios, analisis, scam-log y sala de mercado.",
        roles=_std_roles((("holder", "HOLDER", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("desk", "MESA", "member_read",
                 _news("anuncios", "anuncios", L(loc, "Anuncios y listados.", "Announcements and listings.")),
                 _txt("analisis", "analisis", L(loc, "Analisis publicados.", "Published research."), readonly=True),
                 _txt("estafas", "scam-log", L(loc, "Registro de estafas vistas.", "Log of observed scams."), readonly=True)),
            _cat("market", "MERCADO", "member_chat",
                 _txt("general", "general", L(loc, "Discusion de mercado.", "Market discussion."), slowmode=5),
                 _forum("tesis", "tesis", L(loc, "Una tesis por hilo.", "One thesis per thread."), 10080),
                 _txt("alertas", "alertas", L(loc, "Alertas rapidas.", "Fast alerts."))),
            _cat("voz", "VOZ", "member_chat", _voice("parquet", "Parquet", limit=15)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_std(),
        defaults={"verification": "highest", "security": "maximum", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_support(loc: str, _name: str) -> Profile:
    return Profile(
        key="support", title="Support desk",
        summary="Tickets por foro, base de conocimiento y estado de servicio.",
        roles=_std_roles((("customer", "CUSTOMER", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("kb", "CONOCIMIENTO", "member_read",
                 _txt("estado", "estado", L(loc, "Estado del servicio.", "Service status."), readonly=True),
                 _txt("guias", "guias", L(loc, "Guias de uso.", "Usage guides."), readonly=True),
                 _txt("faq", "faq", L(loc, "Preguntas frecuentes.", "Frequently asked questions."), readonly=True)),
            _cat("desk", "MESA", "member_chat",
                 _forum("tickets", "tickets", L(loc, "Un ticket por hilo. Adjunta capturas.",
                                                "One ticket per thread. Attach screenshots."), 4320),
                 _txt("espera", "espera", L(loc, "Espera y charla.", "Waiting and chatter."))),
            _staff_cat(loc),
        ),
        docs=DOCS_BASE,
        automod=_automod_std(),
        defaults={"verification": "high", "security": "hardened", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_podcast(loc: str, _name: str) -> Profile:
    return Profile(
        key="podcast", title="Podcast",
        summary="Episodios, transcripciones, invitados y sala de grabacion.",
        roles=_std_roles((("listener", "LISTENER", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("episodes", "EPISODIOS", "member_read",
                 _news("episodios", "episodios", L(loc, "Episodios publicados.", "Published episodes.")),
                 _txt("transcripciones", "transcripciones", L(loc, "Transcripciones y notas.", "Transcripts and notes."), readonly=True),
                 _txt("invitados", "invitados", L(loc, "Invitados y bios.", "Guests and bios."), readonly=True)),
            _cat("talk", "CHARLA", "member_chat",
                 _txt("general", "general", L(loc, "Discusion de episodios.", "Episode discussion."), slowmode=5),
                 _forum("temas", "temas", L(loc, "Propone un tema por hilo.", "Pitch a topic per thread."), 10080)),
            _cat("studio", "ESTUDIO", "staff",
                 _voice("grabacion", "Grabacion", limit=4),
                 _txt("guion", "guion", L(loc, "Guion y orden del dia.", "Script and run of show."))),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "high", "security": "hardened", "privacy": "private",
                  "afk": True, "community": True},
    )


def _p_fotografia(loc: str, _name: str) -> Profile:
    return Profile(
        key="fotografia", title="Fotografia",
        summary="Portafolio por series, sesiones, critica y agenda.",
        roles=_std_roles((("model", "MODEL", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("portfolio", "PORTAFOLIO", "member_read",
                 _news("series", "series", L(loc, "Series nuevas. Solo el owner publica.",
                                             "New series. Owner posts only.")),
                 _txt("detras", "detras", L(loc, "Detras de camara y ajustes.", "Behind the scenes and settings."), readonly=True)),
            _cat("oficio", "OFICIO", "member_read",
                 _txt("equipo", "equipo", L(loc, "Material y opticas.", "Gear and glass."), readonly=True),
                 _txt("referencias", "referencias", L(loc, "Referentes y creditos.", "References and credits."), readonly=True)),
            _cat("critica", "CRITICA", "member_chat",
                 _forum("criticas", "criticas", L(loc, "Una foto por hilo, critica honesta.",
                                                  "One photo per thread, honest critique."), 10080),
                 _txt("general", "general", L(loc, "Charla general.", "General chat."), slowmode=5)),
            _cat("agenda", "AGENDA", "member_chat",
                 _forum("sesiones", "sesiones", L(loc, "Solicita una sesion por hilo.",
                                                  "Request a shoot per thread."), 4320)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "high", "security": "hardened", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_libros(loc: str, _name: str) -> Profile:
    return Profile(
        key="libros", title="Club de lectura",
        summary="Estanteria por genero, resenas, debates y lecturas conjuntas.",
        roles=_std_roles((("lector", "LECTOR", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("estanteria", "ESTANTERIA", "member_read",
                 _txt("recomendaciones", "recomendaciones", L(loc, "Recomendaciones con motivo.",
                                                             "Recommendations with a reason."), readonly=True),
                 _txt("fuentes", "fuentes", L(loc, "Editoriales y donde comprarlo.",
                                              "Publishers and where to buy."), readonly=True)),
            _cat("club", "CLUB", "member_chat",
                 _txt("general", "general", L(loc, "Charla sin spoilers.", "Chat without spoilers."), slowmode=5),
                 _forum("resenas", "resenas", L(loc, "Un libro por hilo. Spoilers marcados.",
                                                "One book per thread. Spoilers marked."), 10080),
                 _txt("debate", "debate", L(loc, "Debate y contrapunto.", "Debate and counterpoint."))),
            _cat("voz", "VOZ", "member_chat", _voice("lectura", "Lectura conjunta", limit=12)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "medium", "security": "standard", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_fitness(loc: str, _name: str) -> Profile:
    return Profile(
        key="fitness", title="Fitness",
        summary="Rutinas, progreso, nutricion y salas de entreno.",
        roles=_std_roles((("atleta", "ATLETA", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("programa", "PROGRAMA", "member_read",
                 _txt("rutinas", "rutinas", L(loc, "Rutinas publicadas.", "Published routines."), readonly=True),
                 _txt("nutricion", "nutricion", L(loc, "Guias y calculos.", "Guides and calculations."), readonly=True)),
            _cat("progreso", "PROGRESO", "member_chat",
                 _txt("general", "general", L(loc, "Charla general.", "General chat."), slowmode=5),
                 _forum("diarios", "diarios", L(loc, "Un diario por persona.", "One log per person."), 10080),
                 _txt("dudas", "dudas", L(loc, "Dudas de tecnica.", "Form questions."))),
            _cat("voz", "VOZ", "member_chat",
                 _voice("entreno", "Entreno", limit=10),
                 _voice("estiramientos", "Estiramientos", limit=10)),
            _staff_cat(loc),
        ),
        docs=DOCS_BASE,
        automod=_automod_light(),
        defaults={"verification": "medium", "security": "standard", "privacy": "public",
                  "afk": True, "community": True},
    )


def _p_rol(loc: str, _name: str) -> Profile:
    return Profile(
        key="rol", title="Rol por texto",
        summary="Ambientacion, fichas, mesa de director y partidas.",
        roles=_std_roles((("jugador", "JUGADOR", C_EXTRA),)),
        categories=(
            _inicio(loc),
            _cat("mundo", "MUNDO", "member_read",
                 _txt("ambientacion", "ambientacion", L(loc, "Ambientacion y lore.", "Setting and lore."), readonly=True),
                 _txt("reglas", "reglas-mesa", L(loc, "Sistema y reglas de mesa.", "System and table rules."), readonly=True)),
            _cat("mesa", "MESA", "member_chat",
                 _txt("general", "general", L(loc, "Charla fuera de personaje.", "Out of character chat."), slowmode=5),
                 _forum("fichas", "fichas", L(loc, "Una ficha por hilo.", "One sheet per thread."), 10080),
                 _forum("partidas", "partidas", L(loc, "Una partida por hilo.", "One game per thread."), 10080)),
            _cat("voz", "VOZ", "member_chat", _voice("mesa-voz", "Mesa", limit=8)),
            _staff_cat(loc),
        ),
        docs=DOCS_PUB,
        automod=_automod_light(),
        defaults={"verification": "medium", "security": "standard", "privacy": "public",
                  "afk": True, "community": True},
    )


PROFILE_BUILDERS: dict[str, Callable[[str, str], Profile]] = {
    "minimal": _p_minimal,
    "community": _p_community,
    "content_hub": _p_content_hub,
    "adult": _p_adult,
    "tools": _p_tools,
    "private_ops": _p_private_ops,
    "bunker": _p_bunker,
    "study": _p_study,
    "dev": _p_dev,
    "marketplace": _p_marketplace,
    "gaming": _p_gaming,
    "anime": _p_anime,
    "music": _p_music,
    "crypto": _p_crypto,
    "support": _p_support,
    "podcast": _p_podcast,
    "fotografia": _p_fotografia,
    "libros": _p_libros,
    "fitness": _p_fitness,
    "rol": _p_rol,
}

# EN: Panel shortcuts: the three profiles that cover 90 % of cases.
# ES: Atajos del panel: los tres perfiles que cubren el 90 % de los casos.
QUICK_PROFILES = ("community", "content_hub", "minimal")


def profile_title(key: str) -> str:
    return PROFILE_BUILDERS[key]("en", "x").title


def profile_summary(key: str) -> str:
    return PROFILE_BUILDERS[key]("en", "x").summary


def profile_defaults(key: str) -> Mapping[str, Any]:
    return PROFILE_BUILDERS[key]("both", "x").defaults


# --- Manifiesto --------------------------------------------------------------


class BuildError(RuntimeError):
    """EN: Fatal, user-visible failure. ES: Fallo fatal visible al usuario."""


class StageFailure(BuildError):
    """EN: Stage failure carrying the step trail. ES: Fallo de etapa con el rastro."""

    def __init__(self, message: str, steps: Sequence[str], rolled_back: bool) -> None:
        super().__init__(message)
        self.steps = list(steps)
        self.rolled_back = rolled_back


@dataclass(frozen=True, slots=True)
class Manifest:
    profile: str
    server_name: str
    description: str = ""
    locale: str = DEFAULT_LOCALE
    security: str = "maximum"
    privacy: str = "locked"
    verification: str = "highest"
    slowmode_scale: float = 1.0
    wipe: bool = False
    automod: bool = True
    docs: bool = True
    onboarding: bool = False
    community: bool = False
    afk: bool = True
    icon: bytes | None = None
    banner: bytes | None = None
    custom_roles: tuple[RoleSpec, ...] = ()
    custom_categories: tuple[CategorySpec, ...] = ()

    def validate(self) -> None:
        if self.profile not in PROFILE_BUILDERS and not self.custom_categories:
            raise BuildError(f"perfil desconocido '{self.profile}'")
        if not 2 <= len(self.server_name.strip()) <= LIMIT_NAME:
            raise BuildError("el nombre debe tener 2-100 caracteres")
        if len(self.description) > LIMIT_DESCRIPTION:
            raise BuildError("descripcion demasiado larga")
        if self.locale not in LOCALES:
            raise BuildError(f"locale debe ser uno de {LOCALES}")
        if self.security not in SECURITY_LEVELS:
            raise BuildError(f"security debe ser uno de {SECURITY_LEVELS}")
        if self.privacy not in PRIVACY_LEVELS:
            raise BuildError(f"privacy debe ser uno de {PRIVACY_LEVELS}")
        if self.verification not in VERIFICATION_LEVELS:
            raise BuildError(f"verification debe ser uno de {tuple(VERIFICATION_LEVELS)}")
        if not 0.25 <= self.slowmode_scale <= 4.0:
            raise BuildError("escala de slowmode debe ser 0.25-4.0")
        if self.icon is not None and len(self.icon) > ICON_MAX_BYTES:
            raise BuildError("el icono supera 8 MB")
        if self.banner is not None and len(self.banner) > ICON_MAX_BYTES:
            raise BuildError("el banner supera 8 MB")

        roles, categories = self.resolve()
        if len(roles) > LIMIT_ROLES - 1:
            raise BuildError(f"{len(roles)} roles supera el limite de {LIMIT_ROLES}")
        if len(categories) > LIMIT_CATEGORIES:
            raise BuildError(f"{len(categories)} categorias supera el limite de {LIMIT_CATEGORIES}")
        total = sum(1 + len(c.channels) for c in categories)
        if total > LIMIT_CHANNELS - 10:
            raise BuildError(f"{total} canales supera el limite de {LIMIT_CHANNELS}")

        names = [c.name for c in categories]
        if len(names) != len(set(names)):
            raise BuildError("nombres de categoria duplicados")
        keys = [c.key for c in categories]
        if len(keys) != len(set(keys)):
            raise BuildError("claves de categoria duplicadas")

    def resolve(self) -> tuple[tuple[RoleSpec, ...], tuple[CategorySpec, ...]]:
        if self.custom_categories:
            return self.custom_roles, self.custom_categories
        profile = PROFILE_BUILDERS[self.profile](self.locale, self.server_name)
        return profile.roles, profile.categories

    def profile_obj(self) -> Profile:
        if self.profile not in PROFILE_BUILDERS:
            raise BuildError("manifiesto personalizado sin definicion de perfil")
        return PROFILE_BUILDERS[self.profile](self.locale, self.server_name)

    def scaled(self, seconds: int) -> int:
        return min(LIMIT_SLOWMODE, int(seconds * self.slowmode_scale))

    @property
    def verification_target(self) -> str:
        return target_verification(self.verification, self.security)


def manifest_to_json(manifest: Manifest) -> dict[str, Any]:
    """EN: Serialize the manifest to move it between servers.
    ES: Serializa el manifiesto para moverlo entre servidores."""
    roles, categories = manifest.resolve()
    return {
        "builder": BUILDER_VERSION,
        "author": BUILDER_AUTHOR,
        "repo": BUILDER_REPO,
        "profile": manifest.profile,
        "server_name": manifest.server_name,
        "description": manifest.description,
        "locale": manifest.locale,
        "security": manifest.security,
        "privacy": manifest.privacy,
        "verification": manifest.verification,
        "slowmode_scale": manifest.slowmode_scale,
        "automod": manifest.automod,
        "docs": manifest.docs,
        "onboarding": manifest.onboarding,
        "community": manifest.community,
        "afk": manifest.afk,
        "icon": base64.b64encode(manifest.icon).decode() if manifest.icon else None,
        "banner": base64.b64encode(manifest.banner).decode() if manifest.banner else None,
        "roles": [
            {
                "key": r.key, "name": r.name, "color": r.color,
                "permissions": r.permissions, "hoist": r.hoist, "mentionable": r.mentionable,
            }
            for r in roles
        ],
        "categories": [
            {
                "key": c.key, "name": c.name, "access": c.access,
                "channels": [
                    {
                        "key": ch.key, "name": ch.name, "kind": ch.kind, "topic": ch.topic,
                        "readonly": ch.readonly, "nsfw": ch.nsfw, "slowmode": ch.slowmode,
                        "user_limit": ch.user_limit, "archive_minutes": ch.archive_minutes,
                    }
                    for ch in c.channels
                ],
            }
            for c in categories
        ],
    }


def manifest_from_json(payload: Mapping[str, Any], *, wipe: bool = True) -> Manifest:
    """EN: Rebuild an exported manifest. ES: Reconstruye un manifiesto exportado."""
    roles = tuple(
        RoleSpec(
            str(r.get("key", f"r{i}")), str(r["name"]), int(r.get("color", 0)),
            int(r.get("permissions", 0)), bool(r.get("hoist", False)), bool(r.get("mentionable", False)),
        )
        for i, r in enumerate(payload.get("roles", []))
    )
    categories = tuple(
        CategorySpec(
            str(c.get("key", f"c{i}")), str(c["name"]), str(c.get("access", "member_read")),
            tuple(
                ChannelSpec(
                    str(ch.get("key", f"h{j}")), str(ch["name"]), str(ch.get("kind", "text")),
                    str(ch.get("topic", "")), bool(ch.get("readonly", False)), bool(ch.get("nsfw", False)),
                    int(ch.get("slowmode", 0)), int(ch.get("user_limit", 0)), int(ch.get("archive_minutes", 1440)),
                )
                for j, ch in enumerate(c.get("channels", []))
            ),
        )
        for i, c in enumerate(payload.get("categories", []))
    )
    icon = base64.b64decode(payload["icon"]) if payload.get("icon") else None
    banner = base64.b64decode(payload["banner"]) if payload.get("banner") else None
    return Manifest(
        profile=str(payload.get("profile", "minimal")),
        server_name=str(payload.get("server_name", "Restored"))[:LIMIT_NAME],
        description=str(payload.get("description", ""))[:LIMIT_DESCRIPTION],
        locale=str(payload.get("locale", DEFAULT_LOCALE)),
        security=str(payload.get("security", "maximum")),
        privacy=str(payload.get("privacy", "locked")),
        verification=str(payload.get("verification", "highest")),
        slowmode_scale=float(payload.get("slowmode_scale", 1.0)),
        wipe=wipe,
        automod=bool(payload.get("automod", True)),
        docs=bool(payload.get("docs", True)),
        onboarding=bool(payload.get("onboarding", False)),
        community=bool(payload.get("community", False)),
        afk=bool(payload.get("afk", True)),
        icon=icon,
        banner=banner,
        custom_roles=roles,
        custom_categories=categories,
    )


def manifest_without_images(manifest: Manifest) -> Manifest:
    return replace(manifest, icon=None, banner=None)


def stored_manifest(guild_id: int, *, wipe: bool = False) -> Manifest | None:
    payload = STORE.get(guild_id, "manifest")
    if not isinstance(payload, dict):
        return None
    try:
        return manifest_from_json(payload, wipe=wipe)
    except (KeyError, TypeError, ValueError):
        return None


# --- Plan --------------------------------------------------------------------


@dataclass(slots=True)
class Plan:
    roles_create: list[RoleSpec] = field(default_factory=list)
    roles_update: list[RoleSpec] = field(default_factory=list)
    roles_delete: list[discord.Role] = field(default_factory=list)
    categories_create: list[CategorySpec] = field(default_factory=list)
    categories_delete: list[discord.CategoryChannel] = field(default_factory=list)
    channels_create: list[tuple[CategorySpec, ChannelSpec]] = field(default_factory=list)
    channels_delete: list[discord.abc.GuildChannel] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"roles +{len(self.roles_create)} ~{len(self.roles_update)} -{len(self.roles_delete)} | "
            f"categorias +{len(self.categories_create)} -{len(self.categories_delete)} | "
            f"canales +{len(self.channels_create)} -{len(self.channels_delete)}"
        )

    def total_writes(self) -> int:
        return (
            len(self.roles_create) + len(self.roles_update) + len(self.roles_delete)
            + len(self.categories_create) + len(self.categories_delete)
            + len(self.channels_create) + len(self.channels_delete)
        )

    def breakdown(self) -> list[str]:
        """EN: Per-category channel counts, for the dry run. ES: Canales por categoria, para el ensayo."""
        counts: dict[str, int] = {}
        for spec, _channel in self.channels_create:
            counts[spec.name] = counts.get(spec.name, 0) + 1
        return [f"{name}: +{count}" for name, count in counts.items()]


def preflight(guild: discord.Guild, manifest: Manifest) -> list[str]:
    """EN: Warnings and hard blocks before touching anything. ES: Avisos y bloqueos."""
    warnings: list[str] = []
    me = guild.me
    if me is None:
        raise BuildError("el bot no se resuelve como miembro")
    if not me.guild_permissions.manage_roles:
        raise BuildError("el bot necesita Manage Roles")
    if not me.guild_permissions.manage_channels:
        raise BuildError("el bot necesita Manage Channels")
    if not me.guild_permissions.administrator:
        warnings.append("el bot no tiene Administrator: la sincronizacion puede fallar")
    if guild.owner_id != me.id and me.top_role.position < 2:
        warnings.append("rol del bot bajo en la jerarquia: se intentara subir")
    if manifest.wipe:
        warnings.append("wipe borra todos los canales y roles salvo el rol del bot")
    if manifest.privacy == "locked":
        warnings.append("@everyone quedara denegado por completo")
    if manifest.security == "maximum" and manifest.verification != "highest":
        warnings.append("security maximum eleva la verificacion a highest")
    if manifest.banner and "BANNER" not in guild.features:
        warnings.append("el banner requiere nivel 2 de boosts; si no llega, se omite")
    return warnings


def make_plan(guild: discord.Guild, manifest: Manifest) -> Plan:
    """EN: Pure diff, cache reads only, no network. ES: Diff puro, solo cache, sin red."""
    manifest.validate()
    plan = Plan(warnings=preflight(guild, manifest))
    roles, categories = manifest.resolve()

    me = guild.me
    top_role = me.top_role if me is not None else None

    if manifest.wipe:
        plan.roles_delete = [
            r for r in guild.roles
            if not r.is_default() and not r.managed and r != top_role
        ]
        plan.categories_delete = list(guild.categories)
        plan.channels_delete = [c for c in guild.channels if not isinstance(c, discord.CategoryChannel)]
        plan.roles_create = list(roles)
        plan.categories_create = list(categories)
        plan.channels_create = [(cat, ch) for cat in categories for ch in cat.channels]
        return plan

    existing_roles = {r.name: r for r in guild.roles if not r.managed}
    wanted_role_names = {r.name for r in roles}
    for spec in roles:
        current = existing_roles.get(spec.name)
        if current is None:
            plan.roles_create.append(spec)
        elif current.permissions.value != spec.permissions or current.color.value != spec.color:
            plan.roles_update.append(spec)
    for role in existing_roles.values():
        if role.name in wanted_role_names or role.is_default():
            continue
        if top_role is not None and role.position >= top_role.position:
            continue
        plan.roles_delete.append(role)

    existing_cats = {c.name: c for c in guild.categories}
    wanted_cat_names = {c.name for c in categories}
    for spec in categories:
        current = existing_cats.get(spec.name)
        if current is None:
            plan.categories_create.append(spec)
            plan.channels_create.extend((spec, ch) for ch in spec.channels)
            continue
        existing_channels = {c.name: c for c in current.channels}
        wanted_channel_names = {ch.name for ch in spec.channels}
        for ch in spec.channels:
            if ch.name not in existing_channels:
                plan.channels_create.append((spec, ch))
        for ch in current.channels:
            if ch.name not in wanted_channel_names:
                plan.channels_delete.append(ch)
    for cat in guild.categories:
        if cat.name not in wanted_cat_names:
            plan.categories_delete.append(cat)
    return plan


def plan_tree(manifest: Manifest) -> str:
    """EN: Human view of the tree, truncated for embeds. ES: Vista legible, cortada."""
    roles, categories = manifest.resolve()
    lines = [f"Servidor: {manifest.server_name}", f"Perfil: {manifest.profile}", ""]
    lines.append("Roles: " + ", ".join(r.name for r in roles))
    lines.append("")
    for cat in categories:
        lines.append(f"[{cat.name}] acceso={cat.access}")
        for ch in cat.channels:
            flags = []
            if ch.kind != "text":
                flags.append(ch.kind)
            if ch.nsfw:
                flags.append("nsfw")
            if ch.readonly:
                flags.append("solo-lectura")
            suffix = f" ({', '.join(flags)})" if flags else ""
            lines.append(f"  - {ch.name}{suffix}")
    return "\n".join(lines)[:3600]


def diagnose(guild: discord.Guild) -> list[tuple[bool, str]]:
    """EN: Permission and capacity self-check, shown by the Diagnostico button.
    ES: Autodiagnostico de permisos y capacidad, que muestra el boton Diagnostico."""
    me = guild.me
    if me is None:
        return [(False, "el bot no se resuelve como miembro")]
    permissions = me.guild_permissions
    return [
        (permissions.administrator, "Administrator (recomendado)"),
        (permissions.manage_roles, "Manage Roles"),
        (permissions.manage_channels, "Manage Channels"),
        (permissions.manage_guild, "Manage Guild"),
        (permissions.manage_messages, "Manage Messages"),
        (me.top_role.position >= 2, f"rol del bot en la posicion {me.top_role.position} (>=2)"),
        (len(guild.channels) < LIMIT_CHANNELS - 10, f"canales {len(guild.channels)}/{LIMIT_CHANNELS}"),
        (len(guild.roles) < LIMIT_ROLES - 1, f"roles {len(guild.roles)}/{LIMIT_ROLES}"),
        (len(guild.categories) < LIMIT_CATEGORIES, f"categorias {len(guild.categories)}/{LIMIT_CATEGORIES}"),
    ]


# --- Ejecutor ----------------------------------------------------------------

Stage = Callable[[discord.Guild, Manifest, "BuildContext"], Awaitable[None]]


@dataclass(slots=True)
class BuildContext:
    owner_id: int
    audit: "AuditEngine"
    plan: Plan
    channel_ids: dict[str, int] = field(default_factory=dict)
    role_ids: dict[str, int] = field(default_factory=dict)
    steps: list[str] = field(default_factory=list)
    automod_count: int = 0
    skipped: int = 0
    writes: int = 0
    started: float = field(default_factory=time.monotonic)
    mutated: bool = False

    def note(self, text: str) -> None:
        self.steps.append(text)
        log.info("build: %s", text)

    def skip(self, text: str) -> None:
        self.skipped += 1
        self.note(f"[AVISO] {text}")

    def bump(self, count: int = 1) -> None:
        """EN: Count a real write, for progress and ETA. ES: Cuenta una escritura real, para progreso y ETA."""
        self.writes += count

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started


class Executor:
    """EN: Runs ordered stages concurrently and rolls back from snapshot on a hard fail.
    ES: Ejecuta etapas ordenadas en paralelo y revierte desde snapshot si algo peta.

    Los fallos de un elemento suelto (un canal, un rol) no abortan la etapa: se
    anotan, se siguen los demas y el informe los lista. Solo aborta lo que de
    verdad rompe el conjunto.
    """

    def __init__(self, bot: "BuilderBot") -> None:
        self.bot = bot

    async def run(
        self,
        guild: discord.Guild,
        manifest: Manifest,
        owner_id: int,
        progress: Callable[[str], Awaitable[None]] | None = None,
        allow_rollback: bool = True,
    ) -> BuildContext:
        # EN: Plan once and reuse it; stages never recompute it.
        # ES: Planificar una vez y reutilizarlo; las etapas nunca lo recalculan.
        plan = make_plan(guild, manifest)
        ctx = BuildContext(owner_id=owner_id, audit=self.bot.audit, plan=plan)
        snapshot = await take_snapshot(guild, reason="pre-build")
        total = max(1, plan.total_writes())

        stages: list[tuple[str, Stage]] = [
            ("identidad", self._stage_identity),
            ("ajustes", self._stage_settings),
            ("roles", self._stage_roles),
            ("jerarquia", self._stage_hierarchy),
            ("canales", self._stage_channels),
            ("overwrites", self._stage_overwrites),
            ("documentos", self._stage_docs),
            ("automod", self._stage_automod),
            ("onboarding", self._stage_onboarding),
            ("persistencia", self._stage_persist),
            ("sistema", self._stage_system),
        ]

        for index, (label, stage) in enumerate(stages, start=1):
            if progress:
                # EN: Percentage and ETA from real writes, not from wall-clock guessing.
                # ES: Porcentaje y ETA desde escrituras reales, no desde reloj a ojo.
                pct = min(100, int(100 * ctx.writes / total))
                eta = (ctx.elapsed / ctx.writes) * (total - ctx.writes) if ctx.writes else 0.0
                await progress(
                    f"[{index}/{len(stages)}] {label} | {ctx.writes}/{total} ({pct}%) ~{eta:.0f}s"
                )
            try:
                async with asyncio.timeout(STAGE_TIMEOUT):
                    await stage(guild, manifest, ctx)
            except Exception as exc:
                log.exception("etapa %s fallo", label)
                ctx.note(f"[FALLO] {label}: {friendly(exc)}")
                rolled_back = bool(allow_rollback and ctx.mutated)
                if rolled_back:
                    await self._rollback(guild, snapshot, ctx)
                else:
                    ctx.note("[AVISO] sin cambios aplicados, no se revierte")
                raise StageFailure(
                    f"etapa '{label}': {friendly(exc)}", ctx.steps, rolled_back,
                ) from exc

        ctx.note(f"[OK] snapshot conservado: {snapshot.name}")
        return ctx

    async def _rollback(self, guild: discord.Guild, snapshot: Path, ctx: BuildContext) -> None:
        ctx.note("[AVISO] revirtiendo desde snapshot")
        with contextlib.suppress(Exception):
            await restore_snapshot(guild, snapshot, self.bot.audit, ctx.owner_id, allow_rollback=False)

    # EN: Delete a batch concurrently; a failure on one item never blocks the rest.
    # ES: Borrar un lote en paralelo; un fallo suelto nunca bloquea al resto.
    async def _delete_many(self, items: Sequence[Any], label: str, ctx: BuildContext) -> None:
        async def one(obj: Any) -> None:
            try:
                await api(lambda: obj.delete(reason=label), lane="channel", label=label)
            except (discord.HTTPException, TypeError):
                return
            ctx.bump()

        await asyncio.gather(*(one(item) for item in items))

    async def _stage_identity(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        jobs: list[Awaitable[None]] = []

        if manifest.icon:
            jobs.append(guild_edit(guild, icon=manifest.icon, reason="builder: icono"))
        if manifest.banner:
            if "BANNER" in guild.features:
                jobs.append(guild_edit(guild, banner=manifest.banner, reason="builder: banner"))
            else:
                ctx.skip("banner omitido: falta la feature BANNER")

        if not jobs:
            return
        results = await asyncio.gather(*jobs, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                ctx.skip(f"imagen omitida: {friendly(result)}")
        if not any(isinstance(r, BaseException) for r in results):
            ctx.bump()
            ctx.note("[OK] identidad aplicada")

    async def _stage_settings(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        # EN: One single guild edit instead of six sequential calls.
        # ES: Un solo edit del guild en vez de seis llamadas secuenciales.
        payload: dict[str, Any] = {
            "name": manifest.server_name,
            "verification_level": VERIFICATION_LEVELS[manifest.verification_target],
            "explicit_content_filter": discord.ContentFilter.all_members,
            "reason": f"builder {BUILDER_VERSION}",
        }
        if NOTIFICATION_KEY is not None:
            payload[NOTIFICATION_KEY] = discord.NotificationLevel.only_mentions
        if SPANISH_LOCALE is not None and "preferred_locale" in GUILD_EDIT_PARAMS:
            payload["preferred_locale"] = SPANISH_LOCALE
        if manifest.description:
            payload["description"] = manifest.description
        if "system_channel_flags" in GUILD_EDIT_PARAMS:
            payload["system_channel_flags"] = discord.SystemChannelFlags(
                join_notifications=False,
                premium_subscriptions=False,
                guild_reminder_notifications=False,
                join_notification_replies=False,
            )

        await guild_edit(guild, **payload)
        ctx.mutated = True
        ctx.bump()
        ctx.note(f"[OK] ajustes del guild en una llamada (verificacion {manifest.verification_target})")

        if manifest.privacy == "locked" or manifest.security == "maximum":
            with contextlib.suppress(discord.HTTPException):
                await api(lambda: guild.default_role.edit(
                    permissions=discord.Permissions.none(), reason="builder: base deny-all",
                ), lane="role")
            ctx.bump()
            ctx.note("[OK] base deny-all en @everyone")

    async def _stage_roles(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        roles, _ = manifest.resolve()
        plan = ctx.plan

        if plan.roles_delete:
            await self._delete_many(plan.roles_delete, "builder: podar rol", ctx)
            ctx.mutated = True

        # EN: Local name index, so cache staleness after deletes never matters.
        # ES: Indice local por nombre, para que la cache obsoleta tras borrar no importe.
        deleted = {role.id for role in plan.roles_delete}
        existing = {
            role.name: role for role in guild.roles
            if not role.managed and role.id not in deleted
        }

        async def create(spec: RoleSpec) -> None:
            current = existing.get(spec.name)
            if current is not None:
                ctx.role_ids[spec.key] = current.id
                return
            try:
                created = await api(lambda: guild.create_role(
                    name=spec.name, color=discord.Color(spec.color), hoist=spec.hoist,
                    mentionable=spec.mentionable, permissions=discord.Permissions(spec.permissions),
                    reason="builder: crear rol",
                ), lane="role")
            except (discord.HTTPException, TypeError) as exc:
                ctx.skip(f"rol '{spec.name}' no creado: {friendly(exc)}")
                return
            ctx.role_ids[spec.key] = created.id
            ctx.mutated = True
            ctx.bump()

        await asyncio.gather(*(create(spec) for spec in reversed(roles)))

        async def sync(spec: RoleSpec) -> None:
            current = existing.get(spec.name)
            if current is None:
                return
            if current.permissions.value == spec.permissions and current.color.value == spec.color:
                return
            with contextlib.suppress(discord.HTTPException, TypeError):
                await api(lambda: current.edit(
                    permissions=discord.Permissions(spec.permissions), color=discord.Color(spec.color),
                    hoist=spec.hoist, mentionable=spec.mentionable, reason="builder: sincronizar rol",
                ), lane="role")
                ctx.bump()

        await asyncio.gather(*(sync(spec) for spec in roles))
        ctx.note(f"[OK] roles reconciliados ({len(ctx.role_ids)})")

    async def _stage_hierarchy(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        roles, _ = manifest.resolve()
        me = guild.me
        if me is None:
            return
        top = me.top_role
        desired = len(roles) + 1
        if top.position < desired:
            for _ in range(3):
                with contextlib.suppress(discord.HTTPException, TypeError):
                    await api(lambda: top.edit(position=desired, reason="builder: subir rol del bot"), lane="role")
                if top.position >= desired:
                    break
                await asyncio.sleep(0.25)

        start = max(1, min(top.position - 1, desired - 1))
        targets: list[tuple[discord.Role, int]] = []
        for offset, spec in enumerate(roles):
            role = guild.get_role(ctx.role_ids.get(spec.key, 0))
            if role is None:
                continue
            targets.append((role, max(1, start - offset)))

        async def place(pair: tuple[discord.Role, int]) -> None:
            role, position = pair
            with contextlib.suppress(discord.HTTPException, TypeError):
                await api(lambda: role.edit(position=position, reason="builder: ordenar rol"), lane="role")
                ctx.bump()

        await asyncio.gather(*(place(pair) for pair in targets))
        ctx.note("[OK] jerarquia ordenada")

    async def _stage_channels(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        plan = ctx.plan

        if plan.channels_delete or plan.categories_delete:
            await self._delete_many(plan.channels_delete, "builder: podar canal", ctx)
            await self._delete_many(plan.categories_delete, "builder: podar categoria", ctx)
            ctx.mutated = True

        # EN: Local index built from cache minus deleted objects (no sleep needed).
        # ES: Indice local desde cache menos los borrados (sin sleeps).
        deleted = {ch.id for ch in plan.channels_delete} | {c.id for c in plan.categories_delete}
        existing_cats = {c.name: c for c in guild.categories if c.id not in deleted}
        existing_channels: dict[str, dict[str, Any]] = {
            cat.name: {ch.name: ch for ch in cat.channels if ch.id not in deleted}
            for cat in guild.categories if cat.id not in deleted
        }

        _, categories = manifest.resolve()
        ids = self._role_ids(guild, ctx)
        cat_ids: dict[str, int] = {}
        cat_lock = asyncio.Lock()

        async def make_category(index: int, spec: CategorySpec) -> None:
            current = existing_cats.get(spec.name)
            if current is not None:
                async with cat_lock:
                    cat_ids[spec.key] = current.id
                return
            try:
                created = await api(lambda: guild.create_category(
                    name=spec.name, overwrites=build_overwrites(spec.access, ids),
                    position=index, reason="builder: crear categoria",
                ), lane="channel")
            except (discord.HTTPException, TypeError) as exc:
                ctx.skip(f"categoria '{spec.name}' omitida: {friendly(exc)}")
                return
            async with cat_lock:
                cat_ids[spec.key] = created.id
            ctx.mutated = True
            ctx.bump()

        await asyncio.gather(*(make_category(i, spec) for i, spec in enumerate(categories)))

        async def make_channel(parent: discord.abc.GuildChannel, spec: CategorySpec, ch: ChannelSpec, position: int) -> None:
            found = existing_channels.get(spec.name, {}).get(ch.name)
            if found is not None:
                ctx.channel_ids[ch.key] = found.id
                return
            try:
                created = await self._create_channel(guild, parent, ch, build_overwrites(spec.access, ids), manifest, position)
            except (discord.HTTPException, TypeError) as exc:
                ctx.skip(f"canal '{ch.name}' omitido: {friendly(exc)}")
                return
            if created is not None:
                ctx.channel_ids[ch.key] = created.id
                ctx.mutated = True
                ctx.bump()

        jobs: list[Awaitable[None]] = []
        for spec in categories:
            parent = guild.get_channel(cat_ids.get(spec.key, 0))
            if parent is None:
                continue
            for position, ch in enumerate(spec.channels):
                jobs.append(make_channel(parent, spec, ch, position))
        await asyncio.gather(*jobs)
        ctx.note(f"[OK] canales reconciliados ({len(ctx.channel_ids)})")

    def _role_ids(self, guild: discord.Guild, ctx: BuildContext) -> RoleIds:
        """EN: Resolve by stored key, else by canonical name (snapshot fallback).
        ES: Resuelve por clave guardada, si no por nombre canonico (fallback de snapshot)."""
        ids = RoleIds(guild.default_role)

        def pick(key: str, name: str) -> discord.Role | None:
            role = guild.get_role(ctx.role_ids.get(key, 0))
            return role or discord.utils.get(guild.roles, name=name)

        ids.owner = pick("owner", "OWNER")
        ids.admin = pick("admin", "ADMIN")
        ids.mod = pick("mod", "MOD")
        ids.member = pick("member", "MEMBER")
        ids.muted = pick("muted", "MUTED")
        for key, name in (
            ("subscriber", "SUBSCRIBER"), ("adult", "ADULT VERIFIED"), ("tester", "TESTER"),
            ("contributor", "CONTRIBUTOR"), ("client", "CLIENT"), ("squad", "SQUAD"),
            ("regular", "REGULAR"), ("otaku", "OTAKU"), ("artist", "ARTIST"),
            ("holder", "HOLDER"), ("customer", "CUSTOMER"), ("listener", "LISTENER"),
            ("model", "MODEL"), ("lector", "LECTOR"), ("atleta", "ATLETA"), ("jugador", "JUGADOR"),
        ):
            role = pick(key, name)
            if role is not None and role not in ids.extras:
                ids.extras.append(role)
        return ids

    async def _create_channel(
        self,
        guild: discord.Guild,
        parent: discord.CategoryChannel,
        spec: ChannelSpec,
        overwrites: dict,
        manifest: Manifest,
        position: int,
    ) -> discord.abc.GuildChannel | None:
        """EN: Create with only the kwargs the real signature accepts, then edit details.
        ES: Crear solo con los kwargs que la firma real acepta y editar detalles despues.

        discord.py 2.7.1 quito `topic` de create_stage_channel, asi que los
        detalles (topic, nsfw, slowmode) se aplican SIEMPRE con edit.
        """
        method = {
            "voice": guild.create_voice_channel,
            "stage": guild.create_stage_channel,
            "forum": guild.create_forum,
        }.get(spec.kind, guild.create_text_channel)

        payload: dict[str, Any] = {
            "name": spec.name,
            "category": parent,
            "overwrites": overwrites,
            "position": position,
            "reason": "builder: crear canal",
        }
        if spec.kind == "voice":
            payload["user_limit"] = spec.user_limit
        if spec.kind == "forum":
            payload["default_auto_archive_duration"] = spec.archive_minutes

        channel = await api(lambda: method(**_filter_kwargs(method, payload)), lane="channel")

        if spec.kind == "news" and isinstance(channel, discord.TextChannel):
            with contextlib.suppress(discord.HTTPException, AttributeError):
                await api(lambda: guild._state.http.edit_channel(channel.id, type=5), lane="channel")
                refreshed = await api(lambda: guild.fetch_channel(channel.id), lane="channel")
                if isinstance(refreshed, discord.TextChannel):
                    channel = refreshed

        if not isinstance(channel, discord.VoiceChannel):
            await self._apply_channel_details(channel, spec, manifest)
        return channel

    async def _apply_channel_details(
        self,
        channel: discord.abc.GuildChannel,
        spec: ChannelSpec,
        manifest: Manifest,
    ) -> None:
        details: dict[str, Any] = {"reason": "builder: detalle de canal"}
        if spec.topic:
            details["topic"] = spec.topic[:LIMIT_TOPIC]
        if spec.nsfw:
            details["nsfw"] = True
        if spec.slowmode:
            details["slowmode_delay"] = manifest.scaled(spec.slowmode)
        payload = _filter_kwargs(channel.edit, details)
        if not payload:
            return
        with contextlib.suppress(discord.HTTPException, TypeError):
            await api(lambda: channel.edit(**payload), lane="channel")

    async def _stage_overwrites(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        _, categories = manifest.resolve()
        ids = self._role_ids(guild, ctx)

        async def sync_category(spec: CategorySpec) -> None:
            category = discord.utils.get(guild.categories, name=spec.name)
            if category is None:
                return
            wanted = build_overwrites(spec.access, ids)
            if not same_overwrites(category.overwrites, wanted):
                with contextlib.suppress(discord.HTTPException, TypeError):
                    await api(lambda: category.edit(overwrites=wanted, reason="builder: sincronizar categoria"), lane="channel")
                    ctx.bump()

            async def sync_channel(ch: ChannelSpec) -> None:
                channel = discord.utils.get(category.channels, name=ch.name)
                if channel is None:
                    return
                target = build_overwrites(spec.access, ids)
                needs_nsfw = hasattr(channel, "is_nsfw") and channel.is_nsfw() != ch.nsfw
                if same_overwrites(channel.overwrites, target) and not needs_nsfw:
                    return
                with contextlib.suppress(discord.HTTPException, TypeError):
                    await api(lambda: channel.edit(
                        overwrites=target, nsfw=ch.nsfw, reason="builder: sincronizar canal",
                    ), lane="channel")
                    ctx.bump()

            await asyncio.gather(*(sync_channel(ch) for ch in spec.channels))

        await asyncio.gather(*(sync_category(spec) for spec in categories))
        ctx.note("[OK] overwrites sincronizados")

    async def _stage_docs(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        if not manifest.docs:
            return
        profile = manifest.profile_obj() if manifest.profile in PROFILE_BUILDERS else None
        doc_keys = profile.docs if profile else DOCS_BASE
        catalogue = build_docs(manifest, ctx.owner_id)

        async def publish(key: str) -> None:
            doc = catalogue.get(key)
            if doc is None:
                return
            target_key = doc.channel_key if doc.channel_key in ctx.channel_ids else "reglas"
            channel = guild.get_channel(ctx.channel_ids.get(target_key, 0))
            if channel is None:
                ctx.skip(f"documento '{key}' sin canal destino")
                return
            try:
                message = await api(lambda: channel.send(embed=doc_embed(doc, manifest)), lane="message")
            except discord.HTTPException as exc:
                ctx.skip(f"documento '{key}' no publicado: {friendly(exc)}")
                return
            ctx.bump()
            with contextlib.suppress(discord.HTTPException):
                await api(lambda: message.pin(reason="builder: fijar politica"), lane="message")

        await asyncio.gather(*(publish(key) for key in doc_keys))
        ctx.note("[OK] documentos publicados")

    async def _stage_automod(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        if not manifest.automod:
            return
        me = guild.me
        if me is None:
            return
        profile = manifest.profile_obj() if manifest.profile in PROFILE_BUILDERS else None
        specs = profile.automod if profile else ()
        if not specs:
            return

        with contextlib.suppress(discord.HTTPException):
            rules = await api(lambda: guild.fetch_automod_rules(), lane="guild")
            for rule in rules:
                if rule.creator_id == me.id:
                    with contextlib.suppress(discord.HTTPException):
                        await api(lambda: rule.delete(reason="builder: reset automod"), lane="guild")

        exempt = [
            r for r in (
                guild.get_role(ctx.role_ids.get("owner", 0)),
                guild.get_role(ctx.role_ids.get("admin", 0)),
                guild.get_role(ctx.role_ids.get("mod", 0)),
            ) if r
        ]
        alert = guild.get_channel(ctx.channel_ids.get("logs", 0))

        async def make_rule(spec: AutomodSpec) -> None:
            trigger = self._trigger(spec)
            if trigger is None:
                return
            actions = [discord.AutoModRuleAction(type=discord.AutoModRuleActionType.block_message)]
            if spec.action == "timeout":
                actions.append(discord.AutoModRuleAction(
                    type=discord.AutoModRuleActionType.timeout,
                    duration=dt.timedelta(seconds=spec.duration),
                ))
            if alert:
                actions.append(discord.AutoModRuleAction(
                    type=discord.AutoModRuleActionType.send_alert_message, channel_id=alert.id,
                ))
            try:
                await api(lambda: guild.create_automod_rule(
                    name=spec.name, event_type=discord.AutoModRuleEventType.message_send, trigger=trigger,
                    actions=actions, enabled=True, exempt_roles=exempt, reason="builder: automod",
                ), lane="guild")
                ctx.automod_count += 1
                ctx.bump()
            except (discord.HTTPException, TypeError) as exc:
                ctx.skip(f"regla automod '{spec.name}' omitida: {friendly(exc)}")

        await asyncio.gather(*(make_rule(spec) for spec in list(specs)[:LIMIT_AUTOMOD_RULES]))
        ctx.note(f"[OK] automod activo ({ctx.automod_count})")

    @staticmethod
    def _trigger(spec: AutomodSpec) -> discord.AutoModTrigger | None:
        if spec.kind == "mention":
            return discord.AutoModTrigger(
                type=discord.AutoModRuleTriggerType.mention_spam, mention_limit=spec.mention_limit,
            )
        if spec.kind == "keyword":
            keywords = list(spec.keywords) or ["free nitro"]
            return discord.AutoModTrigger(
                type=discord.AutoModRuleTriggerType.keyword,
                keyword_filter=keywords[:100],
                regex_patterns=list(spec.regex)[:10],
            )
        if spec.kind == "spam":
            return discord.AutoModTrigger(type=discord.AutoModRuleTriggerType.spam)
        if spec.kind == "harmful_link":
            if HARMFUL_LINK_USABLE:
                return discord.AutoModTrigger(type=discord.AutoModRuleTriggerType.harmful_link)
            return discord.AutoModTrigger(
                type=discord.AutoModRuleTriggerType.keyword,
                keyword_filter=list(LINK_LURE_KEYWORDS)[:100],
            )
        return None

    async def _stage_onboarding(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        if not manifest.onboarding:
            return
        if "COMMUNITY" not in guild.features:
            ctx.skip("onboarding omitido: falta COMMUNITY")
            return
        channels = [guild.get_channel(ctx.channel_ids[k]) for k in ("reglas", "general") if ctx.channel_ids.get(k)]
        prompts = [
            discord.OnboardingPrompt(
                type=discord.OnboardingPromptType.multiple_choices,
                title=L(manifest.locale, "What brings you here", "Que te trae por aqui"),
                single_select=False,
                options=[discord.OnboardingPromptOption(
                    title=L(manifest.locale, "Reading", "Lectura"),
                    description=L(manifest.locale, "Mostly here to read", "Principalmente aqui para leer"),
                    roles=[], channels=[],
                )],
                in_onboarding=True,
            )
        ]
        with contextlib.suppress(discord.HTTPException, TypeError):
            await api(lambda: guild.edit_onboarding(
                prompts=prompts, default_channels=[c for c in channels if c], enabled=True,
            ), lane="guild")
            ctx.bump()
            ctx.note("[OK] onboarding activo")

    async def _stage_persist(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        await STORE.set(
            guild.id,
            owner_id=ctx.owner_id,
            server_name=manifest.server_name,
            description=manifest.description,
            profile=manifest.profile,
            locale=manifest.locale,
            security=manifest.security,
            privacy=manifest.privacy,
            verification=manifest.verification,
            raid_mode=False,
            built_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            version=BUILDER_VERSION,
            author=BUILDER_AUTHOR,
            role_ids=ctx.role_ids,
            channel_ids=ctx.channel_ids,
            automod=ctx.automod_count,
            skipped=ctx.skipped,
            writes=ctx.writes,
            afk=manifest.afk,
            community=manifest.community,
            manifest=manifest_to_json(manifest_without_images(manifest)),
        )
        owner = guild.get_member(ctx.owner_id)
        owner_role = guild.get_role(ctx.role_ids.get("owner", 0))
        if owner and owner_role and owner_role not in owner.roles:
            with contextlib.suppress(discord.HTTPException):
                await api(lambda: owner.add_roles(owner_role, reason="builder: rol de owner"), lane="role")
        ctx.note("[OK] estado persistido")

    async def _stage_system(self, guild: discord.Guild, manifest: Manifest, ctx: BuildContext) -> None:
        ids = ctx.channel_ids
        rules = guild.get_channel(ids.get("reglas", 0))
        updates = (
            guild.get_channel(ids.get("anuncios", 0))
            or guild.get_channel(ids.get("drops", 0))
            or guild.get_channel(ids.get("emisiones", 0))
        )
        general = guild.get_channel(ids.get("general", 0)) or guild.get_channel(ids.get("lobby", 0))

        payload: dict[str, Any] = {}
        if rules is not None and "rules_channel" in GUILD_EDIT_PARAMS:
            payload["rules_channel"] = rules
        if manifest.community and updates is not None and "public_updates_channel" in GUILD_EDIT_PARAMS:
            payload["public_updates_channel"] = updates
        if general is not None and "system_channel" in GUILD_EDIT_PARAMS:
            payload["system_channel"] = general
        if payload:
            with contextlib.suppress(discord.HTTPException, TypeError):
                await guild_edit(guild, reason="builder: canales de sistema", **payload)
                ctx.note("[OK] screening y canales de sistema armados")

        if manifest.community and rules is not None and updates is not None and "COMMUNITY" not in guild.features:
            promoted = False
            if "community" in GUILD_EDIT_PARAMS:
                with contextlib.suppress(discord.HTTPException, TypeError):
                    await guild_edit(guild, community=True, reason="builder: community")
                    promoted = True
            if not promoted and "features" in GUILD_EDIT_PARAMS:
                with contextlib.suppress(discord.HTTPException, TypeError):
                    await guild_edit(
                        guild, features=list({*guild.features, "COMMUNITY"}), reason="builder: community",
                    )
                    promoted = True
            if promoted:
                ctx.note("[OK] COMMUNITY activa")

        if manifest.afk and "afk_channel" in GUILD_EDIT_PARAMS:
            afk = guild.afk_channel
            if afk is not None and guild.get_channel(afk.id) is None:
                afk = None
            if afk is None:
                afk = await api(lambda: guild.create_voice_channel(
                    name="AFK",
                    overwrites={guild.default_role: discord.PermissionOverwrite(view_channel=True, connect=True)},
                    reason="builder: canal AFK",
                ), lane="channel")
                ctx.bump()
            with contextlib.suppress(discord.HTTPException, TypeError):
                await guild_edit(guild, afk_channel=afk, afk_timeout=LIMIT_AFK, reason="builder: AFK")
                ctx.note("[OK] canal AFK")


# --- Verificador -------------------------------------------------------------


@dataclass(slots=True)
class Finding:
    level: str
    code: str
    message: str
    fixable: bool = False

    @property
    def weight(self) -> int:
        return SEVERITY.get(self.level, 2)


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """EN: Worst first, stable inside a level. ES: Lo peor primero, estable dentro del nivel."""
    return sorted(findings, key=lambda f: f.weight)


async def verify(guild: discord.Guild, manifest: Manifest) -> list[Finding]:
    findings: list[Finding] = []
    roles, categories = manifest.resolve()
    member_role = discord.utils.get(guild.roles, name="MEMBER")

    present_roles = {r.name for r in guild.roles}
    for spec in roles:
        if spec.name not in present_roles:
            findings.append(Finding("fail", "role.missing", f"falta el rol '{spec.name}'", True))

    for cat in categories:
        current = discord.utils.get(guild.categories, name=cat.name)
        if current is None:
            findings.append(Finding("fail", "category.missing", f"falta la categoria '{cat.name}'", True))
            continue
        if cat.access not in ACCESS_PUBLIC:
            if current.overwrites_for(guild.default_role).view_channel is not False:
                findings.append(Finding("fail", "category.leak", f"'{cat.name}' visible para @everyone", True))
        for ch in cat.channels:
            channel = discord.utils.get(current.channels, name=ch.name)
            if channel is None:
                findings.append(Finding("fail", "channel.missing", f"falta el canal '{ch.name}'", True))
                continue
            if ch.nsfw and hasattr(channel, "is_nsfw") and not channel.is_nsfw():
                findings.append(Finding("fail", "channel.nsfw", f"'{ch.name}' sin marcar NSFW", True))
            if ch.readonly and member_role and isinstance(channel, discord.TextChannel):
                if channel.overwrites_for(member_role).send_messages is not False:
                    findings.append(Finding("warn", "channel.writable", f"'{ch.name}' permite escribir a MEMBER", True))

    if enum_int(guild.verification_level) < enum_int(VERIFICATION_LEVELS[manifest.verification_target]):
        findings.append(Finding("warn", "guild.verification", "verificacion por debajo del objetivo", True))
    if guild.explicit_content_filter is not discord.ContentFilter.all_members:
        findings.append(Finding("warn", "guild.filter", "filtro de contenido no aplica a todos", True))
    if guild.rules_channel is None:
        findings.append(Finding("fail", "rules.channel", "sin canal de reglas: no hay screening nativo", True))
    if manifest.icon and guild.icon is None:
        findings.append(Finding("warn", "guild.icon", "el manifiesto pide icono y el servidor no tiene", True))
    if manifest.afk and guild.afk_channel is None:
        findings.append(Finding("info", "guild.afk", "sin canal AFK", True))
    if not findings:
        findings.append(Finding("pass", "structure", "la estructura coincide con el manifiesto"))
    return sort_findings(findings)


# --- Reparacion --------------------------------------------------------------


async def repair(guild: discord.Guild, findings: Sequence[Finding], manifest: Manifest | None = None) -> list[str]:
    """EN: Apply automatic fixes, return what was done. ES: Aplica arreglos, devuelve lo hecho."""
    done: list[str] = []
    codes = {f.code for f in findings if f.fixable}
    target = manifest.verification_target if manifest is not None else "highest"

    if "guild.verification" in codes:
        with contextlib.suppress(discord.HTTPException, TypeError):
            await guild_edit(guild, verification_level=VERIFICATION_LEVELS[target], reason="repair")
            done.append(f"verificacion elevada a {target}")

    if "guild.filter" in codes:
        with contextlib.suppress(discord.HTTPException, TypeError):
            await guild_edit(guild, explicit_content_filter=discord.ContentFilter.all_members, reason="repair")
            done.append("filtro de contenido activado para todos")

    if "rules.channel" in codes:
        rules = discord.utils.get(guild.text_channels, name="reglas") or discord.utils.get(guild.text_channels, name="rules")
        if rules:
            with contextlib.suppress(discord.HTTPException, TypeError):
                await guild_edit(guild, rules_channel=rules, reason="repair")
                done.append("screening de reglas armado")

    if "channel.nsfw" in codes:
        fixed = 0
        for channel in guild.channels:
            if isinstance(channel, discord.TextChannel) and not channel.is_nsfw():
                if "nsfw" in (channel.topic or "").lower() or "adult" in (channel.topic or "").lower():
                    with contextlib.suppress(discord.HTTPException):
                        await api(lambda: channel.edit(nsfw=True, reason="repair: nsfw"), lane="channel")
                        fixed += 1
        if fixed:
            done.append(f"{fixed} canal(es) marcados NSFW")

    if "category.leak" in codes:
        fixed = 0
        for category in guild.categories:
            overwrite = category.overwrites_for(guild.default_role)
            if overwrite.view_channel is not False and category.name not in ("INICIO", "LOBBY", "HUB", "TIENDA", "GENERAL"):
                with contextlib.suppress(discord.HTTPException):
                    overwrite.view_channel = False
                    # EN: Merge into existing overwrites; replacing the dict wipes staff.
                    # ES: Mezcla sobre los overwrites actuales; reemplazar borra al staff.
                    merged = dict(category.overwrites)
                    merged[guild.default_role] = overwrite
                    await api(lambda: category.edit(overwrites=merged, reason="repair: cerrar"), lane="channel")
                    fixed += 1
        if fixed:
            done.append(f"{fixed} categoria(s) cerradas a @everyone")

    if "guild.afk" in codes and guild.afk_channel is None:
        with contextlib.suppress(discord.HTTPException, TypeError):
            afk = await api(lambda: guild.create_voice_channel(name="AFK", reason="repair: AFK"), lane="channel")
            await guild_edit(guild, afk_channel=afk, afk_timeout=LIMIT_AFK, reason="repair: AFK")
            done.append("canal AFK creado")

    if not done:
        done.append("sin arreglos automaticos aplicables")
    return done


# --- Snapshots ---------------------------------------------------------------


def _snapshot_payload(guild: discord.Guild) -> dict[str, Any]:
    """EN: Structure photo, rebuildable only. ES: Foto de estructura, solo reconstruible."""
    me = guild.me
    top_role = me.top_role if me is not None else None
    roles = [
        {
            "key": f"r{i}", "name": r.name, "color": r.color.value, "hoist": r.hoist,
            "mentionable": r.mentionable, "permissions": r.permissions.value,
        }
        for i, r in enumerate(guild.roles)
        if not r.is_default() and not r.managed and r != top_role
    ]
    categories = []
    for cat in guild.categories:
        categories.append({
            "key": f"c{cat.id}", "name": cat.name, "access": "snapshot",
            "channels": [
                {
                    "key": f"h{ch.id}", "name": ch.name,
                    "kind": "voice" if isinstance(ch, discord.VoiceChannel)
                            else "forum" if isinstance(ch, discord.ForumChannel) else "text",
                    "topic": getattr(ch, "topic", "") or "", "readonly": False,
                    "nsfw": getattr(ch, "nsfw", False), "slowmode": 0,
                }
                for ch in cat.channels
            ],
        })
    return {
        "taken_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "author": BUILDER_AUTHOR,
        "name": guild.name, "roles": roles, "categories": categories,
    }


def _prune_snapshots(guild_id: int) -> None:
    files = sorted(SNAPSHOT_DIR.glob(f"{guild_id}-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for stale in files[LIMIT_SNAPSHOTS:]:
        with contextlib.suppress(OSError):
            stale.unlink()


async def take_snapshot(guild: discord.Guild, reason: str = "manual") -> Path:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    payload = _snapshot_payload(guild)
    payload["reason"] = reason
    path = SNAPSHOT_DIR / f"{guild.id}-{int(time.time() * 1000)}.json"
    await asyncio.to_thread(path.write_text, json.dumps(payload, indent=2, ensure_ascii=False), "utf-8")
    await asyncio.to_thread(_prune_snapshots, guild.id)
    return path


def manifest_from_snapshot(payload: Mapping[str, Any]) -> Manifest:
    roles = tuple(
        RoleSpec(r["key"], r["name"], int(r["color"]), int(r["permissions"]), bool(r["hoist"]), bool(r["mentionable"]))
        for r in payload["roles"]
    )
    categories = tuple(
        CategorySpec(
            c["key"], c["name"], c.get("access", "snapshot"),
            tuple(ChannelSpec(ch["key"], ch["name"], ch.get("kind", "text"), ch.get("topic", ""),
                              bool(ch.get("readonly")), bool(ch.get("nsfw")), int(ch.get("slowmode", 0)))
                  for ch in c["channels"]),
        )
        for c in payload["categories"]
    )
    return Manifest(
        profile="snapshot", server_name=payload.get("name", "Restored"), locale="both",
        security="maximum", custom_roles=roles, custom_categories=categories,
        wipe=True, automod=False, docs=False,
    )


async def restore_snapshot(
    guild: discord.Guild,
    path: Path,
    audit: "AuditEngine",
    owner_id: int,
    allow_rollback: bool = True,
) -> None:
    payload = json.loads(await asyncio.to_thread(path.read_text, "utf-8"))
    manifest = manifest_from_snapshot(payload)
    await BOT.executor.run(guild, manifest, owner_id, allow_rollback=allow_rollback)
    await audit.log(guild, owner_id, "SNAPSHOT_RESTORED", path.name)


def latest_snapshot(guild_id: int) -> Path | None:
    files = sorted(SNAPSHOT_DIR.glob(f"{guild_id}-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def resolve_snapshot(name: str) -> Path | None:
    """EN: Resolve inside the snapshot dir, no escape. ES: Resuelve dentro del directorio, sin escapar."""
    root = SNAPSHOT_DIR.resolve()
    candidate = (SNAPSHOT_DIR / name).resolve()
    if candidate.parent != root or not candidate.is_file():
        return None
    return candidate


# --- Dossier legal -----------------------------------------------------------

LEGAL_NOTICE = (
    "Plantilla operativa, no asesoramiento legal. Codifica los Terminos de Servicio y "
    "las Community Guidelines de Discord a la fecha de construccion. La ley local "
    "prevalece donde sea mas estricta."
)

LOOPHOLES: tuple[tuple[str, str], ...] = (
    ("Screening nativo",
     "rules_channel + COMMUNITY activan el accept-rules de Discord. La aceptacion la "
     "registra Discord, no un bot. Cero friccion y prueba del lado de ellos."),
    ("NSFW por flag",
     "Los canales marcados NSFW delegan el gate de edad en Discord. La marca es el "
     "mecanismo; no hace falta bot ni documento."),
    ("Verificacion delegada",
     "Verification highest hace que Discord exija telefono. El anti-raid es suyo."),
    ("AutoMod como escudo",
     "Bloqueo y timeout nativos sin staff, con evidencia en el audit log de Discord."),
    ("Anuncios seguibles",
     "Los canales de anuncios se siguen desde otros servidores. Distribucion gratis "
     "dentro de las normas."),
    ("Hilos como mesa",
     "Soporte y pedidos por foro mantienen el listado corto y el contexto aislado."),
    ("Acceso concedido, no vendido",
     "Evita obligaciones de consumo por disponibilidad y permite retirar acceso."),
    ("Cambio unilateral",
     "Reglas modificables sin re-consentimiento: el acceso continuado equivale a aceptar."),
    ("Postura de filtraciones",
     "Etiquetar como leak, enlazar la fuente y retirar en 24 h desactiva escaladas."),
    ("Etiquetado de IA",
     "Modelo y procedencia declarados: evita disputas de autoria."),
    ("Minimizacion de datos",
     "Sin cuerpos de mensaje ni IP, la superficie GDPR/CCPA se reduce a identificadores."),
    ("Retencion propia",
     "Audit log JSONL con hash encadenado, mas largo que los 45 dias de Discord."),
    ("Supremacia de Discord",
     "La clausula de jerarquia evita contradecir a Discord y te deja sin defensa falsa."),
    ("Aviso de as-is",
     "Sin garantia y tope de responsabilidad a cero donde la ley lo permita."),
)


def loophole_report() -> str:
    return "\n\n".join(f"{i}. {t}\n{b}" for i, (t, b) in enumerate(LOOPHOLES, start=1))


def _footer(manifest: Manifest) -> str:
    # EN: Version only, no author name in any panel.
    # ES: Solo version, sin nombre del autor en ningun panel.
    return f"{manifest.server_name} | builder {BUILDER_VERSION}"


def build_docs(manifest: Manifest, owner_id: int) -> dict[str, DocSpec]:
    """EN: Generate docs; each profile publishes its subset. ES: Genera docs; cada perfil su subconjunto."""
    loc = manifest.locale
    owner = f"<@{owner_id}>"

    reglas = DocSpec("reglas", L(loc, "Reglas del servidor", "Server rules"), (
        (L(loc, "1. Aceptacion", "1. Acceptance"),
         L(loc, "Al entrar aceptas estas reglas, la licencia y el aviso legal. Discord registra la aceptacion.",
           "Entering means you accept these rules, the licence and the legal notice. Discord records acceptance.")),
        (L(loc, "2. Jerarquia normativa", "2. Rule hierarchy"),
         L(loc, "Los ToS y las Community Guidelines de Discord estan por encima y prevalecen en conflicto.",
           "Discord's ToS and Community Guidelines outrank these rules and prevail in conflict.")),
        (L(loc, "3. Edad", "3. Age"),
         L(loc, "Minimo 13 segun Discord. Las zonas NSFW exigen 18 y estan marcadas.",
           "Minimum 13 per Discord. NSFW zones require 18 and are flagged.")),
        (L(loc, "4. Prohibido", "4. Prohibited"),
         L(loc, "Malware, phishing, capturadores de IP, spam de invitaciones, reposts sin credito, pirateria y cualquier contenido con menores.",
           "Malware, phishing, IP grabbers, invite spam, uncredited reposts, piracy, and any content involving minors.")),
        (L(loc, "5. Marcado", "5. Marking"),
         L(loc, "El contenido adulto va solo en canales NSFW. Lo mal etiquetado puede moverse sin aviso.",
           "Adult content only in NSFW channels. Mislabelled content may be moved without notice.")),
        (L(loc, "6. Credito", "6. Credit"),
         L(loc, "El trabajo de terceros nombra autor y fuente. Se retira en 24 h a peticion del titular.",
           "Third-party work names author and source. Removed within 24 h on rights holder request.")),
        (L(loc, "7. Privacidad", "7. Privacy"),
         L(loc, "No publiques datos personales ajenos sin consentimiento. Lo que guarda el bot esta en la politica.",
           "Do not post others' personal data without consent. What the bot stores is in the policy.")),
        (L(loc, "8. Aplicacion", "8. Enforcement"),
         L(loc, "El staff puede avisar, silenciar, retirar contenido o acceso. Discrecional y registrado.",
           "Staff may warn, mute, remove content or access. Discretionary and logged.")),
        (L(loc, "9. Apelacion", "9. Appeal"),
         L(loc, f"Apela ante {owner} en 14 dias. Una por accion.",
           f"Appeal to {owner} within 14 days. One per action.")),
        (L(loc, "10. Cambios", "10. Changes"),
         L(loc, "Las reglas pueden cambiar. El acceso continuado es aceptacion.",
           "Rules may change. Continued access is acceptance.")),
    ), "reglas")

    empieza = DocSpec("empieza", L(loc, "Empieza aqui", "Start here"), (
        (L(loc, "Orden", "Order"),
         L(loc, "1. Lee las reglas. 2. Lee el aviso legal. 3. Lee el tema de cada canal antes de publicar.",
           "1. Read the rules. 2. Read the legal notice. 3. Read each channel topic before posting.")),
        (L(loc, "Donde va cada cosa", "Where things go"),
         L(loc, "Los canales de publicacion son de solo lectura; la discusion va en la categoria de charla.",
           "Publication channels are read-only; discussion goes in the talk category.")),
        (L(loc, "Contacto", "Contact"), L(loc, f"Dudas: {owner}.", f"Questions: {owner}.")),
    ), "empieza")

    edad = DocSpec("edad", L(loc, "Politica de edad", "Age policy"), (
        (L(loc, "Requisito", "Requirement"),
         L(loc, "13+ segun Discord. 18+ para todo canal NSFW. Sin documento: autodeclaracion.",
           "13+ per Discord. 18+ for every NSFW channel. No ID: self-declaration.")),
        (L(loc, "Menores en contenido", "Minors in content"),
         L(loc, "Ante la duda, tratar como restringido y reportar.",
           "If in doubt, treat as restricted and report.")),
        (L(loc, "Consecuencia", "Consequence"),
         L(loc, "Una edad falsa no se sanciona, pero el acceso adulto puede retirarse.",
           "A false age is not sanctioned, but adult access may be revoked.")),
    ), "edad")

    aviso = DocSpec("aviso", L(loc, "Aviso legal", "Legal notice"), (
        (L(loc, "Titular", "Operator"),
         L(loc, f"Servidor operado por {owner}. Contacto legal y agente DMCA: el mismo.",
           f"Operated by {owner}. Legal contact and DMCA agent: same.")),
        (L(loc, "Jurisdiccion", "Venue"),
         L(loc, "Sin pacto expreso de fuero, aplica la ley del domicilio del operador. Discord se rige por sus terminos.",
           "Absent an express forum clause, the operator's domicile law applies. Discord is governed by its terms.")),
        (L(loc, "Jerarquia", "Hierarchy"),
         L(loc, "Estas condiciones estan subordinadas a los ToS de Discord y no los modifican.",
           "These terms are subordinate to Discord's ToS and do not amend them.")),
        (L(loc, "Sin garantia", "As-is"),
         L(loc, "Acceso y contenido tal cual, sin garantia de disponibilidad, exactitud ni continuidad.",
           "Access and content as-is, without warranty of availability, accuracy or continuity.")),
        (L(loc, "Responsabilidad", "Liability"),
         L(loc, "Sin responsabilidad por dano indirecto, lucro cesante o conducta de terceros. Tope a cero donde la ley lo permita.",
           "No liability for indirect damage, lost profit or third-party conduct. Capped at zero where law allows.")),
        (L(loc, "Terminacion", "Termination"),
         L(loc, "El acceso puede retirarse en cualquier momento, con o sin causa. El contenido puede conservarse para archivo.",
           "Access may be revoked any time, with or without cause. Content may be retained for archive.")),
        (L(loc, "Divisibilidad", "Severability"),
         L(loc, "Si una clausula cae, el resto se mantiene. El conjunto es el acuerdo completo.",
           "If a clause falls, the rest stands. The set is the entire agreement.")),
        (L(loc, "Nota", "Note"), L(loc, "Plantilla operativa, no asesoramiento legal.", LEGAL_NOTICE)),
    ), "aviso")

    privacidad = DocSpec("privacidad", L(loc, "Politica de privacidad", "Privacy policy"), (
        (L(loc, "Que se guarda", "What is stored"),
         L(loc, "Id del guild, ids de canales y roles, manifiesto y audit log de solo append. Sin cuerpos de mensaje, sin email, sin IP.",
           "Guild id, channel and role ids, manifest and append-only audit log. No message bodies, no email, no IP.")),
        (L(loc, "Donde", "Where"), L(loc, "Local, JSON plano. Sin analitica ni base externa.",
                                      "Local, plain JSON. No analytics, no external database.")),
        (L(loc, "Retencion", "Retention"),
         L(loc, "Los logs rotan. La configuracion persiste hasta sobrescritura o borrado.",
           "Logs rotate. Configuration persists until overwritten or deleted.")),
        (L(loc, "En Discord", "On Discord"),
         L(loc, "Mensajes y perfiles viven en Discord bajo su politica. Este servidor no puede borrarlos por ti.",
           "Messages and profiles live on Discord under its policy. This server cannot delete them for you.")),
        (L(loc, "Derechos", "Rights"),
         L(loc, f"Acceso, export o borrado de identificadores: {owner}.",
           f"Access, export or deletion of identifiers: {owner}.")),
        (L(loc, "Base", "Basis"), L(loc, "Interes legitimo en operar y proteger. Sin perfilado ni publicidad.",
                                    "Legitimate interest in operating and protecting. No profiling, no ads.")),
        (L(loc, "Cookies", "Cookies"), L(loc, "Ninguna. Discord gestiona la sesion.", "None. Discord handles sessions.")),
    ), "aviso")

    licencia = DocSpec("licencia", L(loc, "Licencia de contenido", "Content licence"), (
        (L(loc, "Obra del owner", "Owner work"),
         L(loc, "Todos los derechos reservados. Ver aqui no concede redistribucion. Pide permiso antes de repostear fuera.",
           "All rights reserved. Viewing grants no redistribution. Ask before reposting off-platform.")),
        (L(loc, "Obra de miembros", "Member work"),
         L(loc, "El autor conserva derechos y concede solo exhibicion, revocable borrando la publicacion.",
           "Author keeps rights, grants display only, revocable by deleting the post.")),
        (L(loc, "Terceros", "Third party"),
         L(loc, "Licencia original. Credito obligatorio. Takedown honrado en 24 h.",
           "Original licence. Credit mandatory. Takedown honoured in 24 h.")),
        (L(loc, "Herramientas", "Tools"),
         L(loc, "Uso personal y no comercial salvo indicacion. Sin reventa ni rebranding.",
           "Personal, non-commercial unless stated. No resale, no rebranding.")),
        (L(loc, "IA", "AI"),
         L(loc, "Los derechos dependen de jurisdiccion. Aqui se tratan como obra del owner con procedencia anotada.",
           "Rights depend on jurisdiction. Treated as owner work with provenance noted.")),
    ), "aviso")

    dmca = DocSpec("dmca", L(loc, "Retirada / DMCA", "Takedown / DMCA"), (
        (L(loc, "Aviso", "Notice"),
         L(loc, f"Envia a {owner}: obra, enlace exacto, contacto y declaracion de buena fe.",
           f"Send {owner}: work, exact link, contact, good-faith statement.")),
        (L(loc, "Plazo", "Deadline"), L(loc, "Aviso valido: retirada en 24 h y nota en el registro.",
                                        "Valid notice: removal within 24 h and a log note.")),
        (L(loc, "Contra-aviso", "Counter-notice"),
         L(loc, "El uploader puede contra-avisar con su base de derechos. Vuelve si no se escala.",
           "Uploader may counter with their rights basis. Returns if not escalated.")),
        (L(loc, "Reincidencia", "Repeat"), L(loc, "Tres strikes validos retiran el acceso de publicacion.",
                                            "Three valid strikes remove posting access.")),
        (L(loc, "Via Discord", "Via Discord"),
         L(loc, "El proceso DMCA de Discord es independiente y puede usarse en paralelo.",
           "Discord's DMCA process is independent and can be used in parallel.")),
    ), "aviso")

    fuentes = DocSpec("fuentes", L(loc, "Fuentes y credito", "Sources and credit"), (
        (L(loc, "Regla", "Rule"),
         L(loc, "Toda publicacion de terceros nombra autor y enlaza la fuente original.",
           "Every third-party post names the author and links the original source.")),
        (L(loc, "Filtraciones", "Leaks"),
         L(loc, "Se etiquetan como leak y se enlaza el muro de pago para poder apoyar.",
           "Labelled as leaks and the paywall linked so buyers can support.")),
        (L(loc, "Correccion", "Correction"),
         L(loc, "Un credito erroneo se corrige a peticion, sin retirar contenido si no hay reclamacion formal.",
           "A wrong credit is fixed on request without removing content absent a formal claim.")),
    ), "aviso")

    ia = DocSpec("ia", L(loc, "Contenido asistido por IA", "AI-assisted content"), (
        (L(loc, "Etiquetado", "Labelling"),
         L(loc, "Se indica cuando una pieza es asistida o generada por IA.",
           "It is stated when a piece is AI-assisted or generated.")),
        (L(loc, "Modelo", "Model"),
         L(loc, "Se anota el modelo cuando se conoce. La omision se corrige a peticion.",
           "The model is noted when known. Omissions are corrected on request.")),
        (L(loc, "Derechos", "Rights"),
         L(loc, "No se reclama propiedad sobre salida de IA mas alla de lo que permita la jurisdiccion.",
           "No ownership is claimed over AI output beyond what jurisdiction allows.")),
    ), "aviso")

    return {
        "reglas": reglas, "empieza": empieza, "edad": edad, "aviso": aviso,
        "privacidad": privacidad, "licencia": licencia, "dmca": dmca,
        "fuentes": fuentes, "ia": ia,
    }


def doc_embed(doc: DocSpec, manifest: Manifest) -> discord.Embed:
    embed = discord.Embed(title=doc.title, color=COLOR_NEUTRAL, description=f"*{_footer(manifest)}*")
    for name, value in doc.fields:
        embed.add_field(name=name[:256], value=value[:1024], inline=False)
    embed.timestamp = dt.datetime.now(dt.timezone.utc)
    return embed


# --- Auditoria ---------------------------------------------------------------


async def compliance_audit(guild: discord.Guild) -> list[Finding]:
    """EN: Checklist of what Discord actually checks. ES: Checklist de lo que Discord mira de verdad."""
    out: list[Finding] = []

    def check(ok: bool, level: str, code: str, message: str, fixable: bool = False) -> None:
        out.append(Finding("pass" if ok else level, code, message, fixable))

    check(guild.rules_channel is not None, "fail", "rules.channel",
          "sin canal de reglas: no hay screening nativo de aceptacion", True)
    check("COMMUNITY" in guild.features, "warn", "guild.community",
          "COMMUNITY desactivada: sin screening, sin anuncios seguibles, sin onboarding")
    check(enum_int(guild.verification_level) >= enum_int(discord.VerificationLevel.high), "fail",
          "guild.verification", "verificacion por debajo de HIGH, expuesto a raids", True)
    check(guild.explicit_content_filter is discord.ContentFilter.all_members, "warn", "guild.filter",
          "filtro de contenido no aplica a todos", True)

    unmarked = [c for c in guild.text_channels if "nsfw" in (c.topic or "").lower() and not c.is_nsfw()]
    check(not unmarked, "fail", "nsfw.marked",
          f"{len(unmarked)} canal(es) mencionan NSFW en el tema sin marcar", True)

    try:
        rules = await api(lambda: guild.fetch_automod_rules(), lane="guild")
        active = [r for r in rules if r.enabled]
        check(len(active) >= 3, "warn", "automod.count", f"solo {len(active)} regla(s) AutoMod activa(s)")
    except discord.HTTPException:
        out.append(Finding("warn", "automod.fetch", "AutoMod no legible"))

    everyone = guild.default_role.permissions
    check(not everyone.administrator, "fail", "everyone.admin", "@everyone tiene Administrator", True)
    check(not everyone.mention_everyone, "warn", "everyone.mention", "@everyone puede mencionar a todos")

    owner_role = discord.utils.get(guild.roles, name="OWNER")
    check(owner_role is not None, "fail", "roles.owner", "falta el rol OWNER", True)
    if owner_role:
        owner_member = guild.get_member(guild.owner_id)
        check(owner_member is not None and owner_role in owner_member.roles, "fail",
              "roles.owner.assigned", "el dueno no tiene el rol OWNER", True)

    check(guild.me.guild_permissions.administrator, "warn", "bot.admin", "el bot no tiene Administrator")
    check(enum_int(guild.mfa_level) >= 1, "warn", "guild.mfa", "MFA para moderacion no activado (manual)")
    check(guild.icon is not None, "info", "guild.icon", "sin icono", True)
    check(guild.afk_channel is not None, "info", "guild.afk", "sin canal AFK", True)

    announcements = [c for c in guild.channels if isinstance(c, discord.TextChannel) and c.is_news()]
    check(bool(announcements), "info", "guild.news", "sin anuncios: pierdes distribucion seguible")

    forums = [c for c in guild.channels if isinstance(c, discord.ForumChannel)]
    check(bool(forums), "info", "guild.forum", "sin foros: la mesa vive en canales planos")

    unused = [r for r in guild.roles if not r.members and not r.managed and not r.is_default()]
    check(len(unused) <= 8, "info", "roles.unused", f"{len(unused)} rol(es) sin miembros")

    docs_found = 0
    for channel in guild.text_channels[:15]:
        with contextlib.suppress(discord.HTTPException):
            for message in await channel.pins():
                if message.embeds:
                    title = (message.embeds[0].title or "").lower()
                    if any(k in title for k in ("privacidad", "aviso legal", "licencia")):
                        docs_found += 1
    check(docs_found >= 2, "warn", "docs.legal", f"{docs_found} documento(s) legal(es) fijado(s)")

    if all(f.level == "pass" for f in out):
        out.append(Finding("pass", "audit", "sin hallazgos"))
    return sort_findings(out)


# --- Auditoria a disco -------------------------------------------------------


class AuditEngine:
    """EN: Own log, longer than Discord's, hash-chained. ES: Registro propio, mas largo, encadenado."""

    def __init__(self) -> None:
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        self._heads: dict[int, str] = {}

    def _path(self, guild_id: int) -> Path:
        return AUDIT_DIR / f"{guild_id}.jsonl"

    def _chain_head(self, guild_id: int) -> str:
        cached = self._heads.get(guild_id)
        if cached is not None:
            return cached
        head = ""
        path = self._path(guild_id)
        if path.exists():
            with contextlib.suppress(OSError):
                with path.open("rb") as handle:
                    handle.seek(0, os.SEEK_END)
                    handle.seek(max(0, handle.tell() - 4096))
                    tail = handle.read().decode("utf-8", "replace").strip().splitlines()
                if tail:
                    with contextlib.suppress(json.JSONDecodeError, KeyError, TypeError):
                        head = str(json.loads(tail[-1])["hash"])
        self._heads[guild_id] = head
        return head

    def append(self, guild_id: int, actor_id: int, action: str, detail: str) -> dict[str, Any]:
        prev = self._chain_head(guild_id)
        digest = hashlib.sha256(
            f"{prev}{guild_id}{actor_id}{action}{detail}{time.time()}".encode()
        ).hexdigest()[:16]
        entry = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "guild": guild_id, "actor": actor_id, "action": action, "detail": detail[:1000],
            "prev": prev, "hash": digest,
        }
        with contextlib.suppress(OSError):
            with self._path(guild_id).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        self._heads[guild_id] = digest
        return entry

    async def log(self, guild: discord.Guild, actor_id: int, action: str, detail: str) -> None:
        await asyncio.to_thread(self.append, guild.id, actor_id, action, detail)
        channel_ids = STORE.get(guild.id, "channel_ids", {}) or {}
        channel_id = channel_ids.get("logs")
        channel = guild.get_channel(channel_id) if channel_id else None
        if channel is None:
            return
        embed = discord.Embed(title=action, color=COLOR_WARN, timestamp=dt.datetime.now(dt.timezone.utc))
        embed.add_field(name="Actor", value=f"<@{actor_id}>" if actor_id else "sistema", inline=True)
        embed.add_field(name="Detalle", value=detail[:1000] or "-", inline=False)
        with contextlib.suppress(discord.HTTPException):
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())


# --- Seguridad ---------------------------------------------------------------


class SecurityEngine:
    """EN: Minimal sidecar, only protects what the builder just created.
    ES: Sidecar minimo, solo protege lo que el builder acaba de crear."""

    def __init__(self, bot: "BuilderBot") -> None:
        self.bot = bot
        self._msg_times: dict[int, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
        self._joins: dict[int, list[float]] = defaultdict(list)
        self._muted: dict[int, set[int]] = defaultdict(set)
        self._tasks: dict[tuple[int, int], asyncio.Task] = {}

    async def aclose(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._tasks.clear()

    async def on_message(self, message: discord.Message) -> None:
        guild = message.guild
        if guild is None or message.author.bot:
            return
        config = STORE.guild(guild.id)
        if not config.get("owner_id"):
            return
        role_ids = config.get("role_ids", {})
        exempt = {role_ids.get("owner"), role_ids.get("admin"), role_ids.get("mod")}
        if any(role.id in exempt for role in message.author.roles):
            return

        now = time.time()
        bucket = self._msg_times[guild.id][message.author.id]
        bucket.append(now)
        recent = [t for t in bucket if now - t < FLOOD_WINDOW]
        self._msg_times[guild.id][message.author.id] = recent
        if len(recent) >= FLOOD_COUNT:
            await self._mute(message, "flood")
            return
        if len([t for t in recent if now - t < SPAM_WINDOW]) >= SPAM_COUNT:
            await self._mute(message, "spam")
            return

        mentions = len(message.mentions) + len(message.role_mentions) + (1 if message.mention_everyone else 0)
        if mentions > MENTION_CAP:
            with contextlib.suppress(discord.HTTPException):
                await message.delete()
            await self._mute(message, "menciones masivas")
            return

        lowered = message.content.lower()
        if any(re.search(pattern, lowered) for pattern in PHISHING_REGEX):
            with contextlib.suppress(discord.HTTPException):
                await message.delete()
            await self.bot.audit.log(guild, message.author.id, "PHISHING", message.content[:180])
            await self._mute(message, "phishing")
            return

        for domain in TRACKER_DOMAINS:
            if domain in lowered:
                with contextlib.suppress(discord.HTTPException):
                    await message.delete()
                await self.bot.audit.log(guild, message.author.id, "TRACKER_LINK", domain)
                await self._mute(message, f"rastreador: {domain}")
                return

        if "discord.com/api/webhooks/" in lowered:
            with contextlib.suppress(discord.HTTPException):
                await message.delete()
            await self.bot.audit.log(guild, message.author.id, "WEBHOOK_BLOCKED", message.channel.name)

    async def _mute(self, message: discord.Message, reason: str) -> None:
        guild = message.guild
        if guild is None:
            return
        member = message.author
        if member.id in self._muted[guild.id]:
            return
        self._muted[guild.id].add(member.id)
        until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=AUTOMUTE_SECONDS)
        with contextlib.suppress(discord.HTTPException):
            await member.timeout(until, reason=f"automute: {reason}")
        await self.bot.audit.log(guild, member.id, "AUTOMUTE", reason)
        with contextlib.suppress(discord.HTTPException):
            await message.channel.send(
                f"{member.mention} silenciado {AUTOMUTE_SECONDS // 60} min ({reason}).",
                delete_after=10, allowed_mentions=discord.AllowedMentions.none(),
            )
        self._tasks[(guild.id, member.id)] = asyncio.create_task(self._unmute_later(guild.id, member))

    async def _unmute_later(self, guild_id: int, member: discord.Member) -> None:
        try:
            await asyncio.sleep(AUTOMUTE_SECONDS)
        finally:
            self._muted[guild_id].discard(member.id)
            self._tasks.pop((guild_id, member.id), None)
            with contextlib.suppress(discord.HTTPException, asyncio.CancelledError):
                await member.timeout(None, reason="automute expirado")

    async def on_join(self, member: discord.Member) -> None:
        guild = member.guild
        config = STORE.guild(guild.id)
        if not config.get("owner_id"):
            return
        now = time.time()
        self._joins[guild.id] = [t for t in self._joins[guild.id] if now - t < JOIN_WINDOW] + [now]
        if len(self._joins[guild.id]) >= JOIN_BURST and not config.get("raid_mode"):
            await self._raid_on(guild)

        member_role = config.get("role_ids", {}).get("member")
        if member_role:
            role = guild.get_role(member_role)
            if role:
                with contextlib.suppress(discord.HTTPException):
                    await member.add_roles(role, reason="miembro nuevo")
        await self.bot.audit.log(guild, member.id, "JOIN", "miembro nuevo")

    async def _raid_on(self, guild: discord.Guild) -> None:
        await STORE.set(guild.id, raid_mode=True)
        with contextlib.suppress(discord.HTTPException, TypeError):
            await guild_edit(guild, verification_level=discord.VerificationLevel.highest, reason="raid")
        await self.bot.audit.log(guild, 0, "RAID_ON", f"{JOIN_BURST} entradas en {JOIN_WINDOW:.0f}s")
        asyncio.create_task(self._raid_off_later(guild))

    async def _raid_off_later(self, guild: discord.Guild) -> None:
        await asyncio.sleep(RAID_AUTOLIFT_SECONDS)
        if not STORE.get(guild.id, "raid_mode"):
            return
        await STORE.set(guild.id, raid_mode=False)
        manifest = stored_manifest(guild.id)
        level = manifest.verification_target if manifest is not None else "high"
        with contextlib.suppress(discord.HTTPException, TypeError):
            await guild_edit(guild, verification_level=VERIFICATION_LEVELS[level], reason="fin de raid")
        await self.bot.audit.log(guild, 0, "RAID_AUTOLIFT", f"{RAID_AUTOLIFT_SECONDS // 60} min")


# =============================================================================
# PANEL -- menu privado, todo a un clic
# =============================================================================

# EN: Per-user state, memory only: a restart simply rebuilds the panel.
# ES: Estado por usuario, solo memoria: un reinicio simplemente rehace el panel.
PANELS: dict[int, dict[str, Any]] = {}


def _blank_state(user_id: int) -> dict[str, Any]:
    """EN: Ready-to-apply initial state. ES: Estado inicial ya aplicable tal cual."""
    return {
        "user_id": user_id,
        "profile": "community",
        "name": "",
        "description": "",
        "locale": DEFAULT_LOCALE,
        "security": "hardened",
        "privacy": "private",
        "verification": "high",
        "afk": True,
        "community": True,
        "onboarding": False,
        "automod": True,
        "docs": True,
        "icon": None,
        "banner": None,
        "show_tree": False,
        "panel": None,
    }


def _state_to_manifest(state: Mapping[str, Any], guild: discord.Guild) -> Manifest:
    name = (state.get("name") or "").strip() or guild.name
    return Manifest(
        profile=str(state["profile"]),
        server_name=name[:LIMIT_NAME],
        description=str(state.get("description", ""))[:LIMIT_DESCRIPTION],
        locale=str(state.get("locale", DEFAULT_LOCALE)),
        security=str(state.get("security", "hardened")),
        privacy=str(state.get("privacy", "private")),
        verification=str(state.get("verification", "high")),
        afk=bool(state.get("afk", True)),
        community=bool(state.get("community", True)),
        onboarding=bool(state.get("onboarding", False)),
        automod=bool(state.get("automod", True)),
        docs=bool(state.get("docs", True)),
        wipe=True,
        icon=state.get("icon"),
        banner=state.get("banner"),
    )


def _yes(value: Any) -> str:
    return "si" if value else "no"


def _panel_embed(state: Mapping[str, Any], guild: discord.Guild) -> discord.Embed:
    """EN: Draw the panel and report problems inline. ES: Dibuja el panel y avisa in situ."""
    manifest = _state_to_manifest(state, guild)
    error: str | None = None
    try:
        manifest.validate()
        plan = make_plan(guild, manifest)
        summary = plan.summary()
        warnings = plan.warnings
    except BuildError as exc:
        error = str(exc)
        summary = "corrige lo marcado"
        warnings = []

    title = f"Constructor: {manifest.server_name}"
    if state.get("show_tree"):
        description = plan_tree(manifest)
    else:
        description = (
            f"{summary}\n\n"
            "Todo listo: pulsa **Aplicar** y escribe el nombre para confirmar. "
            "Cambia perfil, nombre, icono o lo que quieras antes."
        )

    embed = embed_of(title, description, COLOR_FAIL if error else COLOR_INFO)
    embed.add_field(name="Perfil", value=manifest.profile, inline=True)
    embed.add_field(name="Idioma", value=manifest.locale, inline=True)
    embed.add_field(name="Privacidad", value=manifest.privacy, inline=True)
    embed.add_field(name="Seguridad", value=manifest.security, inline=True)
    embed.add_field(name="Verificacion", value=manifest.verification_target, inline=True)
    embed.add_field(name="Icono", value="cargado" if manifest.icon else "sin poner", inline=True)
    embed.add_field(name="Banner", value="cargado" if manifest.banner else "sin poner", inline=True)
    embed.add_field(
        name="Avanzado",
        value=f"afk {_yes(manifest.afk)} | community {_yes(manifest.community)} | "
              f"onboarding {_yes(manifest.onboarding)} | automod {_yes(manifest.automod)} | docs {_yes(manifest.docs)}",
        inline=False,
    )
    if manifest.description:
        embed.add_field(name="Descripcion", value=manifest.description[:500], inline=False)
    if error:
        embed.add_field(name="Corrige", value=error, inline=False)
    for warning in warnings[:4]:
        embed.add_field(name="Aviso", value=warning, inline=False)
    embed.set_footer(text=f"builder {BUILDER_VERSION} | panel privado")
    return embed


class IdentidadModal(discord.ui.Modal):
    def __init__(self, state: Mapping[str, Any]) -> None:
        super().__init__(title="Nombre y descripcion", timeout=600)
        self.name_input = discord.ui.TextInput(
            label="Nombre del servidor", default=str(state.get("name", ""))[:100],
            max_length=LIMIT_NAME, required=False, placeholder="Vacio = nombre actual",
        )
        self.desc_input = discord.ui.TextInput(
            label="Descripcion", default=str(state.get("description", ""))[:500],
            max_length=LIMIT_DESCRIPTION, required=False, style=discord.TextStyle.paragraph,
            placeholder="Se ve en la cabecera del servidor",
        )
        self.add_item(self.name_input)
        self.add_item(self.desc_input)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        state = PANELS.get(interaction.user.id)
        if state is None:
            await interaction.response.send_message("Panel caducado. Usa /menu.", ephemeral=True)
            return
        state["name"] = self.name_input.value.strip()
        state["description"] = self.desc_input.value.strip()
        await _refresh(interaction, state)


class ReglasModal(discord.ui.Modal):
    def __init__(self, state: Mapping[str, Any]) -> None:
        super().__init__(title="Idioma y privacidad", timeout=600)
        self.locale_input = discord.ui.TextInput(
            label="Idioma: en | es | both", default=str(state.get("locale", DEFAULT_LOCALE)), max_length=4,
        )
        self.privacy_input = discord.ui.TextInput(
            label="Privacidad: public | private | locked",
            default=str(state.get("privacy", "private")), max_length=10,
        )
        self.add_item(self.locale_input)
        self.add_item(self.privacy_input)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        state = PANELS.get(interaction.user.id)
        if state is None:
            await interaction.response.send_message("Panel caducado. Usa /menu.", ephemeral=True)
            return
        locale = self.locale_input.value.strip().lower()
        privacy = self.privacy_input.value.strip().lower()
        if locale in LOCALES:
            state["locale"] = locale
        if privacy in PRIVACY_LEVELS:
            state["privacy"] = privacy
        await _refresh(interaction, state)


class AvanzadoModal(discord.ui.Modal):
    def __init__(self, state: Mapping[str, Any]) -> None:
        super().__init__(title="Opciones avanzadas", timeout=600)
        self.fields: dict[str, discord.ui.TextInput] = {}
        for key, label, hint in (
            ("afk", "Canal AFK si/no", "crea un canal AFK y lo configura"),
            ("community", "Activar COMMUNITY si/no", "screening de reglas y anuncios seguibles"),
            ("onboarding", "Onboarding si/no", "preguntas de entrada de Discord"),
            ("automod", "AutoMod si/no", "filtros nativos de spam y phishing"),
            ("docs", "Documentos si/no", "publica reglas, licencia y aviso legal"),
        ):
            item = discord.ui.TextInput(label=label[:45], default=_yes(state.get(key)), max_length=3, placeholder=hint[:100])
            self.fields[key] = item
            self.add_item(item)
        self.security_input = discord.ui.TextInput(
            label="Seguridad: standard | hardened | maximum",
            default=str(state.get("security", "hardened")), max_length=10,
        )
        self.add_item(self.security_input)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        state = PANELS.get(interaction.user.id)
        if state is None:
            await interaction.response.send_message("Panel caducado. Usa /menu.", ephemeral=True)
            return
        for key, item in self.fields.items():
            state[key] = item.value.strip().lower() in ("si", "sí", "s", "yes", "y", "true", "1")
        security = self.security_input.value.strip().lower()
        if security in SECURITY_LEVELS:
            state["security"] = security
        await _refresh(interaction, state)


async def _refresh(interaction: discord.Interaction, state: Mapping[str, Any]) -> None:
    """EN: Redraw in place, keeping the select. ES: Redibuja in situ, conservando el selector."""
    guild = interaction.guild
    if guild is None:
        return
    embed = _panel_embed(state, guild)
    view = PanelView(state)
    if interaction.response.is_done():
        with contextlib.suppress(discord.HTTPException):
            await interaction.edit_original_response(embed=embed, view=view)
        return
    await interaction.response.edit_message(embed=embed, view=view)


async def _simular(interaction: discord.Interaction, state: Mapping[str, Any]) -> None:
    """EN: Dry run: plan, warnings and permissions, zero writes.
    ES: Ensayo: plan, avisos y permisos, cero escrituras."""
    guild = interaction.guild
    if guild is None:
        return
    try:
        manifest = _state_to_manifest(state, guild)
        plan = make_plan(guild, manifest)
    except BuildError as exc:
        await interaction.response.send_message(f"No se puede simular: {exc}", ephemeral=True)
        return

    embed = embed_of("Ensayo (sin tocar nada)", plan.summary(), COLOR_INFO)
    breakdown = plan.breakdown()
    if breakdown:
        embed.add_field(name="Canales por categoria", value="\n".join(breakdown)[:1000], inline=False)
    if plan.warnings:
        embed.add_field(name="Avisos", value="\n".join(plan.warnings)[:1000], inline=False)
    rows = diagnose(guild)
    embed.add_field(
        name="Permisos",
        value="\n".join(f"{'OK' if ok else 'FALTA'} - {text}" for ok, text in rows)[:1000],
        inline=False,
    )
    embed.add_field(name="Escrituras previstas", value=str(plan.total_writes()), inline=True)
    embed.set_footer(text=f"builder {BUILDER_VERSION} | ensayo")
    await interaction.response.send_message(embed=embed, ephemeral=True)


class PanelView(discord.ui.View):
    """EN: Single menu, everything lives here. ES: Menu unico, todo vive aqui."""

    def __init__(self, state: Mapping[str, Any]) -> None:
        super().__init__(timeout=1800)
        # EN: Re-attach the select on every refresh; otherwise any button kills it.
        # ES: Reengancha el selector en cada refresco; si no, cualquier boton lo mata.
        self.add_item(PerfilSelect(state))

    async def _guard(self, interaction: discord.Interaction) -> dict[str, Any] | None:
        state = PANELS.get(interaction.user.id)
        if state is None:
            await interaction.response.send_message(
                "Este panel no es tuyo o ha caducado. Abre el tuyo con /menu.", ephemeral=True,
            )
            return None
        return state

    @discord.ui.button(label="Nombre y descripcion", style=discord.ButtonStyle.primary, row=1)
    async def btn_identidad(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        await interaction.response.send_modal(IdentidadModal(state))

    @discord.ui.button(label="Idioma y privacidad", style=discord.ButtonStyle.primary, row=1)
    async def btn_reglas(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        await interaction.response.send_modal(ReglasModal(state))

    @discord.ui.button(label="Avanzado", style=discord.ButtonStyle.secondary, row=1)
    async def btn_avanzado(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        await interaction.response.send_modal(AvanzadoModal(state))

    @discord.ui.button(label="Verificacion", style=discord.ButtonStyle.secondary, row=2)
    async def btn_verif(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        order = list(VERIFICATION_LEVELS)
        current = str(state.get("verification", "high"))
        state["verification"] = order[(order.index(current) + 1) % len(order)] if current in order else "high"
        await _refresh(interaction, state)

    @discord.ui.button(label="Seguridad", style=discord.ButtonStyle.secondary, row=2)
    async def btn_seguridad(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        order = list(SECURITY_LEVELS)
        current = str(state.get("security", "hardened"))
        state["security"] = order[(order.index(current) + 1) % len(order)] if current in order else "hardened"
        await _refresh(interaction, state)

    @discord.ui.button(label="Icono", style=discord.ButtonStyle.secondary, row=2)
    async def btn_icono(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await _pedir_imagen(interaction, "icon", "icono", "cuadrada, 512x512 o mayor")

    @discord.ui.button(label="Banner", style=discord.ButtonStyle.secondary, row=2)
    async def btn_banner(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await _pedir_imagen(interaction, "banner", "banner", "apaisada, 960x540 o mayor")

    @discord.ui.button(label="Ver arbol", style=discord.ButtonStyle.secondary, row=3)
    async def btn_arbol(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        state["show_tree"] = not state.get("show_tree")
        await _refresh(interaction, state)

    @discord.ui.button(label="Simular", style=discord.ButtonStyle.secondary, row=3)
    async def btn_simular(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        await _simular(interaction, state)

    @discord.ui.button(label="Diagnostico", style=discord.ButtonStyle.secondary, row=3)
    async def btn_diagnostico(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        guild = interaction.guild
        if guild is None:
            return
        rows = diagnose(guild)
        failed = sum(1 for ok, _text in rows if not ok)
        embed = embed_of(
            "Diagnostico",
            "\n".join(f"{'OK' if ok else 'FALTA'} - {text}" for ok, text in rows)[:3900],
            COLOR_FAIL if failed else COLOR_OK,
        )
        embed.set_footer(text=f"builder {BUILDER_VERSION} | diagnostico")
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @discord.ui.button(label="Aplicar", style=discord.ButtonStyle.success, row=4)
    async def btn_aplicar(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = await self._guard(interaction)
        if state is None:
            return
        guild = interaction.guild
        if guild is None:
            return
        try:
            manifest = _state_to_manifest(state, guild)
            manifest.validate()
        except BuildError as exc:
            await interaction.response.send_message(f"Falta algo: {exc}", ephemeral=True)
            return

        async def confirmed(inner: discord.Interaction) -> None:
            await _execute_build(inner, manifest, panel=state.get("panel"))

        await interaction.response.send_modal(
            ConfirmModal("Confirmar borrado y construccion", manifest.server_name, confirmed)
        )

    @discord.ui.button(label="Cancelar", style=discord.ButtonStyle.danger, row=4)
    async def btn_cancelar(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        state = PANELS.pop(interaction.user.id, None)
        if state is None:
            await interaction.response.send_message("Panel ya cerrado.", ephemeral=True)
            return
        await interaction.response.edit_message(content="Panel cerrado.", embed=None, view=None)


class PerfilSelect(discord.ui.Select):
    """EN: Picking a profile reloads that profile's defaults. ES: Elegir perfil recarga sus defaults."""

    def __init__(self, state: Mapping[str, Any]) -> None:
        current = str(state.get("profile", "community"))
        options = [
            discord.SelectOption(
                label=profile_title(key), value=key, description=profile_summary(key)[:100],
                default=(key == current),
            )
            for key in PROFILE_BUILDERS
        ]
        super().__init__(placeholder="Perfil de servidor", options=options, row=0, min_values=1, max_values=1)

    async def callback(self, interaction: discord.Interaction) -> None:
        state = PANELS.get(interaction.user.id)
        if state is None:
            await interaction.response.send_message("Panel caducado. Usa /menu.", ephemeral=True)
            return
        chosen = self.values[0]
        defaults = profile_defaults(chosen)
        state["profile"] = chosen
        # EN: Profile defaults replace the old ones so nothing stale is carried over.
        # ES: Los defaults del perfil sustituyen a los anteriores para no arrastrar nada.
        state["privacy"] = str(defaults.get("privacy", "private"))
        state["security"] = str(defaults.get("security", "hardened"))
        state["verification"] = str(defaults.get("verification", "high"))
        state["afk"] = bool(defaults.get("afk", True))
        state["community"] = bool(defaults.get("community", True))
        state["onboarding"] = bool(defaults.get("onboarding", False))
        await _refresh(interaction, state)


async def _pedir_imagen(interaction: discord.Interaction, slot: str, label: str, hint: str) -> None:
    """EN: Ask for an image, wait for the attachment, repaint the panel with it.
    ES: Pide una imagen, espera el adjunto y repinta el panel con ella puesta."""
    state = PANELS.get(interaction.user.id)
    if state is None:
        await interaction.response.send_message("Panel caducado. Usa /menu.", ephemeral=True)
        return
    channel = interaction.channel
    if channel is None or not isinstance(channel, discord.TextChannel):
        await interaction.response.send_message("Solo funciona en canales de texto.", ephemeral=True)
        return

    await interaction.response.send_message(
        f"Adjunta el {label} en este canal ({hint}). Tienes {ICON_WAIT_SECONDS} s.", ephemeral=True,
    )

    user_id = interaction.user.id

    def check(message: discord.Message) -> bool:
        return message.author.id == user_id and message.channel.id == channel.id and bool(message.attachments)

    try:
        message = await BOT.wait_for("message", check=check, timeout=ICON_WAIT_SECONDS)
    except asyncio.TimeoutError:
        with contextlib.suppress(discord.HTTPException):
            await channel.send(f"Tiempo agotado esperando el {label}.", delete_after=10)
        return

    try:
        data = await _read_attachment(message.attachments[0], label)
    except (BuildError, discord.HTTPException) as exc:
        with contextlib.suppress(discord.HTTPException):
            await channel.send(f"Descartado: {friendly(exc)}", delete_after=12)
        return

    state = PANELS.get(user_id)
    if state is None:
        return
    state[slot] = data

    # EN: The panel is an ephemeral message object: edit it directly, no fetch.
    # ES: El panel es un objeto de mensaje efimero: se edita directo, sin fetch.
    guild = message.guild
    panel = state.get("panel")
    if panel is not None and guild is not None:
        with contextlib.suppress(discord.HTTPException):
            await panel.edit(embed=_panel_embed(state, guild), view=PanelView(state))

    with contextlib.suppress(discord.HTTPException):
        await channel.send(f"{label} cargado ({len(data) // 1024} KB).", delete_after=12)


# --- Confirmacion y ejecucion ------------------------------------------------


class ConfirmModal(discord.ui.Modal):
    def __init__(self, title: str, expected: str, on_confirm: Callable[[discord.Interaction], Awaitable[None]]) -> None:
        super().__init__(title=title[:45], timeout=300)
        self._expected = expected
        self._on_confirm = on_confirm
        self.field_input = discord.ui.TextInput(label=f"Escribe: {expected}"[:45], max_length=100)
        self.add_item(self.field_input)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        if self.field_input.value.strip() != self._expected.strip():
            await interaction.response.send_message("No coincide. Nada ejecutado.", ephemeral=True)
            return
        await self._on_confirm(interaction)


class RetryView(discord.ui.View):
    """EN: One-click retry after a failure. ES: Reintento en un clic tras un fallo."""

    def __init__(self, manifest: Manifest) -> None:
        super().__init__(timeout=1800)
        self._manifest = manifest

    @discord.ui.button(label="Reintentar", style=discord.ButtonStyle.primary)
    async def retry(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        if not _is_owner(interaction):
            await interaction.response.send_message("Solo el owner.", ephemeral=True)
            return
        await _execute_build(interaction, self._manifest)

    @discord.ui.button(label="Ver plan", style=discord.ButtonStyle.secondary)
    async def show(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.send_message(
            embed=embed_of("Plan", plan_tree(self._manifest), COLOR_INFO), ephemeral=True,
        )


async def _deliver_report(
    guild: discord.Guild,
    status: discord.InteractionMessage | None,
    alive: bool,
    embed: discord.Embed,
    user: discord.abc.User,
    channel_ids: Mapping[str, int],
    view: discord.ui.View | None = None,
) -> None:
    """EN: Deliver the report even if the origin channel is gone. ES: Entrega el informe aunque el canal ya no exista."""
    if alive and status is not None:
        with contextlib.suppress(discord.HTTPException):
            await status.edit(content=None, embed=embed, view=view)
            return
    for key in ("logs", "staff", "general", "anuncios", "drops"):
        channel = guild.get_channel(channel_ids.get(key, 0))
        if channel is None or not isinstance(channel, discord.TextChannel):
            continue
        with contextlib.suppress(discord.HTTPException):
            await channel.send(embed=embed, view=view, allowed_mentions=discord.AllowedMentions.none())
            return
    with contextlib.suppress(discord.HTTPException):
        await user.send(embed=embed, view=view)


async def _execute_build(
    interaction: discord.Interaction,
    manifest: Manifest,
    panel: discord.Message | None = None,
) -> None:
    guild = interaction.guild
    if guild is None:
        return

    if interaction.response.is_done():
        status = await interaction.original_response()
    else:
        await interaction.response.defer(ephemeral=True)
        status = await interaction.original_response()

    # EN: Throttled ticker: one edit per ~1.1 s instead of one per step.
    # ES: Ticker con freno: un edit cada ~1,1 s en vez de uno por paso.
    live = {"text": "Iniciando", "alive": True, "done": False}

    async def ticker() -> None:
        while not live["done"]:
            if live["alive"]:
                with contextlib.suppress(discord.HTTPException):
                    await status.edit(content=live["text"][:1900])
            await asyncio.sleep(PROGRESS_INTERVAL)

    async def progress(text: str) -> None:
        live["text"] = text

    tick_task = asyncio.create_task(ticker())
    try:
        ctx = await BOT.executor.run(guild, manifest, interaction.user.id, progress)
    except StageFailure as exc:
        live["done"] = True
        tick_task.cancel()
        await BOT.audit.log(guild, interaction.user.id, "BUILD_FAILED", str(exc))
        stage = str(exc).split("'")[1] if "'" in str(exc) else ""
        hint = STAGE_HINTS.get(stage, "revisa permisos y jerarquia del bot")
        description = f"{exc}\n\nPista: {hint}"
        if exc.rolled_back:
            description += "\n\nSe revirtio al snapshot previo; el servidor quedo como estaba."
        embed = embed_of("Construccion fallida", description[:3900], COLOR_FAIL)
        if exc.steps:
            embed.add_field(name="Ultimos pasos", value="\n".join(exc.steps[-8:])[:1000], inline=False)
        await _deliver_report(guild, status, live["alive"], embed, interaction.user, {}, RetryView(manifest))
        return
    except BuildError as exc:
        live["done"] = True
        tick_task.cancel()
        await BOT.audit.log(guild, interaction.user.id, "BUILD_FAILED", str(exc))
        embed = embed_of("Construccion fallida", str(exc), COLOR_FAIL)
        await _deliver_report(guild, status, live["alive"], embed, interaction.user, {}, RetryView(manifest))
        return
    finally:
        live["done"] = True
        tick_task.cancel()

    findings = await verify(guild, manifest)
    await BOT.audit.log(
        guild, interaction.user.id, "BUILD",
        f"{manifest.profile} | {ctx.writes} escrituras | {ctx.elapsed:.1f}s | "
        f"automod {ctx.automod_count} | omitidos {ctx.skipped}",
    )
    embed = embed_of(f"Construido: {manifest.server_name}", finding_lines(findings), COLOR_OK)
    embed.add_field(name="Duracion", value=f"{ctx.elapsed:.1f}s", inline=True)
    embed.add_field(name="Escrituras", value=str(ctx.writes), inline=True)
    embed.add_field(name="Omitidos", value=str(ctx.skipped), inline=True)
    embed.add_field(name="Pasos", value="\n".join(ctx.steps)[:1000], inline=False)
    embed.set_footer(text=f"builder {BUILDER_VERSION} | {lane_report()}")
    await _deliver_report(guild, status, live["alive"], embed, interaction.user, ctx.channel_ids)

    if panel is not None:
        with contextlib.suppress(discord.HTTPException):
            await panel.delete()


def finding_lines(findings: Iterable[Finding]) -> str:
    marks = {"pass": "[PASA]", "warn": "[AVISO]", "fail": "[FALLA]", "info": "[INFO]"}
    ordered = sort_findings(list(findings))
    return "\n".join(f"{marks.get(f.level, '[INFO]')} {f.code} - {f.message}" for f in ordered)[:3900]


def embed_of(title: str, description: str = "", color: int = COLOR_NEUTRAL) -> discord.Embed:
    embed = discord.Embed(title=title, description=description, color=color)
    embed.timestamp = dt.datetime.now(dt.timezone.utc)
    return embed


async def _read_attachment(attachment: discord.Attachment, label: str) -> bytes:
    content_type = attachment.content_type or ""
    if not content_type.startswith("image/"):
        raise BuildError(f"{label}: se esperaba imagen, llego {content_type or 'desconocido'}")
    if attachment.size > ICON_MAX_BYTES:
        raise BuildError(f"{label}: supera {ICON_MAX_BYTES // (1024 * 1024)} MB")
    return await attachment.read()


# --- Bot ---------------------------------------------------------------------


BOT: "BuilderBot"


def _is_owner(interaction: discord.Interaction) -> bool:
    if interaction.guild is None:
        return False
    owner_id = STORE.get(interaction.guild.id, "owner_id")
    return bool(owner_id) and interaction.user.id == int(owner_id)


def _is_staff(interaction: discord.Interaction) -> bool:
    if interaction.guild is None:
        return False
    if _is_owner(interaction):
        return True
    role_ids = STORE.get(interaction.guild.id, "role_ids", {}) or {}
    staff = {role_ids.get("admin"), role_ids.get("mod")}
    return any(role.id in staff for role in getattr(interaction.user, "roles", ()))


async def _owner_only(interaction: discord.Interaction) -> bool:
    if _is_owner(interaction):
        return True
    await interaction.response.send_message("Solo el owner.", ephemeral=True)
    return False


async def _staff_only(interaction: discord.Interaction) -> bool:
    if _is_staff(interaction):
        return True
    await interaction.response.send_message("Solo staff.", ephemeral=True)
    return False


class BuilderBot(commands.Bot):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.members = True
        intents.message_content = True
        intents.guilds = True
        intents.bans = True
        intents.invites = True
        super().__init__(command_prefix="bb:", intents=intents, help_command=None)
        self.audit = AuditEngine()
        self.security = SecurityEngine(self)
        self.executor = Executor(self)

    async def setup_hook(self) -> None:
        for group in (snapshot_group, mod_group):
            self.tree.add_command(group)
        self.tree.on_error = self._on_tree_error
        with contextlib.suppress(discord.HTTPException):
            await self.tree.sync()

    async def close(self) -> None:
        await self.security.aclose()
        await super().close()

    async def _on_tree_error(self, interaction: discord.Interaction, error: BaseException) -> None:
        if isinstance(error, app_commands.errors.CommandSignatureMismatch):
            log.warning("firma desfasada en %s; resincronizando", interaction.guild_id)
            guild = interaction.guild
            if guild is not None:
                with contextlib.suppress(discord.HTTPException):
                    self.tree.copy_global_to(guild=guild)
                    await self.tree.sync(guild=guild)
            if not interaction.response.is_done():
                with contextlib.suppress(discord.HTTPException):
                    await interaction.response.send_message("Comandos resincronizados. Reintenta.", ephemeral=True)
            return
        log.exception("error en comando", exc_info=error)
        if not interaction.response.is_done():
            with contextlib.suppress(discord.HTTPException):
                await interaction.response.send_message(f"Error: {friendly(error)}", ephemeral=True)

    async def on_ready(self) -> None:
        log.info(
            "en linea como %s (%d guilds) | builder %s por %s",
            self.user, len(self.guilds), BUILDER_VERSION, BUILDER_AUTHOR,
        )
        if AUTO_CLAIM_OWNER:
            for guild in self.guilds:
                await _claim(guild)
        if not getattr(self, "_synced", False):
            for guild in self.guilds:
                with contextlib.suppress(discord.HTTPException):
                    self.tree.copy_global_to(guild=guild)
                    await self.tree.sync(guild=guild)
            self._synced = True
        await self.change_presence(
            activity=discord.Activity(type=discord.ActivityType.watching, name="/menu | /rapido"),
        )

    async def on_message(self, message: discord.Message) -> None:
        await self.security.on_message(message)
        await self.process_commands(message)

    async def on_member_join(self, member: discord.Member) -> None:
        await self.security.on_join(member)

    async def on_member_remove(self, member: discord.Member) -> None:
        await self.audit.log(member.guild, member.id, "LEAVE", str(member))

    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel) -> None:
        await self.audit.log(channel.guild, 0, "CHANNEL_CREATED", channel.name)

    async def on_guild_channel_delete(self, channel: discord.abc.GuildChannel) -> None:
        await self.audit.log(channel.guild, 0, "CHANNEL_DELETED", channel.name)

    async def on_guild_role_create(self, role: discord.Role) -> None:
        await self.audit.log(role.guild, 0, "ROLE_CREATED", role.name)

    async def on_guild_role_delete(self, role: discord.Role) -> None:
        await self.audit.log(role.guild, 0, "ROLE_DELETED", role.name)

    async def on_guild_update(self, before: discord.Guild, after: discord.Guild) -> None:
        if before.name != after.name:
            await self.audit.log(after, 0, "GUILD_RENAMED", f"{before.name} -> {after.name}")

    async def on_webhooks_update(self, channel: discord.abc.GuildChannel) -> None:
        await self.audit.log(channel.guild, 0, "WEBHOOKS_UPDATED", channel.name)

    async def on_guild_join(self, guild: discord.Guild) -> None:
        await _claim(guild)
        owner = guild.get_member(guild.owner_id) or await guild.fetch_owner()
        with contextlib.suppress(discord.HTTPException):
            await owner.send(
                f"Bot Builder instalado en {guild.name}.\n"
                f"1) Escribe /rapido y confirma: servidor listo con un perfil recomendado.\n"
                f"2) O escribe /menu para el panel privado con icono, banner y todos los ajustes.\n"
                f"3) Si algo falla, /auditar te dice que corregir y /deshacer revierte."
            )

    async def on_error(self, event: str, *args: Any, **kwargs: Any) -> None:
        log.exception("error no controlado en %s", event)


BOT = BuilderBot()


async def _claim(guild: discord.Guild) -> None:
    if not STORE.get(guild.id, "owner_id"):
        await STORE.set(guild.id, owner_id=guild.owner_id)


# --- Registro de comandos con localizacion -----------------------------------
#
# EN: CommandTree.command has no name_localizations kwarg, so they are attached
#     to the resulting Command afterwards. Mutating the object before sync is
#     what Discord reads, and it works across every 2.x version.
# ES: CommandTree.command no acepta name_localizations, asi que se adjuntan al
#     Command resultante. Mutar el objeto antes del sync es lo que Discord lee,
#     y funciona en todas las versiones 2.x.


def _localize(obj: Any, name_es: str, name_en: str, desc_es: str, desc_en: str) -> None:
    with contextlib.suppress(AttributeError):
        obj.name_localizations = _l10n(name_es, name_en)
    with contextlib.suppress(AttributeError):
        obj.description_localizations = _l10n(desc_es, desc_en)


def _register(
    container: Any,
    name: str,
    desc_es: str,
    desc_en: str,
    name_en: str | None = None,
) -> Callable[[Callable[..., Any]], Any]:
    def outer(func: Callable[..., Any]) -> Any:
        command = container.command(name=name, description=desc_es)(func)
        _localize(command, name, name_en or name, desc_es, desc_en)
        return command

    return outer


def _cmd(name: str, desc_es: str, desc_en: str, name_en: str | None = None) -> Callable[[Callable[..., Any]], Any]:
    return _register(BOT.tree, name, desc_es, desc_en, name_en)


def _sub(
    group: app_commands.Group,
    name: str,
    desc_es: str,
    desc_en: str,
    name_en: str | None = None,
) -> Callable[[Callable[..., Any]], Any]:
    return _register(group, name, desc_es, desc_en, name_en)


# EN: Defined BEFORE the decorators that reference it: autocomplete is evaluated
#     at import time, so a later definition is a guaranteed NameError.
# ES: Definida ANTES de los decoradores que la usan: el autocompletado se evalua
#     al importar, asi que definirla despues es NameError garantizado.
async def _profile_autocomplete(
    interaction: discord.Interaction, current: str
) -> list[app_commands.Choice[str]]:
    needle = current.lower()
    matches = [
        app_commands.Choice(
            name=f"{profile_title(key)} - {profile_summary(key)}"[:100],
            value=key,
        )
        for key in PROFILE_BUILDERS
        if needle in key.lower() or needle in profile_title(key).lower()
    ]
    return matches[:25]


def _quick_manifest(profile: str, name: str) -> Manifest:
    """EN: Manifest with the profile defaults, ready to confirm. ES: Manifiesto con defaults, listo."""
    defaults = profile_defaults(profile)
    manifest = Manifest(
        profile=profile, server_name=name[:LIMIT_NAME],
        security=str(defaults.get("security", "hardened")),
        privacy=str(defaults.get("privacy", "private")),
        verification=str(defaults.get("verification", "high")),
        community=bool(defaults.get("community", True)),
        onboarding=bool(defaults.get("onboarding", False)),
        afk=bool(defaults.get("afk", True)),
        wipe=True,
    )
    manifest.validate()
    return manifest


@_cmd(
    "rapido",
    "Construir ya con un perfil recomendado. Un comando y confirmar",
    "Build right away with a recommended profile. One command and confirm",
    name_en="quick",
)
@app_commands.describe(perfil="Perfil recomendado (por defecto community)", nombre="Nombre final del servidor")
@app_commands.autocomplete(perfil=_profile_autocomplete)
async def rapido_cmd(
    interaction: discord.Interaction, perfil: str = "community", nombre: str | None = None
) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    if perfil not in PROFILE_BUILDERS:
        await interaction.response.send_message(f"Perfil desconocido: {', '.join(PROFILE_BUILDERS)}", ephemeral=True)
        return
    try:
        manifest = _quick_manifest(perfil, nombre or guild.name)
    except BuildError as exc:
        await interaction.response.send_message(f"Entrada invalida: {exc}", ephemeral=True)
        return

    async def confirmed(inner: discord.Interaction) -> None:
        await _execute_build(inner, manifest)

    await interaction.response.send_modal(
        ConfirmModal("Confirmar construccion rapida", manifest.server_name, confirmed)
    )


@_cmd(
    "menu",
    "Abre el panel privado de construccion",
    "Open the private build panel",
)
@app_commands.describe(perfil="Perfil para construir directo, sin panel", nombre="Nombre del servidor")
@app_commands.autocomplete(perfil=_profile_autocomplete)
async def menu_cmd(interaction: discord.Interaction, perfil: str | None = None, nombre: str | None = None) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return

    # EN: Shortcut: a profile argument skips the panel entirely.
    # ES: Atajo: un perfil como argumento se salta el panel entero.
    if perfil is not None:
        if perfil not in PROFILE_BUILDERS:
            await interaction.response.send_message(f"Perfil desconocido: {', '.join(PROFILE_BUILDERS)}", ephemeral=True)
            return
        try:
            manifest = _quick_manifest(perfil, nombre or guild.name)
        except BuildError as exc:
            await interaction.response.send_message(f"Entrada invalida: {exc}", ephemeral=True)
            return
        await _execute_build(interaction, manifest)
        return

    # EN: Ephemeral panel: the channel stays clean.
    # ES: Panel efimero: el canal queda limpio.
    state = _blank_state(interaction.user.id)
    state["name"] = guild.name
    PANELS[interaction.user.id] = state

    await interaction.response.send_message(embed=_panel_embed(state, guild), view=PanelView(state), ephemeral=True)
    state["panel"] = await interaction.original_response()


@_cmd(
    "plan",
    "Ver el arbol de un perfil sin tocar nada",
    "Preview a profile tree, touching nothing",
)
@app_commands.describe(perfil="Perfil", nombre="Nombre del servidor")
@app_commands.autocomplete(perfil=_profile_autocomplete)
async def plan_cmd(interaction: discord.Interaction, perfil: str, nombre: str | None = None) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    try:
        manifest = Manifest(profile=perfil, server_name=(nombre or guild.name)[:100])
        manifest.validate()
    except BuildError as exc:
        await interaction.response.send_message(f"Entrada invalida: {exc}", ephemeral=True)
        return
    await interaction.response.send_message(
        embed=embed_of(f"Arbol: {manifest.server_name}", plan_tree(manifest), COLOR_INFO), ephemeral=True,
    )


@_cmd(
    "perfiles",
    "Listar los perfiles disponibles",
    "List the available profiles",
    name_en="profiles",
)
async def perfiles_cmd(interaction: discord.Interaction) -> None:
    lines = [f"{k} - {profile_summary(k)}" for k in PROFILE_BUILDERS]
    await interaction.response.send_message(embed=embed_of("Perfiles", "\n".join(lines)[:3900]), ephemeral=True)


@_cmd(
    "perfil",
    "Ver la estructura completa de un perfil",
    "Show a profile's full structure",
    name_en="profile",
)
@app_commands.describe(clave="Clave del perfil")
@app_commands.autocomplete(clave=_profile_autocomplete)
async def perfil_cmd(interaction: discord.Interaction, clave: str) -> None:
    if clave not in PROFILE_BUILDERS:
        await interaction.response.send_message(f"Clave desconocida: {', '.join(PROFILE_BUILDERS)}", ephemeral=True)
        return
    profile = PROFILE_BUILDERS[clave]("both", "Servidor")
    embed = embed_of(profile.title, profile.summary, COLOR_INFO)
    for category in profile.categories:
        embed.add_field(
            name=f"{category.name} [{category.access}]",
            value="\n".join(f"- {c.name} ({c.kind}{', nsfw' if c.nsfw else ''})" for c in category.channels) or "-",
            inline=False,
        )
    embed.add_field(name="Roles", value=", ".join(r.name for r in profile.roles), inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@_cmd(
    "rehacer",
    "Reaplicar la configuracion guardada sin borrar nada",
    "Reapply the saved config without wiping",
    name_en="redo",
)
@app_commands.describe(
    nombre="Nuevo nombre", descripcion="Nueva descripcion", idioma="en | es | both",
    privacidad="public | private | locked", seguridad="standard | hardened | maximum",
)
async def rehacer_cmd(
    interaction: discord.Interaction,
    nombre: str | None = None,
    descripcion: str | None = None,
    idioma: str | None = None,
    privacidad: str | None = None,
    seguridad: str | None = None,
) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    config = STORE.guild(guild.id)
    base = stored_manifest(guild.id)
    if base is None:
        if not config.get("profile"):
            await interaction.response.send_message("Nada construido. Usa /menu o /rapido.", ephemeral=True)
            return
        base = Manifest(profile=str(config["profile"]), server_name=config.get("server_name", guild.name))

    try:
        manifest = replace(
            base,
            server_name=(nombre or base.server_name or guild.name)[:100],
            description=(descripcion if descripcion is not None else base.description)[:LIMIT_DESCRIPTION],
            locale=(idioma or base.locale),
            privacy=(privacidad or base.privacy),
            security=(seguridad or base.security),
            wipe=False,
        )
        manifest.validate()
    except BuildError as exc:
        await interaction.response.send_message(f"Entrada invalida: {exc}", ephemeral=True)
        return
    await _execute_build(interaction, manifest)


@_cmd(
    "estado",
    "Mostrar la configuracion guardada",
    "Show the saved configuration",
    name_en="status",
)
async def estado_cmd(interaction: discord.Interaction) -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    config = STORE.guild(guild.id)
    embed = embed_of("Estado")
    embed.add_field(name="Perfil", value=config.get("profile", "-"), inline=True)
    embed.add_field(name="Version", value=config.get("version", "-"), inline=True)
    embed.add_field(name="Construido", value=str(config.get("built_at", "-"))[:19], inline=True)
    embed.add_field(name="Verificacion", value=config.get("verification", "-"), inline=True)
    embed.add_field(name="Seguridad", value=config.get("security", "-"), inline=True)
    embed.add_field(name="Privacidad", value=config.get("privacy", "-"), inline=True)
    embed.add_field(name="Raid mode", value="on" if config.get("raid_mode") else "off", inline=True)
    embed.add_field(name="Roles", value=str(len(config.get("role_ids", {}))), inline=True)
    embed.add_field(name="Canales", value=str(len(config.get("channel_ids", {}))), inline=True)
    embed.add_field(name="AutoMod", value=str(config.get("automod", 0)), inline=True)
    embed.add_field(name="Omitidos", value=str(config.get("skipped", 0)), inline=True)
    embed.add_field(name="Icono", value="si" if guild.icon else "no", inline=True)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@_cmd(
    "deshacer",
    "Restaurar el snapshot mas reciente",
    "Restore the most recent snapshot",
    name_en="undo",
)
async def deshacer_cmd(interaction: discord.Interaction) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    path = latest_snapshot(guild.id)
    if path is None:
        await interaction.response.send_message("Sin snapshots.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    try:
        await restore_snapshot(guild, path, BOT.audit, interaction.user.id)
    except BuildError as exc:
        await interaction.followup.send(f"Fallo: {exc}", ephemeral=True)
        return
    with contextlib.suppress(discord.HTTPException):
        await interaction.followup.send(f"Restaurado desde {path.name}.", ephemeral=True)


@_cmd(
    "exportar",
    "Descargar la configuracion guardada en JSON",
    "Download the saved config as JSON",
    name_en="export",
)
async def exportar_cmd(interaction: discord.Interaction) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    payload = STORE.get(guild.id, "manifest")
    if not isinstance(payload, dict):
        manifest = stored_manifest(guild.id)
        if manifest is None:
            await interaction.response.send_message("Nada guardado.", ephemeral=True)
            return
        payload = manifest_to_json(manifest)
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = EXPORT_DIR / f"{guild.id}-{int(time.time())}.json"
    await asyncio.to_thread(path.write_text, json.dumps(payload, indent=2, ensure_ascii=False), "utf-8")
    await BOT.audit.log(guild, interaction.user.id, "EXPORT", path.name)
    await interaction.response.send_message(
        file=discord.File(path, filename=f"manifest-{guild.id}.json"), ephemeral=True,
    )


@_cmd(
    "importar",
    "Aplicar un manifiesto JSON exportado",
    "Apply an exported JSON manifest",
    name_en="import",
)
@app_commands.describe(fichero="JSON de /exportar")
async def importar_cmd(interaction: discord.Interaction, fichero: discord.Attachment) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    if fichero.size > 4 * 1024 * 1024:
        await interaction.response.send_message("Fichero demasiado grande.", ephemeral=True)
        return
    raw = await fichero.read()
    try:
        payload = json.loads(raw.decode("utf-8"))
        manifest = manifest_from_json(payload, wipe=True)
        manifest.validate()
    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, ValueError, BuildError) as exc:
        await interaction.response.send_message(f"Manifiesto invalido: {exc}", ephemeral=True)
        return
    await _execute_build(interaction, manifest)


class RepairView(discord.ui.View):
    def __init__(self, findings: Sequence[Finding], manifest: Manifest | None) -> None:
        super().__init__(timeout=600)
        self._findings = findings
        self._manifest = manifest

    @discord.ui.button(label="Reparar", style=discord.ButtonStyle.primary)
    async def repair(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        guild = interaction.guild
        if guild is None:
            return
        if not _is_owner(interaction):
            await interaction.response.send_message("Solo el owner.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        done = await repair(guild, self._findings, self._manifest)
        await BOT.audit.log(guild, interaction.user.id, "REPAIR", " | ".join(done))
        await interaction.followup.send("\n".join(f"- {line}" for line in done), ephemeral=True)


@_cmd(
    "auditar",
    "Auditar cumplimiento y huecos estructurales",
    "Audit compliance and structural gaps",
    name_en="audit",
)
async def auditar_cmd(interaction: discord.Interaction) -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    findings = await compliance_audit(guild)
    manifest = stored_manifest(guild.id)
    if manifest is not None:
        findings.extend(await verify(guild, manifest))
    findings = sort_findings(findings)
    failed = sum(1 for f in findings if f.level == "fail")
    await BOT.audit.log(guild, interaction.user.id, "AUDIT", f"{failed} fallos")
    view = RepairView(findings, manifest) if any(f.fixable for f in findings) else None
    await interaction.response.send_message(
        embed=embed_of("Auditoria", finding_lines(findings), COLOR_FAIL if failed else COLOR_OK),
        view=view, ephemeral=True,
    )


@_cmd(
    "reparar",
    "Aplicar los arreglos automaticos disponibles",
    "Apply the available automatic fixes",
    name_en="repair",
)
async def reparar_cmd(interaction: discord.Interaction) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    await interaction.response.defer(ephemeral=True)
    findings = await compliance_audit(guild)
    done = await repair(guild, findings, stored_manifest(guild.id))
    await BOT.audit.log(guild, interaction.user.id, "REPAIR", " | ".join(done))
    await interaction.followup.send("\n".join(f"- {line}" for line in done), ephemeral=True)


@_cmd(
    "dossier",
    "Dossier legal y huecos estructurales",
    "Legal dossier and structural gaps",
)
async def dossier_cmd(interaction: discord.Interaction) -> None:
    if not await _staff_only(interaction):
        return
    await interaction.response.send_message(
        embed=embed_of("Dossier legal", loophole_report()[:3900], COLOR_INFO), ephemeral=True,
    )


@_cmd(
    "docs",
    "Republicar un documento de politica",
    "Republish a policy document",
)
@app_commands.describe(clave="reglas | empieza | edad | aviso | privacidad | licencia | dmca | fuentes | ia")
async def docs_cmd(interaction: discord.Interaction, clave: str) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    config = STORE.guild(guild.id)
    manifest = stored_manifest(guild.id) or Manifest(
        profile="minimal", server_name=config.get("server_name", guild.name),
        locale=config.get("locale", DEFAULT_LOCALE),
    )
    catalogue = build_docs(manifest, config.get("owner_id", guild.owner_id))
    doc = catalogue.get(clave)
    if doc is None:
        await interaction.response.send_message(f"Clave desconocida: {', '.join(catalogue)}", ephemeral=True)
        return
    channel_ids = config.get("channel_ids", {}) or {}
    target_key = doc.channel_key if doc.channel_key in channel_ids else "reglas"
    channel = guild.get_channel(channel_ids.get(target_key, 0))
    if channel is None:
        await interaction.response.send_message("Canal destino inexistente.", ephemeral=True)
        return
    message = await channel.send(embed=doc_embed(doc, manifest))
    with contextlib.suppress(discord.HTTPException):
        await message.pin(reason="politica")
    await interaction.response.send_message(f"Publicado en {channel.mention}.", ephemeral=True)


@_cmd(
    "rol",
    "Dar o quitar un rol a un miembro",
    "Give or remove a role from a member",
    name_en="role",
)
@app_commands.describe(miembro="Objetivo", nombre="OWNER | ADMIN | MOD | MEMBER u otro", quitar="Quitar en vez de dar")
async def rol_cmd(interaction: discord.Interaction, miembro: discord.Member, nombre: str, quitar: bool = False) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    target = discord.utils.get(guild.roles, name=nombre.upper())
    if target is None:
        await interaction.response.send_message("Rol inexistente.", ephemeral=True)
        return
    if quitar:
        if target not in miembro.roles:
            await interaction.response.send_message("No tiene ese rol.", ephemeral=True)
            return
        await miembro.remove_roles(target, reason=str(interaction.user))
        await BOT.audit.log(guild, interaction.user.id, "ACCESS_REVOKED", f"{miembro} -/-> {target.name}")
        await interaction.response.send_message(f"{target.name} retirado de {miembro.mention}.")
        return
    try:
        await miembro.add_roles(target, reason=str(interaction.user))
    except discord.Forbidden:
        await interaction.response.send_message("No puedo asignar; revisa jerarquia.", ephemeral=True)
        return
    await BOT.audit.log(guild, interaction.user.id, "ACCESS_GRANTED", f"{miembro} <- {target.name}")
    await interaction.response.send_message(f"{target.name} dado a {miembro.mention}.")


@_cmd(
    "sync",
    "Forzar resincronizacion de comandos",
    "Force command resync",
)
async def sync_cmd(interaction: discord.Interaction) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    await interaction.response.defer(ephemeral=True)
    try:
        BOT.tree.copy_global_to(guild=guild)
        synced = await BOT.tree.sync(guild=guild)
        await interaction.followup.send(f"Resincronizados {len(synced)} comandos.", ephemeral=True)
    except discord.HTTPException as exc:
        await interaction.followup.send(f"Fallo: {friendly(exc)}", ephemeral=True)


@_cmd(
    "ayuda",
    "Comandos y arranque en tres pasos",
    "Commands and the three-step start",
    name_en="help",
)
async def ayuda_cmd(interaction: discord.Interaction) -> None:
    embed = embed_of(
        "Comandos",
        "1) `/rapido` y confirma: servidor listo con un perfil recomendado.\n"
        "2) `/menu` para el panel privado con icono, banner y todo lo demas.\n"
        "3) `/auditar` para revisar y `/deshacer` para revertir.",
        COLOR_INFO,
    )
    embed.add_field(name="/menu", value="Panel privado completo: perfil, nombre, icono, banner y opciones", inline=False)
    embed.add_field(name="/menu perfil:x", value="Atajo: construye directo sin panel", inline=False)
    embed.add_field(name="/plan | /perfil | /perfiles", value="Explorar antes de construir", inline=False)
    embed.add_field(name="/rehacer", value="Reaplicar lo guardado con cambios, sin borrar", inline=False)
    embed.add_field(name="/deshacer | /exportar | /importar", value="Revertir y portar", inline=False)
    embed.add_field(name="/auditar | /reparar | /dossier", value="Cumplimiento y huecos", inline=False)
    embed.add_field(name="/docs | /rol | /estado", value="Documentos, roles y estado", inline=False)
    embed.add_field(name="/snapshot crear|listar|restaurar", value="Puntos de retorno", inline=False)
    embed.add_field(name="/mod mutear|desmutear|expulsar|banear|purgar|slowmode|lockdown", value="Moderacion", inline=False)
    embed.set_footer(text=f"builder {BUILDER_VERSION}")
    await interaction.response.send_message(embed=embed, ephemeral=True)


# --- Grupos ------------------------------------------------------------------


snapshot_group = app_commands.Group(name="snapshot", description="Puntos de retorno estructurales")
_localize(snapshot_group, "instantanea", "snapshot", "Puntos de retorno estructurales", "Structural restore points")

mod_group = app_commands.Group(name="mod", description="Moderacion minima")
_localize(mod_group, "mod", "mod", "Moderacion minima", "Minimal moderation")


@_sub(snapshot_group, "crear", "Guardar snapshot", "Save a snapshot", name_en="create")
async def snapshot_create(interaction: discord.Interaction) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    path = await take_snapshot(guild, reason=f"manual {interaction.user.id}")
    await BOT.audit.log(guild, interaction.user.id, "SNAPSHOT", path.name)
    await interaction.response.send_message(f"Guardado {path.name}.", ephemeral=True)


@_sub(snapshot_group, "listar", "Listar snapshots", "List snapshots", name_en="list")
async def snapshot_list(interaction: discord.Interaction) -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    files = sorted(SNAPSHOT_DIR.glob(f"{guild.id}-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:20]
    if not files:
        await interaction.response.send_message("Sin snapshots.", ephemeral=True)
        return
    await interaction.response.send_message(
        embed=embed_of("Snapshots", "\n".join(f.name for f in files)), ephemeral=True,
    )


@_sub(snapshot_group, "restaurar", "Restaurar por nombre", "Restore by name", name_en="restore")
async def snapshot_restore(interaction: discord.Interaction, nombre: str) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    path = resolve_snapshot(nombre)
    if path is None:
        await interaction.response.send_message("No encontrado.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    try:
        await restore_snapshot(guild, path, BOT.audit, interaction.user.id)
    except BuildError as exc:
        await interaction.followup.send(f"Fallo: {exc}", ephemeral=True)
        return
    with contextlib.suppress(discord.HTTPException):
        await interaction.followup.send("Restaurado.", ephemeral=True)


@_sub(mod_group, "mutear", "Silenciar temporalmente", "Temporarily mute", name_en="mute")
async def mod_mute(interaction: discord.Interaction, miembro: discord.Member, minutos: int = 5, motivo: str = "-") -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    minutos = max(1, min(minutos, 40320))
    until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutos)
    try:
        await miembro.timeout(until, reason=f"{interaction.user}: {motivo}")
    except discord.Forbidden:
        await interaction.response.send_message("No puedo silenciar.", ephemeral=True)
        return
    await BOT.audit.log(guild, interaction.user.id, "MUTE", f"{miembro} {minutos}m: {motivo}")
    await interaction.response.send_message(f"{miembro.mention} silenciado {minutos}m.")


@_sub(mod_group, "desmutear", "Quitar silencio", "Remove mute", name_en="unmute")
async def mod_unmute(interaction: discord.Interaction, miembro: discord.Member) -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    await miembro.timeout(None, reason=str(interaction.user))
    await BOT.audit.log(guild, interaction.user.id, "UNMUTE", str(miembro))
    await interaction.response.send_message(f"{miembro.mention} libre.")


@_sub(mod_group, "expulsar", "Expulsar", "Kick", name_en="kick")
async def mod_kick(interaction: discord.Interaction, miembro: discord.Member, motivo: str = "-") -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    try:
        await miembro.kick(reason=f"{interaction.user}: {motivo}")
    except discord.Forbidden:
        await interaction.response.send_message("No puedo expulsar.", ephemeral=True)
        return
    await BOT.audit.log(guild, interaction.user.id, "KICK", f"{miembro}: {motivo}")
    await interaction.response.send_message(f"{miembro} expulsado.")


@_sub(mod_group, "banear", "Banear", "Ban", name_en="ban")
async def mod_ban(interaction: discord.Interaction, miembro: discord.Member, dias: int = 1, motivo: str = "-") -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    dias = max(0, min(dias, 7))
    try:
        await miembro.ban(reason=f"{interaction.user}: {motivo}", delete_message_seconds=dias * 86400)
    except discord.Forbidden:
        await interaction.response.send_message("No puedo banear.", ephemeral=True)
        return
    await BOT.audit.log(guild, interaction.user.id, "BAN", f"{miembro}: {motivo}")
    await interaction.response.send_message(f"{miembro} baneado.")


@_sub(mod_group, "purgar", "Borrar mensajes en bloque", "Bulk delete messages", name_en="purge")
async def mod_purge(interaction: discord.Interaction, cantidad: int) -> None:
    if not await _staff_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    channel = interaction.channel
    if not isinstance(channel, discord.TextChannel):
        await interaction.response.send_message("Solo texto.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    deleted = await channel.purge(limit=max(1, min(cantidad, 100)))
    await BOT.audit.log(guild, interaction.user.id, "PURGE", f"{channel.name}: {len(deleted)}")
    await interaction.followup.send(f"Borrados {len(deleted)}.", ephemeral=True)


@_sub(mod_group, "slowmode", "Fijar slowmode", "Set slowmode", name_en="slowmode")
async def mod_slowmode(interaction: discord.Interaction, segundos: int) -> None:
    if not await _staff_only(interaction):
        return
    channel = interaction.channel
    if not isinstance(channel, discord.TextChannel):
        await interaction.response.send_message("Solo texto.", ephemeral=True)
        return
    segundos = max(0, min(segundos, LIMIT_SLOWMODE))
    await channel.edit(slowmode_delay=segundos, reason=str(interaction.user))
    await interaction.response.send_message(f"Slowmode {segundos}s.")


@_sub(mod_group, "lockdown", "Activar o desactivar modo raid", "Toggle raid mode", name_en="lockdown")
async def mod_lockdown(interaction: discord.Interaction, estado: str) -> None:
    if not await _owner_only(interaction):
        return
    guild = interaction.guild
    if guild is None:
        return
    if estado.lower() == "on":
        await BOT.security._raid_on(guild)
        await interaction.response.send_message("Modo raid activo.")
    else:
        await STORE.set(guild.id, raid_mode=False)
        manifest = stored_manifest(guild.id)
        level = manifest.verification_target if manifest is not None else "high"
        with contextlib.suppress(discord.HTTPException, TypeError):
            await guild_edit(guild, verification_level=VERIFICATION_LEVELS[level], reason="fin de lockdown")
        await BOT.audit.log(guild, interaction.user.id, "RAID_OFF", "manual")
        await interaction.response.send_message("Modo raid desactivado.")


# --- Arranque ----------------------------------------------------------------


def _token_ok(token: str) -> bool:
    return bool(token) and "." in token and len(token) > 50


class _FakeRole:
    """EN: discord.Role stand-in for offline tests. ES: Sustituto de discord.Role para pruebas."""

    __slots__ = ("id",)

    def __init__(self, rid: int) -> None:
        self.id = rid


def _selftest() -> list[str]:
    """EN: Pure checks: profiles, serialization, overwrites, pacer, signatures, localizations, UI.
    ES: Comprobaciones puras: perfiles, serializacion, overwrites, pacer, firmas, localizaciones, UI."""
    problems: list[str] = []

    ids = RoleIds(_FakeRole(0))  # type: ignore[arg-type]
    ids.owner = _FakeRole(1)  # type: ignore[assignment]
    ids.admin = _FakeRole(2)  # type: ignore[assignment]
    ids.mod = _FakeRole(3)  # type: ignore[assignment]
    ids.member = _FakeRole(4)  # type: ignore[assignment]
    ids.muted = _FakeRole(5)  # type: ignore[assignment]
    ids.extras.append(_FakeRole(6))  # type: ignore[arg-type]

    for access in sorted(ACCESS_KNOWN | {"snapshot", "modo-desconocido"}):
        try:
            if not build_overwrites(access, ids):
                problems.append(f"overwrites vacios para '{access}'")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"overwrites '{access}': {exc}")

    try:
        plain = {ids.everyone: discord.PermissionOverwrite(view_channel=False)}
        same = {ids.everyone: discord.PermissionOverwrite(view_channel=False)}
        other = {ids.everyone: discord.PermissionOverwrite(view_channel=True)}
        if not same_overwrites(plain, same):
            problems.append("same_overwrites no detecta mapas iguales")
        if same_overwrites(plain, other):
            problems.append("same_overwrites no detecta mapas distintos")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"same_overwrites: {exc}")

    if target_verification("none", "maximum") != "highest":
        problems.append("el suelo de seguridad no eleva la verificacion")

    try:
        pacer = AdaptivePacer(0.05, 2.0, 4)
        base = pacer.interval
        pacer.on_throttle(1.0)
        if pacer.interval <= base:
            problems.append("el pacer no frena ante 429")
        for _ in range(24):
            pacer.on_success()
        if pacer.interval >= 2.0:
            problems.append("el pacer no se recupera tras exitos")
        if pacer.interval < 0.05:
            problems.append("el pacer baja del minimo")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"pacer: {exc}")

    for key in PROFILE_BUILDERS:
        for loc in LOCALES:
            try:
                manifest = Manifest(profile=key, server_name="Prueba", locale=loc, wipe=True)
                manifest.validate()
                manifest.resolve()
                payload = json.loads(json.dumps(manifest_to_json(manifest)))
                manifest_from_json(payload).validate()
            except Exception as exc:  # noqa: BLE001
                problems.append(f"perfil '{key}/{loc}': {exc}")

    try:
        if "topic" in _accepted(discord.Guild.create_stage_channel):
            problems.append("create_stage_channel acepta topic: revisar _create_channel")
        if "topic" in _filter_kwargs(discord.Guild.create_stage_channel, {"topic": "x"}):
            problems.append("_filter_kwargs deja pasar topic a create_stage_channel")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"firmas no inspeccionables: {exc}")

    # EN: Every command must carry localizations, whatever the discord.py version.
    # ES: Todo comando debe llevar localizaciones, sea cual sea la version.
    objects: list[Any] = list(BOT.tree.get_commands())
    objects.extend([snapshot_group, mod_group])
    objects.extend(snapshot_group.commands)
    objects.extend(mod_group.commands)
    for obj in objects:
        if not getattr(obj, "name_localizations", None):
            problems.append(f"comando sin localizacion: {getattr(obj, 'qualified_name', obj)}")
        if not getattr(obj, "description_localizations", None):
            problems.append(f"comando sin descripcion localizada: {getattr(obj, 'qualified_name', obj)}")

    # EN: Author name must not leak into any panel.
    # ES: El nombre del autor no debe filtrarse a ningun panel.
    try:
        sample = Manifest(profile="minimal", server_name="Prueba")
        if BUILDER_AUTHOR in _footer(sample):
            problems.append("el pie del documento incluye el nombre del autor")
        if BUILDER_AUTHOR in doc_embed(build_docs(sample, 1)["reglas"], sample).footer.text:
            problems.append("el pie del embed legal incluye el nombre del autor")
        if BUILDER_AUTHOR in embed_of("x", "y").footer.text and BUILDER_AUTHOR:
            pass  # embed_of no fija pie: correcto que no aparezca
    except Exception as exc:  # noqa: BLE001
        problems.append(f"pies de panel: {exc}")

    try:
        order = [Finding("info", "a", ""), Finding("fail", "b", ""), Finding("warn", "c", "")]
        if [f.level for f in sort_findings(order)] != ["fail", "warn", "info"]:
            problems.append("sort_findings no ordena por gravedad")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"sort_findings: {exc}")

    return problems


def _check() -> int:
    print(f"{BUILDER_NAME} {BUILDER_VERSION} por {BUILDER_AUTHOR} | {BUILDER_REPO}")
    print(f"python {sys.version.split()[0]} | discord.py {discord.__version__}")
    print(
        "Guild.edit: "
        f"default_notifications={'default_notifications' in GUILD_EDIT_PARAMS} "
        f"afk_channel={'afk_channel' in GUILD_EDIT_PARAMS} icon={'icon' in GUILD_EDIT_PARAMS} "
        f"system_channel_flags={'system_channel_flags' in GUILD_EDIT_PARAMS} "
        f"community={'community' in GUILD_EDIT_PARAMS} features={'features' in GUILD_EDIT_PARAMS}"
    )
    print(f"create_stage_channel acepta topic: {'topic' in _accepted(discord.Guild.create_stage_channel)}")
    print(f"automod harmful_link usable: {HARMFUL_LINK_USABLE}")
    print(f"locale espanol resuelto: {SPANISH_LOCALE!r}")
    print(f"AutoModTrigger: {hasattr(discord, 'AutoModTrigger')} | Onboarding: {hasattr(discord, 'OnboardingPrompt')}")
    print(f"comandos registrados: {len(BOT.tree.get_commands()) + 2}")

    problems = 0
    if sys.version_info[:2] < MIN_PYTHON:
        print("FALLA: python antiguo")
        problems += 1
    if discord.version_info[:3] < MIN_DISCORD:
        print("FALLA: discord.py antiguo")
        problems += 1
    if not _token_ok(TOKEN):
        print("FALLA: TOKEN vacio o mal formado")
        problems += 1

    selftest = _selftest()
    if selftest:
        print(f"FALLA: {len(selftest)} comprobacion(es) interna(s)")
        for line in selftest:
            print(f"  - {line}")
        problems += 1
    else:
        print("Autotest interno: OK")

    if problems == 0:
        print("Listo. Ejecuta: python bot_builder.py")
    return 1 if problems else 0


async def _main() -> None:
    if not _token_ok(TOKEN):
        print("TOKEN vacio o invalido.", file=sys.stderr)
        raise SystemExit(1)

    faulthandler.enable()
    loop = asyncio.get_running_loop()
    with contextlib.suppress(NotImplementedError, RuntimeError):
        loop.add_signal_handler(signal.SIGTERM, lambda: asyncio.create_task(BOT.close()))

    backoff = 1.0
    while True:
        try:
            async with BOT:
                await BOT.start(TOKEN, reconnect=True)
            return
        except discord.LoginFailure:
            log.critical("token invalido")
            raise SystemExit(1)
        except (discord.ConnectionClosed, discord.GatewayNotFound, asyncio.TimeoutError, OSError) as exc:
            log.error("conexion perdida (%s), reintento en %.0fs", exc, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 300.0)
        except KeyboardInterrupt:
            return
        except Exception:
            log.exception("error inesperado")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 300.0)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        failures = _selftest()
        if failures:
            print("FALLA:")
            for line in failures:
                print(f"  - {line}")
            raise SystemExit(1)
        print("Autotest interno: OK")
        raise SystemExit(0)
    if "--check" in sys.argv:
        raise SystemExit(_check())
    log.info("%s %s por %s arrancando", BUILDER_NAME, BUILDER_VERSION, BUILDER_AUTHOR)
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
