"""Pure HTML/URL parsing (no network): links, forms, params, JS endpoints.

Shared by crawl (page surface), xss/sqli (form fields and URL params) and the
report writers. Uses beautifulsoup4 + lxml; all functions are deterministic and
side-effect free so they can be unit-tested with fixtures only.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup, Tag

from webprobe.data.signatures import JS_ENDPOINT_PATTERNS

# ---- shapes ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FormField:
    name: str
    type: str
    value: str
    tag: str  # "input" | "textarea" | "select"


@dataclass(frozen=True, slots=True)
class Form:
    action: str
    method: str  # "GET" | "POST"
    fields: tuple[FormField, ...]


@dataclass(frozen=True, slots=True)
class ParsedPage:
    url: str
    links: tuple[str, ...]
    forms: tuple[Form, ...]
    js_endpoints: tuple[str, ...]
    params: tuple[str, ...]  # query parameter names on this URL


# ---- decoding ----------------------------------------------------------------


def decode_body(body: bytes, content_type: str | None = None) -> str:
    """Decode a response body honouring a charset parameter, else UTF-8/latin-1."""
    charset = _charset_from_content_type(content_type)
    if charset:
        try:
            return body.decode(charset, errors="replace")
        except LookupError:
            pass
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("latin-1", errors="replace")


def _charset_from_content_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    for part in content_type.split(";")[1:]:
        key, sep, value = part.partition("=")
        if sep and key.strip().lower() == "charset":
            return value.strip().strip('"').strip("'")
    return None


# ---- extraction --------------------------------------------------------------


def extract_links(html: str, base_url: str) -> tuple[str, ...]:
    """Absolute, de-duplicated hrefs (fragments kept; callers canonicalize)."""
    soup = BeautifulSoup(html, "lxml")
    links: list[str] = []
    seen: set[str] = set()
    for anchor in soup.find_all(["a", "area"], href=True):
        href = str(anchor["href"]).strip()
        if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absolute = urljoin(base_url, href)
        if absolute not in seen:
            seen.add(absolute)
            links.append(absolute)
    return tuple(links)


def extract_forms(html: str, base_url: str) -> tuple[Form, ...]:
    """All forms with every named field; GET/POST preserved, action resolved."""
    soup = BeautifulSoup(html, "lxml")
    forms: list[Form] = []
    for form_tag in soup.find_all("form"):
        fields = _form_fields(form_tag)
        if not fields:
            continue
        action_raw = str(form_tag.get("action") or "")
        forms.append(
            Form(
                action=urljoin(base_url, action_raw),
                method=(str(form_tag.get("method") or "get")).upper(),
                fields=fields,
            )
        )
    return tuple(forms)


def _form_fields(form_tag: Tag) -> tuple[FormField, ...]:
    fields: list[FormField] = []
    for element in form_tag.find_all(["input", "textarea", "select"]):
        name = element.get("name")
        if not name:
            continue
        tag_name = element.name
        if tag_name == "textarea":
            fields.append(FormField(str(name), "textarea", element.get_text()[:200], "textarea"))
            continue
        if tag_name == "select":
            first_option = element.find("option")
            value = first_option.get("value") if first_option is not None else ""
            fields.append(
                FormField(str(name), "select", "" if value is None else str(value), "select")
            )
            continue
        input_type = str(element.get("type") or "text").lower()
        value = element.get("value")
        fields.append(
            FormField(str(name), input_type, "" if value is None else str(value), "input")
        )
    return tuple(fields)


def extract_js_endpoints(html_or_js: str, base_url: str) -> tuple[str, ...]:
    """URLs discovered in inline JS / fetched JS files (ADR-018f surface)."""
    import re

    found: list[str] = []
    seen: set[str] = set()
    for pattern in JS_ENDPOINT_PATTERNS:
        for match in re.finditer(pattern, html_or_js, flags=re.IGNORECASE):
            raw = match.group(1).strip()
            if not raw or raw.startswith(("#", "data:", "javascript:")):
                continue
            absolute = urljoin(base_url, raw)
            if absolute not in seen:
                seen.add(absolute)
                found.append(absolute)
    return tuple(found)


def extract_url_params(url: str) -> tuple[str, ...]:
    """Unique query parameter names, in first-seen order."""
    names: list[str] = []
    seen: set[str] = set()
    for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key not in seen:
            seen.add(key)
            names.append(key)
    return tuple(names)


def extract_script_urls(html: str, base_url: str) -> tuple[str, ...]:
    """Same-origin-capable <script src> URLs (crawl fetches them for JS endpoints)."""
    import re

    urls: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, flags=re.IGNORECASE):
        raw = match.group(1).strip()
        if not raw or raw.startswith(("data:", "javascript:")):
            continue
        absolute = urljoin(base_url, raw)
        if absolute not in seen:
            seen.add(absolute)
            urls.append(absolute)
    return tuple(urls)


def extract_title(html: str) -> str | None:
    """First non-empty <title>, whitespace-normalised and truncated."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "lxml")
    tag = soup.find("title")
    if tag is None:
        return None
    text = " ".join(tag.get_text(" ", strip=True).split())
    return text[:200] or None


def parse_page(html: str, url: str) -> ParsedPage:
    return ParsedPage(
        url=url,
        links=extract_links(html, url),
        forms=extract_forms(html, url),
        js_endpoints=extract_js_endpoints(html, url),
        params=extract_url_params(url),
    )


def form_payload(form: Form, field: str, value: str) -> dict[str, str]:
    """POST body with one field replaced; every other field kept."""
    return {f.name: value if f.name == field else f.value for f in form.fields}


def url_with_param(url: str, param: str, value: str) -> str:
    """Replace (or append) one query parameter, preserving the rest."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    updated: list[tuple[str, str]] = []
    for key, val in pairs:
        if key == param:
            updated.append((key, value))
            replaced = True
        else:
            updated.append((key, val))
    if not replaced:
        updated.append((param, value))
    # Fragments are never sent on the wire (spec §1); drop them here.
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(updated), ""))


def iter_writable_fields(form: Form) -> Sequence[FormField]:
    """ADR-018a: text-ish fields suitable for stored-XSS markers."""
    allowed_types = {"text", "search", "email", "url", "tel", "textarea", "select"}
    return tuple(f for f in form.fields if f.type in allowed_types and f.name)


def iter_all_fields(form: Form) -> Sequence[FormField]:
    """Every field that can be urlencoded safely (no file/submit)."""
    excluded = {"file", "submit", "button", "image", "reset"}
    return tuple(f for f in form.fields if f.type not in excluded and f.name)


def dedupe(items: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    unique: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return tuple(unique)


def normalize_url(url: str) -> str:
    """Canonical form for crawl dedupe: no fragment, empty path -> '/', default port kept explicit."""
    parts = urlsplit(url)
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
