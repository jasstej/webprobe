"""Detection signatures as data: SQLi errors, WAF/blocked, info leaks, JS patterns.

Pure data only — no logic. Stage modules apply these lists to response bodies
and headers. The safety grep (AGENTS.md / architecture §6.6) scans this package
for destructive SQL; nothing here executes anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

# ---- SQLi error signatures (~50 across DBMS families) ------------------------


@dataclass(frozen=True, slots=True)
class ErrorSignature:
    family: str
    pattern: str


SQLI_ERROR_SIGNATURES: Final[tuple[ErrorSignature, ...]] = (
    # MySQL / MariaDB
    ErrorSignature("MySQL", r"You have an error in your SQL syntax"),
    ErrorSignature("MySQL", r"MySQL Syntax error[\s\S]{0,80}near"),
    ErrorSignature("MySQL", r"Warning:\s*mysql"),
    ErrorSignature("MySQL", r"mysqli_sql_exception"),
    ErrorSignature("MySQL", r"XPHP syntax error"),
    ErrorSignature("MySQL", r"unclosed quotation mark after the character string"),
    ErrorSignature("MariaDB", r"MariaDB server error"),
    ErrorSignature("MariaDB", r"ER_PARSE_ERROR"),
    # PostgreSQL
    ErrorSignature("PostgreSQL", r"pg_query\(\)"),
    ErrorSignature("PostgreSQL", r"PostgreSQL query failed"),
    ErrorSignature("PostgreSQL", r"syntax error at or near"),
    ErrorSignature("PostgreSQL", r"unterminated quoted string"),
    ErrorSignature("PostgreSQL", r"PG::SyntaxError"),
    ErrorSignature("PostgreSQL", r"invalid input syntax"),
    # Microsoft SQL Server
    ErrorSignature("MSSQL", r"Unclosed quotation mark"),
    ErrorSignature("MSSQL", r"Microsoft OLE DB Provider for SQL Server"),
    ErrorSignature("MSSQL", r"Incorrect syntax near"),
    ErrorSignature("MSSQL", r"SQLServer JDBC driver"),
    ErrorSignature("MSSQL", r"msg=|Microsoft SQL Server"),
    ErrorSignature("MSSQL", r"Conversion failed when converting the varchar value"),
    # SQLite
    ErrorSignature("SQLite", r"SQLite/JDBCDriver"),
    ErrorSignature("SQLite", r"sqlite3\.OperationalError"),
    ErrorSignature("SQLite", r"SQLITE_ERROR"),
    ErrorSignature("SQLite", r"near \"[^\"]*\": syntax error"),
    # Oracle
    ErrorSignature("Oracle", r"ORA-\d{5}"),
    ErrorSignature("Oracle", r"Oracle Error"),
    ErrorSignature("Oracle", r"quoted string not properly terminated"),
    ErrorSignature("Oracle", r"ORA-01756"),
    # Generic / drivers
    ErrorSignature(
        "Generic",
        r"SQL syntax.*?error",
    ),
    ErrorSignature("Generic", r"SQLSTATE\[\w+\]"),
    ErrorSignature("Generic", r"syntax error.*?at or near"),
    ErrorSignature("Generic", r"unexpected token"),
    ErrorSignature("Generic", r"Warning:\s*mysqli"),
    ErrorSignature("Generic", r"failed to execute query"),
    ErrorSignature("Generic", r"query failed"),
)

# ---- WAF / blocked response signatures ---------------------------------------

WAF_SIGNATURES: Final[tuple[str, ...]] = (
    r"Just a moment\.\.\.",
    r"cf-mitigated",
    r"Attention Required! \| Cloudflare",
    r"Checking your browser before accessing",
    r"Reference Error #\d+",
    r"akamai",
    r"Please verify you are human",
    r"incap_ses",
    r"Access Denied by Acuris",
    r"sucuri_cloudproxy",
    r"The requested URL was rejected",
    r"Barracuda",
    r"Fortinet",
    r"ModSecurity",
    r"NOSYSTEM",
    r"Request rejected by policy",
    r"IPv4 address.*was flagged",
    r"error code\d{3}",
)

BLOCKED_STATUSES: Final[frozenset[int]] = frozenset({401, 403, 429, 444, 449, 503})

# ---- info-leak patterns ----------------------------------------------------


@dataclass(frozen=True, slots=True)
class InfoLeakPattern:
    leak_id: str
    severity: Literal["low", "medium"]
    pattern: str


INFO_LEAK_PATTERNS: Final[tuple[InfoLeakPattern, ...]] = (
    InfoLeakPattern("stack-trace-python", "medium", r"Traceback \(most recent call last\)"),
    InfoLeakPattern("stack-trace-js", "low", r"at\s+[\w$./]+\s+.*?:\d+:\d+"),
    InfoLeakPattern("stack-trace-java", "medium", r"at [\w$.]+\(.*?:\d+\)"),
    InfoLeakPattern("debug-php", "low", r"Fatal error:|Warning:\s*Undefined"),
    InfoLeakPattern("debug-django", "low", r"RaiseException|Settings for .*?site"),
    InfoLeakPattern("debug-laravel", "medium", r"Whoops, there was an error"),
    InfoLeakPattern("debug-node", "low", r"ERR_[A-Z_]+|node_modules/"),
    InfoLeakPattern("secret-aws", "medium", r"A3T[A-Z0-9]|AKIA[0-9A-Z]{16}"),
    InfoLeakPattern("secret-google", "medium", r"AIza[0-9A-Za-z_\-]{35}"),
    InfoLeakPattern("secret-github", "medium", r"gh[pousr]_[0-9A-Za-z]{36}"),
    InfoLeakPattern("secret-slack", "medium", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    InfoLeakPattern("secret-stripe", "medium", r"sk_live_[0-9a-zA-Z]{20,}"),
    InfoLeakPattern("private-key", "medium", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    InfoLeakPattern(
        "html-comment-secret", "low", r"<!--\s*(?:\{\{.*?\}\}|\$\{|password|api[_-]?key)\s*-->"
    ),
    InfoLeakPattern("server-version-disclosure", "low", r"^\s*(?:Server|X-Powered-By):\s*\S+/\d"),
)

# ---- JS / URL endpoint patterns (extract.py + crawl.py) -----------------------

JS_ENDPOINT_PATTERNS: Final[tuple[str, ...]] = (
    r"fetch\(\s*[\"']([^\"']+)[\"']",
    r"\.open\(\s*[\"'][A-Z]+[\"']\s*,\s*[\"']([^\"']+)[\"']",
    r"url\s*:\s*[\"']([^\"']+)[\"']",
    r"action\s*=\s*[\"']([^\"']+)[\"']",
    r"\$\.(?:get|post|ajax)\(\s*[\"']([^\"']+)[\"']",
    r"[\"'](/api/[^\"']*)[\"']",
)

COMMON_PARAM_PATTERNS: Final[tuple[str, ...]] = (
    r"[?&]([A-Za-z0-9_\-]{1,32})=",
    r"\[([A-Za-z0-9_\-]{1,32})\]=",
)
