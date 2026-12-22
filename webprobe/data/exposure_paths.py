"""Read-only exposure probe paths and expected-body matchers as data (ADR-015/016).

Each probe is a URL path relative to the target origin plus a regex the response
body must match (empty matcher = any non-404 response). Probes are plain GETs
and run in **both** modes; mutating LFI/cmd-injection tests stay in full-only
stages (ADR-015).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class ExposureProbe:
    path: str
    name: str
    matcher: str  # regex; empty = accept any non-404 response


EXPOSURE_PROBES: Final[tuple[ExposureProbe, ...]] = (
    ExposureProbe(".git/config", "Git config", r"repositoryformatversion"),
    ExposureProbe(".git/HEAD", "Git HEAD", r"ref:"),
    ExposureProbe(".svn/entries", "SVN entries", r"<entry"),
    ExposureProbe(".hg/requires", "Mercurial requires", r"requires"),
    ExposureProbe(".env", "Environment file", r"(?m)^\s*[A-Z0-9_]+\s*="),
    ExposureProbe(".env.bak", "Environment backup", r"(?m)^\s*[A-Z0-9_]+\s*="),
    ExposureProbe(".env.old", "Environment old", r"(?m)^\s*[A-Z0-9_]+\s*="),
    ExposureProbe(".env~", "Environment backup (~)", r"(?m)^\s*[A-Z0-9_]+\s*="),
    ExposureProbe(".env.swp", "Environment swap", r"(?m)^\s*[A-Z0-9_]+\s*="),
    ExposureProbe("backup.sql", "Database backup", r"CREATE TABLE|INSERT INTO"),
    ExposureProbe("dump.sql", "Database dump", r"CREATE TABLE|INSERT INTO"),
    ExposureProbe("db.sql", "Database dump", r"CREATE TABLE|INSERT INTO"),
    ExposureProbe("database.sql", "Database dump", r"CREATE TABLE|INSERT INTO"),
    ExposureProbe("config.php.bak", "PHP config backup", r"\$\\w+"),
    ExposureProbe("settings.py.bak", "Python settings backup", r"SECRET_KEY|DEBUG\s*="),
    ExposureProbe("wp-config.php.bak", "WP config backup", r"DB_NAME|DB_PASSWORD"),
    ExposureProbe("web.config", "IIS web.config", r"<configuration|<system.web>"),
    ExposureProbe("web.config.bak", "IIS web.config backup", r"<configuration|<system.web>"),
    ExposureProbe("configuration.php", "PHP configuration", r"\$dbhostname|\$dbuser"),
    ExposureProbe("settings.xml", "Application settings", r"<sectio|n:setting"),
    ExposureProbe("server-status", "Apache server status", r"Apache Server Status"),
    ExposureProbe("server-info", "Apache server info", r"Server Settings|Server Version"),
    ExposureProbe("phpmyadmin/", "phpMyAdmin", r"phpMyAdmin"),
    ExposureProbe("phpMyAdmin/", "phpMyAdmin", r"phpMyAdmin"),
    ExposureProbe("pma/", "phpMyAdmin", r"phpMyAdmin"),
    ExposureProbe("adminer.php", "Adminer", r"Adminer"),
    ExposureProbe(".DS_Store", "macOS metadata", r""),
    ExposureProbe("actuator/env", "Spring Boot actuator", r"activeProfiles|propertySources"),
    ExposureProbe("actuator/health", "Spring Boot actuator health", r"status|components"),
    ExposureProbe("actuator/beans", "Spring Boot actuator beans", r"beans"),
    ExposureProbe("trace", "Framework debug trace", r"Traceback|Exception"),
    ExposureProbe("debug", "Framework debug page", r"debug|Debug"),
    ExposureProbe("console", "Framework console", r"console|Console"),
    ExposureProbe("swagger.json", "OpenAPI/Swagger spec", r"swagger|openapi"),
    ExposureProbe("openapi.json", "OpenAPI spec", r"openapi|swagger"),
    ExposureProbe("graphiql", "GraphiQL", r"GraphiQL|graphiql"),
    ExposureProbe("phpinfo.php", "PHP info page", r"phpinfo\(\)|PHP Version"),
    ExposureProbe("test.php", "Test PHP page", r"<?php|phpinfo"),
)
