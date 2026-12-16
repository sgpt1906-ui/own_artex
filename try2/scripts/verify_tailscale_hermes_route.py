#!/usr/bin/env python3
"""Fail-closed, non-disclosing checks for ARTEX's private Hermes Serve route.

Read `tailscale serve status --json` from stdin. Only generic readiness markers
are printed; tailnet hostnames, IPs, and configuration are never logged.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlsplit

HERMES_HTTPS_PORT = 8443
MAX_SERVE_STATUS_BYTES = 262144


def is_port_key(value: object, port: int) -> bool:
    if isinstance(value, int):
        return value == port
    if not isinstance(value, str):
        return False
    try:
        return int(value.rsplit(":", 1)[-1]) == port
    except (ValueError, IndexError):
        return False


def is_expected_hostport(value: object, hostname: str, port: int) -> bool:
    if not isinstance(value, str):
        return False
    try:
        route_host, route_port = value.rsplit(":", 1)
        return (
            int(route_port) == port
            and route_host.rstrip(".").casefold() == hostname.rstrip(".").casefold()
        )
    except (ValueError, IndexError):
        return False


def expected_proxy(proxy: object, upstream: str) -> bool:
    if not isinstance(proxy, str):
        return False
    try:
        got = urlsplit(proxy)
        want = urlsplit(upstream)
        return (
            got.scheme == "http"
            and got.hostname == want.hostname
            and got.port == want.port
            and got.username is None
            and got.password is None
            and got.path in ("", "/")
            and not got.query
            and not got.fragment
            and want.scheme == "http"
            and want.hostname is not None
            and want.port is not None
            and want.path in ("", "/")
            and not want.query
            and not want.fragment
        )
    except ValueError:
        return False


def has_expected_https_listener(tcp_routes: list[tuple[object, object]]) -> bool:
    return len(tcp_routes) == 1 and tcp_routes[0][1] == {"HTTPS": True}


def _route_map(config: dict, name: str) -> dict:
    value = config.get(name, {})
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("Serve status JSON has an unexpected route map")
    return value


def _has_nested_reserved_route(config: dict, port: int) -> bool:
    if not isinstance(config, dict):
        raise ValueError("Serve status JSON has an unexpected nested config")
    for field in ("TCP", "Web", "AllowFunnel"):
        routes = _route_map(config, field)
        if any(is_port_key(key, port) for key in routes):
            return True
    for field in ("Services", "Foreground"):
        nested_configs = _route_map(config, field)
        for nested in nested_configs.values():
            if _has_nested_reserved_route(nested, port):
                return True
    return False


def check_config(raw: str, *, mode: str, upstream: str, hostname: str) -> str:
    try:
        config = json.loads(raw)
    except (json.JSONDecodeError, TypeError, RecursionError) as exc:
        raise ValueError("Serve status JSON is unreadable") from exc
    if config is None:
        config = {}
    if not isinstance(config, dict):
        raise ValueError("Serve status JSON has an unexpected shape")

    tcp = _route_map(config, "TCP")
    web = _route_map(config, "Web")
    funnel = _route_map(config, "AllowFunnel")
    for field in ("Services", "Foreground"):
        for nested in _route_map(config, field).values():
            if _has_nested_reserved_route(nested, HERMES_HTTPS_PORT):
                raise ValueError("reserved Hermes port has a nested Serve configuration")

    tcp_routes = [(key, value) for key, value in tcp.items() if is_port_key(key, HERMES_HTTPS_PORT)]
    web_routes = [(key, value) for key, value in web.items() if is_port_key(key, HERMES_HTTPS_PORT)]
    if any(not isinstance(value, bool) for value in funnel.values()):
        raise ValueError("Serve status JSON has a malformed Funnel setting")
    funnel_enabled = any(is_port_key(key, HERMES_HTTPS_PORT) and value is True for key, value in funnel.items())

    if mode == "cleanup":
        if not web_routes:
            if tcp_routes or funnel_enabled:
                raise ValueError("reserved Hermes port has an orphan listener or Funnel permission")
            return "NO_HERMES_ROUTE"
        if len(web_routes) != 1:
            raise ValueError("reserved Hermes port has multiple Web routes")
        if not has_expected_https_listener(tcp_routes):
            raise ValueError("reserved Hermes Web route has an unexpected TCP listener")
        hostport, route = web_routes[0]
        if not is_expected_hostport(hostport, hostname, HERMES_HTTPS_PORT):
            raise ValueError("reserved Hermes route belongs to an unexpected Tailscale host")
        handlers = route.get("Handlers") if isinstance(route, dict) else None
        if not isinstance(handlers, dict) or set(handlers) != {"/"}:
            raise ValueError("reserved Hermes route does not match the expected Webapp mapping")
        root = handlers.get("/")
        if not isinstance(root, dict) or set(root) != {"Proxy"} or not expected_proxy(root.get("Proxy"), upstream):
            raise ValueError("reserved Hermes route points to an unexpected upstream or handler")
        return "REMOVE_HERMES_ROUTE"

    if mode == "enabled":
        if len(web_routes) != 1:
            raise ValueError("Hermes private Serve route is missing or ambiguous")
        if not has_expected_https_listener(tcp_routes):
            raise ValueError("Hermes private Serve route lacks the expected HTTPS listener")
        hostport, route = web_routes[0]
        if not is_expected_hostport(hostport, hostname, HERMES_HTTPS_PORT):
            raise ValueError("Hermes private Serve route belongs to an unexpected Tailscale host")
        handlers = route.get("Handlers") if isinstance(route, dict) else None
        if not isinstance(handlers, dict) or set(handlers) != {"/"}:
            raise ValueError("Hermes private Serve handler is not a single root proxy")
        root = handlers.get("/")
        if not isinstance(root, dict) or set(root) != {"Proxy"} or not expected_proxy(root.get("Proxy"), upstream):
            raise ValueError("Hermes private Serve route targets an unexpected upstream or handler")
        if funnel_enabled:
            raise ValueError("Funnel must be disabled on the Hermes HTTPS port")
        return "PRIVATE_HERMES_SERVE_OK"

    if mode == "disabled":
        if web_routes or tcp_routes or funnel_enabled:
            raise ValueError("Hermes port is still exposed after the route was disabled")
        return "HERMES_ROUTE_DISABLED"

    raise ValueError("unknown route check mode")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("cleanup", "enabled", "disabled"), required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--hostname", required=True, help="expected Tailscale node DNS name")
    args = parser.parse_args()
    try:
        raw = sys.stdin.read(MAX_SERVE_STATUS_BYTES + 1)
        if len(raw) > MAX_SERVE_STATUS_BYTES:
            raise ValueError("Serve status JSON is too large")
        result = check_config(raw, mode=args.mode, upstream=args.upstream, hostname=args.hostname)
    except ValueError:
        print("HERMES_ROUTE_CHECK_FAILED")
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
