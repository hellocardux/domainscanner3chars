from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass
from itertools import product
from typing import Awaitable, Callable

import httpx

from .config import ScanConfig
from .domain_utils import build_fqdn, generate_three_letter_labels
from .storage import Storage

ProgressCallback = Callable[[int, int], None]

WHOIS_SERVERS = {
    "it": "whois.nic.it",
    "io": "whois.nic.io",
}

TRANSIENT_HTTP_CODES = {403, 429, 500, 502, 503, 504}


@dataclass(frozen=True)
class ScanProfile:
    name: str
    max_concurrency: int
    timeout_seconds: float
    retries: int
    backoff_base_seconds: float


SCAN_PROFILES: dict[str, ScanProfile] = {
    "fast": ScanProfile("fast", max_concurrency=120, timeout_seconds=4.0, retries=0, backoff_base_seconds=0.20),
    "balanced": ScanProfile("balanced", max_concurrency=40, timeout_seconds=7.0, retries=2, backoff_base_seconds=0.50),
    "accurate": ScanProfile("accurate", max_concurrency=20, timeout_seconds=10.0, retries=4, backoff_base_seconds=0.75),
}


@dataclass
class CheckResult:
    domain: str
    tld: str
    status: str
    source: str | None
    http_status: int | None
    latency_ms: int | None
    error: str | None
    attempt: int
    confidence: str


class DomainScanner:
    def __init__(self, config: ScanConfig, storage: Storage) -> None:
        self.config = config
        self.storage = storage
        self._cancel_event = asyncio.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    async def run_scan(self, tlds: list[str], mode: str = "fast", progress_cb: ProgressCallback | None = None) -> int:
        profile = self._get_profile(mode)
        labels = list(generate_three_letter_labels())
        targets = [(build_fqdn(label, tld), tld) for label, tld in product(labels, tlds)]
        return await self._run_targets(
            targets=targets,
            tlds=tlds,
            profile=profile,
            scan_type="full",
            source_scan_id=None,
            progress_cb=progress_cb,
        )

    async def run_recheck_uncertain(
        self,
        source_scan_id: int,
        mode: str = "balanced",
        progress_cb: ProgressCallback | None = None,
    ) -> int:
        profile = self._get_profile(mode)
        uncertain = self.storage.get_uncertain_domains(source_scan_id)
        tlds = sorted({tld for _, tld in uncertain})
        return await self._run_targets(
            targets=uncertain,
            tlds=tlds,
            profile=profile,
            scan_type="recheck_uncertain",
            source_scan_id=source_scan_id,
            progress_cb=progress_cb,
        )

    async def _run_targets(
        self,
        targets: list[tuple[str, str]],
        tlds: list[str],
        profile: ScanProfile,
        scan_type: str,
        source_scan_id: int | None,
        progress_cb: ProgressCallback | None,
    ) -> int:
        total_checks = len(targets)
        scan_id = self.storage.create_scan_run(
            total_checks=total_checks,
            scan_type=scan_type,
            mode=profile.name,
            source_scan_id=source_scan_id,
        )

        if total_checks == 0:
            self.storage.finish_scan_run(scan_id)
            return scan_id

        rdap_map = await self._load_rdap_servers(tlds, timeout_seconds=profile.timeout_seconds)
        sem = asyncio.Semaphore(profile.max_concurrency)

        completed = 0
        batch_counter = 0

        async with httpx.AsyncClient(timeout=profile.timeout_seconds, follow_redirects=True) as client:
            tasks: list[Awaitable[CheckResult]] = []
            for domain, tld in targets:
                if self._cancel_event.is_set():
                    break
                tasks.append(self._check_domain(client, sem, domain, tld, rdap_map.get(tld), profile))

            for coro in asyncio.as_completed(tasks):
                if self._cancel_event.is_set():
                    break

                result = await coro
                self.storage.insert_result(
                    scan_id=scan_id,
                    domain=result.domain,
                    tld=result.tld,
                    status=result.status,
                    source=result.source,
                    http_status=result.http_status,
                    latency_ms=result.latency_ms,
                    error=result.error,
                    attempt=result.attempt,
                    confidence=result.confidence,
                )
                self.storage.increment_completed(scan_id, 1)

                completed += 1
                batch_counter += 1

                if progress_cb:
                    progress_cb(completed, total_checks)

                if batch_counter >= 250:
                    self.storage.commit()
                    batch_counter = 0

        self.storage.commit()
        self.storage.finish_scan_run(scan_id)
        self._cancel_event.clear()
        return scan_id

    def _get_profile(self, mode: str) -> ScanProfile:
        return SCAN_PROFILES.get(mode, SCAN_PROFILES["fast"])

    async def _load_rdap_servers(self, tlds: list[str], timeout_seconds: float) -> dict[str, str | None]:
        out: dict[str, str | None] = {tld: None for tld in tlds}
        if not tlds:
            return out

        try:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                resp = await client.get(self.config.bootstrap_url)
                resp.raise_for_status()
                payload = resp.json()
        except Exception:
            return out

        services = payload.get("services", [])
        for service in services:
            if not isinstance(service, list) or len(service) != 2:
                continue
            tld_list, base_urls = service
            if not isinstance(tld_list, list) or not isinstance(base_urls, list):
                continue

            for tld in tlds:
                if tld in tld_list and base_urls:
                    out[tld] = base_urls[0].rstrip("/")

        return out

    async def _check_domain(
        self,
        client: httpx.AsyncClient,
        sem: asyncio.Semaphore,
        domain: str,
        tld: str,
        rdap_base: str | None,
        profile: ScanProfile,
    ) -> CheckResult:
        if tld in WHOIS_SERVERS:
            return await self._check_whois_domain(domain, tld, profile)

        if not rdap_base:
            return CheckResult(
                domain=domain,
                tld=tld,
                status="uncertain",
                source=None,
                http_status=None,
                latency_ms=None,
                error="No RDAP endpoint from bootstrap",
                attempt=1,
                confidence="low",
            )

        url = f"{rdap_base}/domain/{domain}"

        for attempt in range(1, profile.retries + 2):
            started = time.perf_counter()
            async with sem:
                try:
                    resp = await client.get(url)
                    latency = int((time.perf_counter() - started) * 1000)
                    status, error, transient, confidence = self._interpret_response(resp.status_code, resp.text)

                    if transient and attempt <= profile.retries:
                        await asyncio.sleep(profile.backoff_base_seconds * attempt)
                        continue

                    return CheckResult(
                        domain=domain,
                        tld=tld,
                        status=status,
                        source=url,
                        http_status=resp.status_code,
                        latency_ms=latency,
                        error=error,
                        attempt=attempt,
                        confidence=confidence,
                    )
                except httpx.TimeoutException:
                    if attempt <= profile.retries:
                        await asyncio.sleep(profile.backoff_base_seconds * attempt)
                        continue
                    return CheckResult(
                        domain=domain,
                        tld=tld,
                        status="uncertain",
                        source=url,
                        http_status=None,
                        latency_ms=None,
                        error="Timeout",
                        attempt=attempt,
                        confidence="low",
                    )
                except Exception as exc:
                    if attempt <= profile.retries:
                        await asyncio.sleep(profile.backoff_base_seconds * attempt)
                        continue
                    return CheckResult(
                        domain=domain,
                        tld=tld,
                        status="error",
                        source=url,
                        http_status=None,
                        latency_ms=None,
                        error=str(exc),
                        attempt=attempt,
                        confidence="low",
                    )

        return CheckResult(
            domain=domain,
            tld=tld,
            status="uncertain",
            source=url,
            http_status=None,
            latency_ms=None,
            error="Retries exhausted",
            attempt=profile.retries + 1,
            confidence="low",
        )

    async def _check_whois_domain(self, domain: str, tld: str, profile: ScanProfile) -> CheckResult:
        server = WHOIS_SERVERS[tld]
        source = f"whois://{server}"

        for attempt in range(1, profile.retries + 2):
            started = time.perf_counter()
            try:
                response_text = await asyncio.to_thread(self._whois_query, server, domain, profile.timeout_seconds)
                latency = int((time.perf_counter() - started) * 1000)
                status, error, confidence = self._interpret_whois(response_text)
                return CheckResult(
                    domain=domain,
                    tld=tld,
                    status=status,
                    source=source,
                    http_status=None,
                    latency_ms=latency,
                    error=error,
                    attempt=attempt,
                    confidence=confidence,
                )
            except TimeoutError:
                if attempt <= profile.retries:
                    await asyncio.sleep(profile.backoff_base_seconds * attempt)
                    continue
                return CheckResult(
                    domain=domain,
                    tld=tld,
                    status="uncertain",
                    source=source,
                    http_status=None,
                    latency_ms=None,
                    error="WHOIS timeout",
                    attempt=attempt,
                    confidence="low",
                )
            except Exception as exc:
                if attempt <= profile.retries:
                    await asyncio.sleep(profile.backoff_base_seconds * attempt)
                    continue
                return CheckResult(
                    domain=domain,
                    tld=tld,
                    status="uncertain",
                    source=source,
                    http_status=None,
                    latency_ms=None,
                    error=f"WHOIS error: {exc}",
                    attempt=attempt,
                    confidence="low",
                )

        return CheckResult(
            domain=domain,
            tld=tld,
            status="uncertain",
            source=source,
            http_status=None,
            latency_ms=None,
            error="WHOIS retries exhausted",
            attempt=profile.retries + 1,
            confidence="low",
        )

    def _whois_query(self, server: str, domain: str, timeout_seconds: float) -> str:
        with socket.create_connection((server, 43), timeout=timeout_seconds) as sock:
            sock.settimeout(timeout_seconds)
            sock.sendall((domain + "\r\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _interpret_whois(self, body: str) -> tuple[str, str | None, str]:
        body_upper = body.upper()
        not_found_tokens = (
            "NO MATCH",
            "NOT FOUND",
            "NO ENTRIES FOUND",
            "DOMAIN NOT FOUND",
            "STATUS: FREE",
            "AVAILABLE",
        )

        for token in not_found_tokens:
            if token in body_upper:
                return "available", None, "medium"

        if "DOMAIN:" in body_upper or "REGISTRANT" in body_upper or "NAMESERVER" in body_upper:
            return "registered", None, "medium"

        if body.strip():
            return "registered", "WHOIS non-standard response", "low"

        return "uncertain", "Empty WHOIS response", "low"

    def _interpret_response(self, http_status: int, body: str) -> tuple[str, str | None, bool, str]:
        if http_status == 200:
            return "registered", None, False, "high"
        if http_status == 404:
            return "available", None, False, "high"
        if http_status in TRANSIENT_HTTP_CODES:
            return "uncertain", f"Transient HTTP {http_status}", True, "low"

        body_preview = (body or "").strip().replace("\n", " ")[:180]
        return "uncertain", f"HTTP {http_status}: {body_preview}", False, "low"
