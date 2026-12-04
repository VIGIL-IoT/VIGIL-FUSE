from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from xml.parsers import expat
from pathlib import Path
from typing import TypedDict

from .build_context import _read_bounded, _select_project_file
from .bus_exposure import is_external_nonvolatile_memory
from .model import Finding, HardwareBOMInventory, NetlistInventory
from .parse_resilience import (
    ParseCoverage,
    ParseCoverageAccumulator,
    ParseDiagnostic,
    ParseReason,
    ParseResult,
    ParseState,
)
from .text_safety import safe_report_text
from .xml_safety import (
    MAX_XML_DEPTH,
    MAX_XML_ELEMENTS,
    XmlSafetyError,
    preflight_xml,
)

MAX_KICAD_NETLIST_BYTES = 10 * 1024 * 1024
MAX_KICAD_XML_ELEMENTS = MAX_XML_ELEMENTS
MAX_KICAD_XML_DEPTH = MAX_XML_DEPTH
_KICAD_XML_PARSER = "expat-kicad-xml"
_DEBUG_NET = re.compile(
    r"(?:jtag|swdio|swclk|swdclk|\bswd\b|\btms\b|\btdi\b|\btdo\b|\btck\b|debug|uart)",
    re.IGNORECASE,
)
_CONNECTOR_REFERENCE = re.compile(r"^(?:J|P|CN|CONN?|TP)[A-Z]*\d+[A-Z]*$", re.IGNORECASE)
_CONNECTOR_WORDS = re.compile(
    r"connector|pin.?header|debug|jtag|swd|uart|test.?point", re.IGNORECASE
)


class _UnsafeNetlistXml(ValueError):
    """Raised when the selected XML exceeds safe parser limits."""


class _NetlistBase(TypedDict):
    path: str
    sha256: str
    byte_size: int


@dataclass(frozen=True)
class NetlistEndpoint:
    reference: str
    pin: str
    connector_candidate: bool


@dataclass(frozen=True)
class NetlistNet:
    name: str
    endpoints: tuple[NetlistEndpoint, ...]


@dataclass(frozen=True)
class NetlistTopology:
    status: str
    path: str | None = None
    sha256: str | None = None
    components: tuple[str, ...] = ()
    nets: tuple[NetlistNet, ...] = ()
    limitations: tuple[str, ...] = ()


def _netlist_parse_coverage(
    path: str,
    status: ParseState,
    reason: ParseReason | None = None,
) -> ParseCoverage:
    accumulator = ParseCoverageAccumulator(_KICAD_XML_PARSER)
    if status == "full":
        accumulator.record(ParseResult.full(_KICAD_XML_PARSER, object()))
    else:
        assert reason is not None
        diagnostic = ParseDiagnostic(
            path=path,
            parser=_KICAD_XML_PARSER,
            status=status,
            reason=reason,
        )
        if status == "partial":
            accumulator.record(ParseResult.partial(_KICAD_XML_PARSER, object(), (diagnostic,)))
        elif status == "unsupported":
            accumulator.record(ParseResult.unsupported(_KICAD_XML_PARSER, (diagnostic,)))
        elif status == "failed":
            accumulator.record(ParseResult.failed(_KICAD_XML_PARSER, diagnostic))
        else:
            accumulator.record(ParseResult.unparseable(_KICAD_XML_PARSER, (diagnostic,)))
    return accumulator.build(selected_files=1)


def _preflight_xml(data: bytes) -> None:
    """Reject unsafe XML and over-budget structures before tree parsing."""
    try:
        preflight_xml(data, max_bytes=MAX_KICAD_NETLIST_BYTES)
    except XmlSafetyError as error:
        raise _UnsafeNetlistXml(f"KiCad XML preflight failed: {error}") from error


def read_netlist_topology(root: Path, supplied: str | Path) -> NetlistTopology:
    """Read KiCad connectivity; connector candidates are not proof of access."""
    try:
        path, display = _select_project_file(root, supplied, "--hardware-netlist")
        data = _read_bounded(path, MAX_KICAD_NETLIST_BYTES, "KiCad netlist")
        _preflight_xml(data)
        document = ET.fromstring(data)
    except (ValueError, OSError, ET.ParseError, RecursionError) as error:
        return NetlistTopology("invalid", limitations=(f"Could not read KiCad XML: {error}",))
    digest = hashlib.sha256(data).hexdigest()
    components_section = document.find("components")
    nets_section = document.find("nets")
    if document.tag != "export":
        return NetlistTopology(
            "unsupported", display, digest, limitations=("XML root is not a KiCad export.",)
        )
    if components_section is None or nets_section is None:
        return NetlistTopology(
            "partial", display, digest, limitations=("Missing KiCad export sections.",)
        )
    components: dict[str, str] = {}
    incomplete = False
    for component in components_section.findall("comp"):
        reference = component.get("ref", "").strip()
        if not reference or reference in components:
            incomplete = True
            continue
        components[reference] = " ".join(
            item.text or ""
            for item in (component.find("value"), component.find("footprint"))
            if item is not None
        )
    nets: list[NetlistNet] = []
    seen_pins: set[tuple[str, str]] = set()
    seen_names: set[str] = set()
    for net in nets_section.findall("net"):
        name = net.get("name", "")
        if not name or name in seen_names:
            incomplete = True
        seen_names.add(name)
        endpoints: list[NetlistEndpoint] = []
        for node in net.findall("node"):
            reference, pin = node.get("ref", ""), node.get("pin", "")
            if not reference or not pin or reference not in components:
                incomplete = True
                continue
            if (reference, pin) in seen_pins:
                incomplete = True
            seen_pins.add((reference, pin))
            connector = bool(
                _CONNECTOR_REFERENCE.fullmatch(reference)
                or _CONNECTOR_WORDS.search(components[reference])
            )
            endpoints.append(NetlistEndpoint(reference, pin, connector))
        nets.append(NetlistNet(name, tuple(sorted(endpoints, key=lambda e: (e.reference, e.pin)))))
    limitations = [
        "Connectivity is design evidence; PCB routing and physical access are unverified."
    ]
    if incomplete:
        limitations.append("Missing or duplicate components, nets, or pin connections were found.")
    return NetlistTopology(
        "partial" if incomplete else "parsed",
        display,
        digest,
        tuple(sorted(components)),
        tuple(sorted(nets, key=lambda net: (net.name, repr(net.endpoints)))),
        tuple(limitations),
    )


def inspect_kicad_netlist(
    root: Path,
    supplied: str | Path,
    *,
    strict_format: bool = True,
    hardware_bom: HardwareBOMInventory | None = None,
) -> tuple[NetlistInventory, tuple[Finding, ...]]:
    """Read a bounded KiCad XML netlist and report debug-interface candidates only."""
    try:
        path, display = _select_project_file(root, supplied, "--hardware-netlist")
        data = _read_bounded(path, MAX_KICAD_NETLIST_BYTES, "KiCad netlist")
    except ValueError as error:
        return NetlistInventory(status="invalid", limitations=(str(error),)), ()
    digest = hashlib.sha256(data).hexdigest()
    base: _NetlistBase = {
        "path": display,
        "sha256": digest,
        "byte_size": len(data),
    }
    try:
        _preflight_xml(data)
    except _UnsafeNetlistXml as error:
        message = str(error).casefold()
        if "limit" in message or "exceeds" in message:
            parse_state: ParseState = "unparseable"
            reason: ParseReason = "resource-limit"
        else:
            parse_state = "unsupported"
            reason = "unsupported-syntax"
        return NetlistInventory(
            status="invalid",
            **base,
            limitations=(str(error),),
            parse_coverage=(
                _netlist_parse_coverage(display, parse_state, reason) if strict_format else None
            ),
        ), ()
    except expat.ExpatError:
        return NetlistInventory(
            status="invalid" if strict_format else "not-detected",
            **base,
            limitations=(
                "Selected file is not well-formed KiCad XML and was not analyzed as a KiCad netlist.",
            ),
            parse_coverage=(
                _netlist_parse_coverage(display, "unparseable", "syntax-error")
                if strict_format
                else None
            ),
        ), ()
    try:
        document = ET.fromstring(data)
    except (ET.ParseError, RecursionError) as error:
        return NetlistInventory(
            status="invalid" if strict_format else "not-detected",
            **base,
            limitations=(
                "Selected file is not well-formed KiCad XML and was not analyzed as a KiCad netlist.",
            ),
            parse_coverage=(
                _netlist_parse_coverage(
                    display,
                    "unparseable",
                    "resource-limit" if isinstance(error, RecursionError) else "syntax-error",
                )
                if strict_format
                else None
            ),
        ), ()
    if document.tag != "export":
        return NetlistInventory(
            status="invalid" if strict_format else "not-detected",
            **base,
            limitations=("Selected XML root is not the KiCad netlist export element.",),
            parse_coverage=(
                _netlist_parse_coverage(display, "unsupported", "unsupported-syntax")
                if strict_format
                else None
            ),
        ), ()

    components_section = document.find("components")
    nets_section = document.find("nets")
    if components_section is None or nets_section is None:
        return NetlistInventory(
            status="partial",
            **base,
            limitations=("KiCad netlist is missing a components or nets section.",),
            parse_coverage=_netlist_parse_coverage(display, "partial", "unsupported-syntax"),
        ), ()

    components: dict[str, str] = {}
    for component in components_section.findall("comp"):
        reference = component.attrib.get("ref", "").strip()
        if not reference:
            continue
        description = " ".join(
            item.text or ""
            for item in (component.find("value"), component.find("footprint"))
            if item is not None
        )
        components[reference] = description

    candidates: list[str] = []
    findings: list[Finding] = []
    nets = nets_section.findall("net")
    for net in nets:
        name = safe_report_text(net.attrib.get("name"), limit=240)
        if not name or not _DEBUG_NET.search(name):
            continue
        connected = [node for node in net.findall("node") if node.attrib.get("ref") in components]
        connector_nodes = [
            node
            for node in connected
            if _CONNECTOR_REFERENCE.fullmatch(node.attrib.get("ref", ""))
            or _CONNECTOR_WORDS.search(components.get(node.attrib.get("ref", ""), ""))
        ]
        if not connector_nodes:
            continue
        endpoints = ", ".join(
            f"{node.attrib.get('ref', '?')}.{node.attrib.get('pin', '?')}"
            for node in connector_nodes[:20]
        )
        description = safe_report_text(f"{name} connects to {endpoints}", limit=240) or name
        candidates.append(description)
        evidence = (
            safe_report_text(
                f"KiCad net {name!r} has connector-designator node(s): {endpoints}", limit=240
            )
            or "Debug-labeled net connects to a connector-designator node."
        )
        fingerprint = hashlib.sha256(
            f"FUSE-HW-001\0{display}\0{net.attrib.get('code', '')}\0{evidence}".encode("utf-8")
        ).hexdigest()
        findings.append(
            Finding(
                id=f"FUSE-HW-001:{display}:{net.attrib.get('code', 'unknown')}",
                fingerprint=fingerprint,
                rule_id="FUSE-HW-001",
                rule_version="1.0.0",
                analyzer="kicad-netlist-static",
                title="Debug-labeled net reaches a connector candidate",
                severity="info",
                confidence="high",
                category="hardware-debug-interface",
                file=display,
                start_line=None,
                end_line=None,
                evidence=evidence,
                explanation=(
                    "The selected KiCad netlist names a signal with a debug-interface keyword and connects it to a connector-designator or connector-like component. "
                    "This does not establish PCB routing, physical accessibility, target configuration, or an enabled debug port."
                ),
                potential_impact=(
                    "If the corresponding interface is routed, accessible, and enabled on the deployed device, it may expose debugging or programming access."
                ),
                remediation=(
                    "Review the schematic and PCB routing, verify debug-port lifecycle settings and production fuses, and restrict physical access where required."
                ),
                references=("https://docs.kicad.org/9.0/en/eeschema/eeschema.pdf",),
                applicability="candidate",
                validation_method="static",
                validation_status="not-validated",
            )
        )

    if hardware_bom is not None and hardware_bom.status in {"imported", "partial"}:
        memory_by_reference = {
            item.reference.casefold(): item
            for item in hardware_bom.components
            if is_external_nonvolatile_memory(item)
        }
        bus_name = re.compile(
            r"(?:^|[/_\-])(?:spi|qspi|i2c|sck|sclk|miso|mosi|sda|scl|cs|io[0-3])(?:$|[/_\-])",
            re.IGNORECASE,
        )
        for net in nets:
            name = safe_report_text(net.attrib.get("name"), limit=240)
            if not name or not bus_name.search(name):
                continue
            connected = [
                node for node in net.findall("node") if node.attrib.get("ref") in components
            ]
            memory_nodes = [
                node
                for node in connected
                if node.attrib.get("ref", "").casefold() in memory_by_reference
            ]
            connector_nodes = [
                node
                for node in connected
                if _CONNECTOR_REFERENCE.fullmatch(node.attrib.get("ref", ""))
                or _CONNECTOR_WORDS.search(components.get(node.attrib.get("ref", ""), ""))
            ]
            if not memory_nodes or not connector_nodes:
                continue
            memory_refs = ", ".join(
                f"{node.attrib.get('ref', '?')}.{node.attrib.get('pin', '?')}"
                for node in memory_nodes[:10]
            )
            connector_refs = ", ".join(
                f"{node.attrib.get('ref', '?')}.{node.attrib.get('pin', '?')}"
                for node in connector_nodes[:10]
            )
            evidence = (
                safe_report_text(
                    f"KiCad bus net {name!r} connects BOM-listed external memory {memory_refs} to connector candidate {connector_refs}.",
                    limit=1000,
                )
                or "A bus-labeled net links external memory to a connector candidate."
            )
            fingerprint = hashlib.sha256(
                f"FUSE-HW-BUS-001\0{display}\0{name}\0{evidence}".encode("utf-8")
            ).hexdigest()
            findings.append(
                Finding(
                    id=f"FUSE-HW-BUS-001:{display}:{net.attrib.get('code', 'unknown')}",
                    fingerprint=fingerprint,
                    rule_id="FUSE-HW-BUS-001",
                    rule_version="1.0.0",
                    analyzer="external-memory-static",
                    title="External memory bus reaches a connector candidate",
                    severity="unknown",
                    confidence="medium",
                    category="hardware-bus-exposure",
                    file=display,
                    start_line=None,
                    end_line=None,
                    evidence=evidence,
                    explanation=(
                        "The selected KiCad netlist and BOM identify a bus connection between external memory and a connector candidate. "
                        "This does not prove PCB routing, physical accessibility, plaintext storage, or readable contents."
                    ),
                    potential_impact=(
                        "If the bus is routed and physically accessible, and the device stores unprotected sensitive data, confidentiality or integrity may be affected."
                    ),
                    remediation=(
                        "Review the PCB routing, physical access, exact memory part, and firmware encryption and write-protection configuration."
                    ),
                    applicability="candidate",
                    validation_method="static",
                    validation_status="not-validated",
                )
            )

    inventory = NetlistInventory(
        status="parsed",
        **base,
        component_count=len(components),
        net_count=len(nets),
        debug_net_candidates=tuple(candidates),
        limitations=(
            "Netlist connectivity is design evidence only; verify PCB routing, physical access, and device configuration before drawing an exposure conclusion.",
        ),
        parse_coverage=_netlist_parse_coverage(display, "full"),
    )
    return inventory, tuple(findings)
