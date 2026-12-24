"""AI bill of materials: a CycloneDX 1.6 document of the scanned models (ADR 0016).

Every model file is a component of type ``machine-learning-model`` with its hash, format,
declared licence and source. Findings become entries under ``vulnerabilities`` that name the
affected component. Written with ``cyclonedx-python-lib`` 11.14.
"""

import re
from collections.abc import Iterator, Mapping, Sequence

from cyclonedx.contrib.license.factories import LicenseFactory
from cyclonedx.model import (
    ExternalReference,
    ExternalReferenceType,
    HashAlgorithm,
    HashType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.license import License, LicenseAcknowledgement
from cyclonedx.model.vulnerability import (
    BomTarget,
    Vulnerability,
    VulnerabilityRating,
    VulnerabilitySeverity,
    VulnerabilitySource,
)
from cyclonedx.output.json import JsonV1Dot6
from cyclonedx.spdx import fixup_id, is_expression

from modelsentry import __version__
from modelsentry.findings import Finding, ScanResult
from modelsentry.models.provenance import Provenance
from modelsentry.rules import RULES_BY_ID, Rule, rule_url

_CWE = re.compile(r"CWE-(\d+)")


def models_bom(
    results: Sequence[ScanResult], provenance: Mapping[str, Provenance], source: str | None = None
) -> str:
    """Serialise scanned models as a CycloneDX document.

    Args:
        results: One result per model file; paths must be unique.
        provenance: Facts about each file, by path.
        source: Address all the files were obtained from.

    Returns:
        Pretty-printed JSON ending with a newline.
    """
    bom = Bom()
    bom.metadata.tools.components.add(
        Component(type=ComponentType.APPLICATION, name="modelsentry", version=__version__)
    )
    for number, result in enumerate(results, start=1):
        component = _component(result, provenance[result.path], f"model-{number}", source)
        bom.components.add(component)
        for index, finding in enumerate(result.findings, start=1):
            reference = f"finding-{number}-{index}"
            bom.vulnerabilities.add(_vulnerability(finding, reference, component))
    return JsonV1Dot6(bom).output_as_string(indent=2) + "\n"


def _component(
    result: ScanResult, facts: Provenance, reference: str, source: str | None
) -> Component:
    links = (
        [ExternalReference(type=ExternalReferenceType.DISTRIBUTION, url=XsUri(source))]
        if source
        else []
    )
    return Component(
        type=ComponentType.MACHINE_LEARNING_MODEL,
        bom_ref=reference,
        name=_text(result.path),
        # Models carry no version, and the hash names exactly one content.
        version=f"sha256:{facts.sha256}",
        hashes=[HashType(alg=HashAlgorithm.SHA_256, content=facts.sha256)],
        licenses=_licenses(facts.licenses),
        external_references=links,
        properties=[
            Property(name="modelsentry:format", value=result.artifact_format),
            Property(name="modelsentry:size", value=str(facts.size)),
        ],
    )


def _licenses(declared: Sequence[str]) -> Iterator[License]:
    factory = LicenseFactory()
    acknowledgement = LicenseAcknowledgement.DECLARED
    for value in declared:
        if fixup_id(value):
            yield factory.make_with_id(value, acknowledgement=acknowledgement)
        elif len(declared) == 1 and is_expression(value):
            # CycloneDX allows an expression only as the single entry.
            yield factory.make_with_expression(value, acknowledgement=acknowledgement)
        else:
            yield factory.make_with_name(_text(value), acknowledgement=acknowledgement)


def _vulnerability(finding: Finding, reference: str, component: Component) -> Vulnerability:
    rule = RULES_BY_ID[finding.rule_id]
    source = VulnerabilitySource(name="ModelSentry", url=XsUri(rule_url(rule)))
    rating = VulnerabilityRating(
        source=source, severity=VulnerabilitySeverity(finding.severity.value)
    )
    location = finding.location
    where = [
        Property(name=f"modelsentry:{name}", value=_text(str(value)))
        for name, value in (("member", location.member), ("offset", location.offset))
        if value is not None
    ]
    return Vulnerability(
        bom_ref=reference,
        id=rule.rule_id,
        source=source,
        ratings=[rating],
        cwes=_cwes(rule),
        description=_text(finding.message),
        recommendation=rule.remediation,
        affects=[BomTarget(ref=component.bom_ref.value or reference)],
        properties=where,
    )


def _cwes(rule: Rule) -> list[int]:
    return [int(n) for title, _ in rule.references for n in _CWE.findall(title)]


def _text(value: str) -> str:
    """File names that are not valid UTF-8 contain surrogates, which no JSON reader accepts."""
    return value.encode("utf-8", "backslashreplace").decode("utf-8")
