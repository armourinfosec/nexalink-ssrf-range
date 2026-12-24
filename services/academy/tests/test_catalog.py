"""The lab catalogue: manifests in the schema of docs/contracts.md §10, validated before the academy starts."""
from __future__ import annotations

import copy
import os
from pathlib import Path

import pytest
import yaml

from academy.catalog import (ACCOUNTS, CATEGORIES, DIFFICULTIES, ENGINE_LABELS, Catalog, ManifestError,
                             load_manifest_file, validate_manifest)
from conftest import FIXTURES, LAB_IDS

BAS = FIXTURES / "labs" / "bas-01-webhook-loopback" / "lab-manifest.yaml"
GQL = FIXTURES / "labs" / "gql-ins-01-media-callback-chain" / "lab-manifest.yaml"


def manifest(path: Path = BAS) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_fixture_catalogue_loads_in_lab_order():
    catalog = Catalog(FIXTURES / "labs")
    assert [lab.id for lab in catalog.labs] == LAB_IDS
    assert [lab.lab_code for lab in catalog.labs] == ["BAS-01", "RBD-01", "REST-01", "GQL-INS-01"]
    assert catalog.categories() == ["Basic SSRF", "DNS rebinding", "REST API", "GraphQL API"]
    assert catalog.engines() == [("previews", "requests (previews)"), ("hooks", "requests (hooks)"),
                                 ("connectors", "Node http and fetch (connectors)"), ("media", "PHP curl (media)")]
    assert catalog.apis() == [("rest", "REST"), ("graphql", "GraphQL")]
    assert catalog.by_code["GQL-INS-01"].id == "gql-ins-01-media-callback-chain"
    bas = catalog.get("bas-01-webhook-loopback")
    assert "Send test" in bas.walkthrough_md
    assert bas.account_rows == [{"username": "maya.chen", "role": "Owner", "workspace": "Larkspur Logistics",
                                 "sign_in": "/login"}]
    assert bas.app_path == "/integrations/webhooks" and not bas.hides_parameter
    assert bas.engine_text == "requests 2.34.2 (Python)"
    gql = catalog.get("gql-ins-01-media-callback-chain")
    assert gql.hides_parameter and gql.difficulty_class == "b-insane"
    assert gql.technique_title == "Blind SSRF" and gql.technique_titles == ["Blind SSRF", "DNS rebinding"]
    assert gql.api_label == "GraphQL" and gql.api_entry["endpoint"] == "/graphql"
    assert "zzsolutionmarker" in gql.solution_code


def test_the_shipped_catalogue_validates():
    """Whatever manifests this build carries (labs/, copied into the image) pass the same validation."""
    shipped = Path(os.environ.get("LABS_DIR") or "/opt/nexalink/labs")
    if not shipped.is_dir():
        shipped = Path(__file__).resolve().parents[3] / "labs"
    catalog = Catalog(shipped)            # raises ManifestError on any invalid manifest
    for lab in catalog.labs:
        assert lab.category in CATEGORIES and lab.difficulty in DIFFICULTIES and lab.worker in ENGINE_LABELS
        assert lab.cwe["primary"] == "CWE-918"
    assert len({lab.lab_code for lab in catalog.labs}) == len(catalog.labs)


def test_the_ten_categories_and_three_apis_in_order():
    assert list(CATEGORIES) == ["Basic SSRF", "Cloud metadata", "Filter bypass", "Redirects", "DNS rebinding",
                                "URL schemes", "Blind SSRF", "Documents and renderers", "Second-order",
                                "Request headers", "REST API", "SOAP API", "GraphQL API"]
    assert [v[0] for v in CATEGORIES.values()][:10] == [
        "basic", "cloud-metadata", "filter-bypass", "redirects", "dns-rebinding", "url-schemes", "blind",
        "documents", "second-order", "headers"]
    assert DIFFICULTIES == ("Beginner", "Intermediate", "Advanced", "Very Hard", "Insane")
    assert list(ENGINE_LABELS) == ["previews", "hooks", "imports", "feeds", "connectors", "media", "export"]
    assert list(ACCOUNTS) == ["maya.chen", "leo.martins", "omar.haddad", "priya.nair"]


def _broken(change, path: Path = BAS) -> dict:
    data = copy.deepcopy(manifest(path))
    change(data)
    return data


@pytest.mark.parametrize("change, message", [
    (lambda d: d.pop("objective"), "missing keys"),
    (lambda d: d["application"].pop("entry"), "application missing"),
    (lambda d: d["engine"].pop("worker"), "engine missing"),
    (lambda d: d.update(category="Open redirect"), "unknown category"),
    (lambda d: d.update(difficulty="Expert"), "unknown difficulty"),
    (lambda d: d.update(code="BAS-1"), "code must look like"),
    (lambda d: d.update(code="CLD-01"), "starts with BAS"),
    (lambda d: d.update(code="BAS-VH-01"), "level part"),
    (lambda d: d.update(number="1"), "number must be"),
    (lambda d: d.update(api="rest"), "API categories only"),
    (lambda d: d.update(techniques=["sqli"]), "techniques must list"),
    (lambda d: d["cwe"].update(primary="CWE-601"), "CWE-918"),
    (lambda d: d["engine"].update(worker="browser"), "engine.worker"),
    (lambda d: d["completion"].update(type="flag"), "unknown completion type"),
    (lambda d: d.update(hints=["one", "two"]), "three hints"),
    (lambda d: d.update(learning_objectives=[]), "learning_objectives"),
    (lambda d: d["application"].update(operations=[]), "operations"),
    (lambda d: d["application"].update(accounts=["jonas.weber"]), "unknown account"),
    (lambda d: d["application"].update(entry="integrations"), "application.entry"),
    (lambda d: d["implementation"].update(vulnerable="services/hooks/worker/ops/webhooks.py"), "implementation"),
    (lambda d: d["reset"].update(procedure=[]), "procedure"),
    (lambda d: d.update(prerequisites="BAS-01"), "prerequisites"),
])
def test_invalid_manifests_are_refused(change, message):
    with pytest.raises(ManifestError, match=message):
        validate_manifest(_broken(change), "fixture")


@pytest.mark.parametrize("change, message", [
    (lambda d: d.pop("technique"), "needs a technique"),
    (lambda d: d.update(technique="GraphQL API"), "needs a technique"),
    (lambda d: d.update(api="rest"), "api must be 'graphql'"),
    (lambda d: d.pop("api_entry"), "api_entry needs"),
    (lambda d: d["api_entry"].pop("docs"), "api_entry needs"),
    (lambda d: d.pop("solution"), "solution script"),
    (lambda d: d.update(difficulty="Very Hard"), "level part"),
])
def test_invalid_api_and_insane_manifests_are_refused(change, message):
    with pytest.raises(ManifestError, match=message):
        validate_manifest(_broken(change, GQL), "fixture")


def test_folder_name_and_duplicates(tmp_path):
    lab_dir = tmp_path / "labs" / "wrong-folder"
    lab_dir.mkdir(parents=True)
    (lab_dir / "lab-manifest.yaml").write_text(BAS.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ManifestError, match="must match its folder name"):
        load_manifest_file(lab_dir / "lab-manifest.yaml")
    for name in ("bas-01-webhook-loopback",):
        copy_dir = tmp_path / "dupes" / name
        copy_dir.mkdir(parents=True)
        (copy_dir / "lab-manifest.yaml").write_text(BAS.read_text(encoding="utf-8"), encoding="utf-8")
    other = tmp_path / "dupes" / "bas-02-other"
    other.mkdir()
    data = manifest()
    data.update(id="bas-02-other", number=2)
    (other / "lab-manifest.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ManifestError, match="duplicate lab code"):
        Catalog(tmp_path / "dupes")
    (tmp_path / "yaml" / "x").mkdir(parents=True)
    (tmp_path / "yaml" / "x" / "lab-manifest.yaml").write_text("id: [unclosed\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="invalid YAML"):
        Catalog(tmp_path / "yaml")


def test_missing_labs_folder_gives_an_empty_catalogue(tmp_path):
    assert Catalog(tmp_path / "nothing").labs == []
