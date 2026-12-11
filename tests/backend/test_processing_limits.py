"""Processing limits set from the web apply to uploads and stay within the server's memory."""
import json

from koda_tracker import main, processing_limits
from koda_tracker.config import get_settings
from test_large_sbom_upload import cyclonedx
from test_sbom_archives import context, upload  # noqa: F401

URL = "/api/v1/settings/processing-limits"


def test_recommendation_fits_the_measured_ubuntu_host_on_eight_gib():
    advice = processing_limits.recommended(8 * 1024**3)
    assert advice["max_sbom_components"] >= 155_591 and advice["max_sbom_relationships"] >= 18_792_639
    assert processing_limits.recommended(4 * 1024**3)["max_sbom_components"] < 155_591
    assert all(value == 0 for value in processing_limits.recommended(0).values())


def test_web_limit_applies_to_uploads_and_reset_restores_the_server_value(context, monkeypatch):
    monkeypatch.setattr(main, "LARGE_DOCUMENT_THRESHOLD", 512)
    monkeypatch.setattr(processing_limits, "available_memory", lambda: (8 * 1024**3, "container"))
    view = context.client.get(URL).json()
    item = next(entry for entry in view["items"] if entry["key"] == "maxSbomDependencies")
    assert item["serverDefault"] == item["effective"] == 100_000 and item["webValue"] is None
    assert item["maximum"] == item["recommended"] >= 155_591

    too_large = context.client.put(URL, json={"values": {"maxSbomDependencies": item["maximum"] + 1}}, headers=context.headers)
    assert too_large.status_code == 422
    assert context.client.put(URL, json={"values": {"bogus": 1}}, headers=context.headers).status_code == 422
    assert context.client.put(URL, json={"values": {"maxSbomDependencies": 1}}).status_code == 403

    saved = context.client.put(URL, json={"values": {"maxSbomDependencies": 1}}, headers=context.headers)
    assert saved.status_code == 200
    assert next(entry for entry in saved.json()["items"] if entry["key"] == "maxSbomDependencies")["effective"] == 1
    rejected = upload(context, json.dumps(cyclonedx()).encode())
    assert rejected.status_code == 422 and "TRACKER_MAX_SBOM_DEPENDENCIES" in rejected.text

    assert context.client.put(URL, json={"values": {"maxSbomDependencies": None}}, headers=context.headers).status_code == 200
    assert get_settings().max_sbom_dependencies == 100_000
    assert upload(context, json.dumps(cyclonedx()).encode()).status_code == 202
