import pytest


@pytest.fixture(autouse=True)
def api_test_key(monkeypatch):
    monkeypatch.setenv("SECURESPHERE_API_KEY", "test-api-key")
    monkeypatch.delenv("SECURESPHERE_SBOM_SITE_PACKAGES", raising=False)
    monkeypatch.setenv("SECURESPHERE_BUILD_ENABLED", "false")
    monkeypatch.setenv("SECURESPHERE_SIGNING_ENABLED", "false")
    monkeypatch.setenv("SECURESPHERE_CONTAINER_ENABLED", "false")
    monkeypatch.setenv("SECURESPHERE_POLICY_ENABLED", "false")
    monkeypatch.setenv("SECURESPHERE_DEPLOYMENT_ENABLED", "false")
    monkeypatch.delenv("SECURESPHERE_ADMISSION_TOKEN", raising=False)
    monkeypatch.setenv("SECURESPHERE_RUNTIME_ENABLED", "false")
    monkeypatch.delenv("SECURESPHERE_RUNNER_URL", raising=False)
