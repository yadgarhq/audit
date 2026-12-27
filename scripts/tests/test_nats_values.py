"""THE BROKER HOP IN THE CHART (plan stage AU6, criterion 10; ADR-1697).

Given the NATS user, the password Secret or `nats.tls.enabled` absent from the
values, `helm template` fails naming the key. `nats.user` defaults to `audit`
and `nats.passwordSecret` to `nats-auth-audit`. A good render hands the binary
every `NATS_*` variable it requires and mounts the password as a directory.

Every render starts from `chart/ci/values.yaml`, as the other suites here do,
because `tls.enabled`, `auditDb.tls.enabled` and `nats.tls.enabled` carry no
default. NOT A SKIP without helm (ADR-0650).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "chart"
CI_VALUES = CHART / "ci" / "values.yaml"


def render(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    assert binary, "helm is not on PATH; this suite renders the chart (ADR-0650)"
    return subprocess.run(
        [binary, "template", "x", str(CHART), "-f", str(CI_VALUES), *arguments],
        capture_output=True,
        text=True,
    )


def deployment(stdout: str) -> dict:
    for document in yaml.safe_load_all(stdout):
        if document and document.get("kind") == "Deployment":
            return document
    raise AssertionError("the render holds no Deployment")


def environment(stdout: str) -> dict[str, str]:
    container = deployment(stdout)["spec"]["template"]["spec"]["containers"][0]
    return {e["name"]: e.get("value") for e in container["env"]}


def test_the_shipped_defaults_name_the_audit_account_and_its_secret():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["nats"]["user"] == "audit"
    assert values["nats"]["passwordSecret"] == "nats-auth-audit"
    assert "tls" not in values["nats"], "nats.tls.enabled ships no default (ADR-0845)"


@pytest.mark.parametrize(
    ("override", "key"),
    [
        ("nats.user=null", "`nats.user`"),
        ("nats.user=", "`nats.user`"),
        ("nats.passwordSecret=null", "`nats.passwordSecret`"),
        ("nats.passwordSecret=", "`nats.passwordSecret`"),
        ("nats.tls=null", "`nats.tls.enabled`"),
        ("nats.url=", "`nats.url`"),
        ("nats.passwordSecretKey=", "`nats.passwordSecretKey`"),
        ("nats.tls.caSecret=", "`nats.tls.caSecret`"),
    ],
)
def test_a_missing_broker_key_refuses_the_render_naming_it(override, key):
    result = render("--set", override)
    assert result.returncode != 0, f"{override} rendered:\n{result.stdout[:400]}"
    assert key in result.stderr, result.stderr


def test_a_null_tls_switch_is_refused_naming_its_path():
    result = render("--set", "nats.tls.enabled=null")
    assert result.returncode != 0
    assert "nats" in result.stderr and "enabled" in result.stderr, result.stderr


def test_a_quoted_tls_switch_is_refused():
    result = render("--set-string", "nats.tls.enabled=true")
    assert result.returncode != 0


def test_a_good_render_hands_the_binary_every_broker_variable():
    result = render()
    assert result.returncode == 0, result.stderr
    env = environment(result.stdout)
    assert env["NATS_URL"] == "nats://nats:4222"
    assert env["NATS_USER"] == "audit"
    assert env["NATS_PASSWORD_FILE"] == "/var/run/secrets/nats/password"
    assert env["NATS_TLS_ENABLED"] == "1"
    assert env["NATS_TLS_CA_FILE"] == "/var/run/config/nats-ca/ca.pem"
    pod = deployment(result.stdout)["spec"]["template"]["spec"]
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert volumes["nats-password"]["secret"]["secretName"] == "nats-auth-audit"
    assert volumes["nats-password"]["secret"]["items"] == [
        {"key": "password", "path": "password"}
    ]
    mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
    assert mounts["nats-password"]["mountPath"] == "/var/run/secrets/nats"
    assert "subPath" not in mounts["nats-password"], "a directory mount, never subPath"


def test_the_broker_presents_the_pod_leaf_when_one_is_named():
    result = render(
        "--set", "auditDb.tls.enabled=false", "--set", "auditDb.tls.clientCertSecret=audit-caller-tls"
    )
    assert result.returncode == 0, result.stderr
    env = environment(result.stdout)
    assert env["NATS_TLS_CLIENT_CERT_FILE"] == "/var/run/secrets/client-cert/client.crt"
    assert env["NATS_TLS_CLIENT_KEY_FILE"] == "/var/run/secrets/client-cert/client.key"
    assert "AUDIT_DB_TLS_CLIENT_CERT_FILE" not in env
    pod = deployment(result.stdout)["spec"]["template"]["spec"]
    assert "client-cert" in {v["name"] for v in pod["volumes"]}


def test_a_cleartext_broker_mounts_no_ca():
    result = render("--set", "nats.tls.enabled=false")
    assert result.returncode == 0, result.stderr
    env = environment(result.stdout)
    assert env["NATS_TLS_ENABLED"] == "0"
    assert "NATS_TLS_CA_FILE" not in env
    pod = deployment(result.stdout)["spec"]["template"]["spec"]
    assert "nats-ca" not in {v["name"] for v in pod["volumes"]}


def test_the_ingress_policy_admits_the_gateway_on_50052_and_declares_no_egress():
    result = render("--set", "networkPolicy.enabled=true")
    assert result.returncode == 0, result.stderr
    policies = [
        d for d in yaml.safe_load_all(result.stdout) if d and d.get("kind") == "NetworkPolicy"
    ]
    assert len(policies) == 1
    spec = policies[0]["spec"]
    assert spec["policyTypes"] == ["Ingress"], "no egress rule (module egress is declined)"
    assert "egress" not in spec
    rule = spec["ingress"][0]
    assert rule["ports"] == [{"protocol": "TCP", "port": 50052}]
    assert rule["from"] == [{"podSelector": {"matchLabels": {"app": "gateway"}}}]
    assert spec["podSelector"] == {"matchLabels": {"app": "audit"}}
