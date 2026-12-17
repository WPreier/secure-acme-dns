# SPDX-License-Identifier: Apache-2.0
"""Offline checks against the actual lab binaries, not a sample CRA response."""

import hashlib
import json
import subprocess
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def run(*args):
    return subprocess.check_output(args)


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def load(data):
    return json.loads(data, object_pairs_hook=unique)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def contracts():
    schemas = {
        p.name.removesuffix(".schema.json"): load(p.read_bytes())
        for p in Path("schemas").glob("*.schema.json")
    }
    # Resolve only local schemas. No network access or implicit remote refs.
    registry = Registry()
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    return {
        name: Draft202012Validator(
            schema, registry=registry, format_checker=Draft202012Validator.FORMAT_CHECKER
        )
        for name, schema in schemas.items()
    }


def reject(validator, *cases):
    for case in cases:
        if validator.is_valid(case):
            raise AssertionError(f"invalid example accepted by {validator.schema['title']}")


def test_messages(validators):
    uid = "a947e303-0097-4104-814b-2d4ae5de8eac"
    stamp = "2026-12-16T21:30:00.125Z"
    req = dict(protocol_version=1, order_id=uid, requested_at=stamp, profile_id="web-nginx")
    v = validators["webhook-renew-request"]
    v.validate(req)
    reject(
        v, {}, req | {"force_reason": None}, req | {"domain": "invalid.test"},
        req | {"order_id": uid.upper()}, req | {"order_id": uid.replace("4104", "5104")},
        req | {"requested_at": "2026-02-30T21:30:00Z"}, req | {"requested_at": stamp[:-1] + "+00:00"},
    )
    for name in ["webhook-renew-response", "order-status"]:
        v = validators[name]
        normal = dict(reference=uid, updated_at=stamp, state="accepted")
        v.validate(normal)
        v.validate({"state": "not_due"})
        v.validate({"error_code": "UNAVAILABLE", "reference": uid})
        v.validate(normal | {"state": "activation_failed", "error_code": "ACTIVATION_FAILED"})
        reject(v, {}, normal | {"csr": "x"}, normal | {"state": "other"}, {"error_code": "upstream detail"})
    v = validators["profiles-config"]
    for kind in ["nginx", "apache", "sedat"]:
        profile = dict(
            schema_version=1, policy_epoch=1, environment="pebble",
            directory_url="https://127.0.0.1:14000/dir", acme_profile="classic",
            host_id="agent.lab.test", allowed_uid=1000, profile_id=f"web-{kind}",
            consumer_type=kind, dns_name=f"{kind}.lab.test.", dns_target=f"{kind}.auth.lab.test.",
        )
        v.validate(profile)
        reject(
            v, profile | {"allowed_uid": 0}, profile | {"environment": "production"},
            profile | {"directory_url": "https://invalid.test/dir"}, profile | {"dns_name": "other.lab.test."},
        )


def test_artifacts(validators):
    cli = "bin/secure-acme-cli"
    version = Path("LAB_VERSION").read_text().strip()
    assert version == "0.0.2" == run(cli, "version").decode().strip()
    assert run("bin/secure-acme-lab", "--version") == run(cli, "version")
    assert b"Labor" in run(cli, "cra-info")
    status = load(run(cli, "cra-info", "--json"))
    validators["cra-status"].validate(status)
    product = status["product"]
    reject(
        validators["cra-status"], status | {"profile_id": "web-nginx"},
        status | {"product": product | {"version": "0.0.0"}},
    )
    assert product["binary_sha256"] == digest(Path(cli).read_bytes())
    assert product["version"] == version and not product["cgo_enabled"]
    assert not status["conformity_seal"]["seal_verified"]
    assert status["support"]["update_status"] == "unknown"
    for name, path in [("sbom", "cyclonedx-1.6.json"), ("vex", "openvex-0.2.json")]:
        data = run(cli, name)
        assert data == Path("sbom", path).read_bytes() and status[name]["sha256"] == digest(data)

    vex = load(run(cli, "vex"))
    assert vex["@id"] == f"urn:secure-acme-dns:lab:{version}:vex:{vex['version']}"
    assert vex["statements"][0]["products"] == [{"@id": f"urn:secure-acme-dns:lab:{version}"}]
    assert vex["statements"][0]["vulnerability"]["name"] == "SAD-LAB-001"
    assert vex["statements"][0]["status"] == "affected"
    bom = load(run(cli, "sbom"))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["metadata"]["component"]["version"] == version
    assert bom["metadata"]["component"]["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    stdlib, sys = bom["components"]
    assert all(c["licenses"] == [{"license": {"id": "BSD-3-Clause"}}] for c in bom["components"])
    module_sum = sys["properties"][0]["value"]
    assert status["third_party_libraries"] == [
        {"name": sys["name"], "version": sys["version"], "license": "BSD-3-Clause", "go_sum": module_sum}
    ]
    for artifact in [cli, "bin/secure-acme-lab"]:
        info = load(run("go", "version", "-m", "-json", artifact))
        settings = {e["Key"]: e["Value"] for e in info["Settings"]}
        assert settings["CGO_ENABLED"] == "0" and settings["-trimpath"] == "true"
        assert product["git_commit"] == settings.get("vcs.revision", "unknown")
        assert info["GoVersion"] == stdlib["version"] == product["go_toolchain"]
        assert info["Deps"] == [{"Path": sys["name"], "Version": sys["version"], "Sum": module_sum}]
    notice = Path("NOTICE").read_bytes()
    assert run(cli, "licenses") == notice + Path("LICENSE").read_bytes()
    for root in [run("go", "env", "GOROOT"), run("go", "list", "-m", "-f", "{{.Dir}}", sys["name"])]:
        assert Path(root.decode().strip(), "LICENSE").read_bytes().strip() in notice


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O: contract checks require assertions")
    validators = contracts()
    test_messages(validators)
    test_artifacts(validators)
    print("OK: lab contracts, binary metadata, SBOM, VEX and license texts")
