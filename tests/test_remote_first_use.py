"""The first remote commands a user types: clone, remote add, a wrong token, a private CA."""

from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
from pathlib import Path

import pytest

from opentine import cli
from opentine.graph import Run
from opentine.remote._admission_policy import PolicyCheck, parse_policy
from opentine.remote._vsa import TrustPolicyAdmission
from opentine.repository import Repo
from opentine.repository.client import capabilities, push
from tests.test_leave_service import TOKEN, _serve


@pytest.fixture
def served(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("TINE_REMOTE_TOKEN", TOKEN)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.chdir(tmp_path)
    httpd, url, app = _serve(tmp_path / "server")
    local = Repo.init(tmp_path / "local")
    run = local.put_run(Run(id="r")).run_id
    local.update_ref("heads/main", run, expected_old=local.read_ref("heads/main"))
    push(local, url, tenant="acme", token=TOKEN)
    yield httpd, url, app, local
    httpd.shutdown()
    httpd.server_close()


def _tine(capsys, *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    out, err = capsys.readouterr()
    return code, " ".join(out.split()), " ".join(err.split())


def test_a_clone_saves_its_origin_and_never_the_token(served, tmp_path, monkeypatch, capsys):
    url = served[1]
    (tmp_path / "tok.txt").write_text(TOKEN + "\n", encoding="utf-8")
    (tmp_path / "tok.txt").chmod(0o600)
    monkeypatch.delenv("TINE_REMOTE_TOKEN")
    args = ("share", "clone", url, "one", "--tenant", "acme")
    assert _tine(capsys, *args, "--token-file", "tok.txt")[0] == 0
    assert _tine(capsys, "share", "pull", "--repo", "one")[0] == 0
    monkeypatch.chdir(tmp_path / "one")  # the token file is found from any folder
    assert _tine(capsys, "share", "fetch", "origin")[0] == 0
    saved = json.loads(Path(".tine/porcelain.json").read_text(encoding="utf-8"))["remotes"]
    token_file = (tmp_path / "tok.txt").as_posix()
    assert saved == {"origin": {"url": url, "tenant": "acme", "token_file": token_file}}

    monkeypatch.chdir(tmp_path)
    embedded = f"{url}/v1/tenants/acme"
    assert _tine(capsys, "share", "clone", embedded, "two", "--token", TOKEN)[0] == 0
    text = Path("two/.tine/porcelain.json").read_text(encoding="utf-8")
    assert json.loads(text)["remotes"] == {"origin": {"url": embedded}} and TOKEN not in text


def test_a_url_with_credentials_is_neither_cloned_nor_stored(served, capsys):
    url = served[1].replace("http://", f"http://me:{TOKEN}@")
    code, out, err = _tine(capsys, "share", "clone", url, "one", "--tenant", "acme")
    assert code == 1 and TOKEN not in out + err and not Path("one").exists()


def test_a_wrong_token_or_tenant_says_what_to_check_and_leaves_no_folder(
    served, monkeypatch, capsys
):
    url = served[1]
    code, _, err = _tine(capsys, "share", "clone", url, "one", "--tenant", "nobody")
    assert code == 1 and "tenant nobody was not found, or this token may not read it" in err
    assert not Path("one").exists()
    Path("kept").mkdir()
    for target in ("t/u/one", "kept/u/one"):
        assert _tine(capsys, "share", "clone", url, target, "--tenant", "nobody")[0] == 1
    assert not Path("t").exists() and list(Path("kept").iterdir()) == []
    monkeypatch.setenv("TINE_REMOTE_TOKEN", "wrong-" + "x" * 28)
    Path("mine").mkdir()
    Path("mine/notes.txt").write_text("keep", encoding="utf-8")
    Repo.init("empty")
    for target in ("mine", "empty"):
        code, _, err = _tine(capsys, "share", "clone", url, target, "--tenant", "acme")
        assert code == 1 and "check --token-file or TINE_REMOTE_TOKEN" in err
        assert "wrong-" not in err
    assert [path.name for path in Path("mine").iterdir()] == ["notes.txt"]
    assert Path("empty/.tine/config.json").is_file()  # it was there before


def test_a_push_the_trust_policy_refuses_names_the_ref(served, capsys):
    _, url, app, local = served
    run = local.read_ref("heads/main")
    note = local.put("annotation", {"target_id": run, "labels": {"k": "v"}})
    name = "annotations/" + run.rsplit(":", 1)[1]
    local.update_ref(name, note, expected_old=local.read_ref(name))
    document = {"kind": "opentine.admission-policy", "version": 1, "refs": ["heads/*"]}

    def admit(*refs: str) -> None:
        policy = parse_policy("p", json.dumps({**document, "refs": refs}).encode())
        app.service.admission = TrustPolicyAdmission(PolicyCheck([policy]))

    admit("heads/*")
    with pytest.raises(ValueError, match=f"trust policy does not admit {name}$"):
        push(local, url, tenant="acme", token=TOKEN)
    admit("heads/*", "annotations/*")
    push(local, url, tenant="acme", token=TOKEN)


def test_remote_add_says_when_the_url_names_no_tenant(served, capsys):
    url = served[1]
    Repo.init(".")
    code, _, err = _tine(capsys, "share", "remote", "add", "bare", f"{url}/acme")
    assert code == 0 and "https://HOST/v1/tenants/TENANT" in err
    code, _, err = _tine(capsys, "share", "pull", "bare")
    assert code == 1 and "https://HOST/v1/tenants/TENANT" in err
    for name, argv in (("full", [f"{url}/v1/tenants/acme"]), ("flag", [url, "--tenant", "acme"])):
        assert _tine(capsys, "share", "remote", "add", name, *argv) == (
            0,
            f"remote add: {name}",
            "",
        )
    code, _, err = _tine(capsys, "share", "remote", "add", "bad", url, "--tenant", "No Such")
    assert code == 1 and "tenant must match" in err


def _self_signed(folder: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test server")])
    now = datetime.datetime.now(datetime.UTC)
    address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([address]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem, private = folder / "cert.pem", folder / "cert.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return pem, private


def test_ssl_cert_file_makes_the_client_trust_a_private_ca(served, tmp_path, monkeypatch, capsys):
    httpd, url, _, _ = served
    pem, key = _self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pem, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    url = url.replace("http://", "https://")
    clone = ("share", "clone", url, "one", "--tenant", "acme")
    for extra in ((), ("--allow-insecure",)):  # the certificate is checked either way
        code, _, err = _tine(capsys, *clone, *extra)
        assert code == 1 and "set SSL_CERT_FILE to its PEM file" in err
    monkeypatch.setenv("SSL_CERT_FILE", str(pem))
    assert _tine(capsys, *clone)[0] == 0
    assert capabilities(url)["object_format"] == "opentine-v3"
    code, _, err = _tine(capsys, *clone[:2], url.replace("127.0.0.1", "localhost"), "two",
                         "--tenant", "acme")  # fmt: skip
    assert code == 1 and "CERTIFICATE_VERIFY_FAILED" in err  # the host name is still checked
    (tmp_path / "empty.pem").write_text("no certificate here", encoding="utf-8")
    for bad in ("empty.pem", "missing.pem"):
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / bad))
        code, _, err = _tine(capsys, "share", "fetch", "origin", "--repo", "one")
        assert code == 1 and "is not a readable PEM file of CAs" in err


def test_the_private_ca_context_keeps_every_check(tmp_path, monkeypatch):
    from opentine.repository._http_tls import authorities

    monkeypatch.setenv("SSL_CERT_FILE", str(_self_signed(tmp_path)[0]))
    context = authorities("https://remote.example")
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert authorities("http://127.0.0.1:1") is True
