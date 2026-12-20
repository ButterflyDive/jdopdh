#!/usr/bin/env python3
# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""
testcert — автоматизированный выпуск тестового ГОСТ-сертификата.

Запускается внутри образа signer (на openssl 1.1.1 + gost-engine + curl).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

DEFAULT_CA = "https://testgost2012.cryptopro.ru/certsrv"
PIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cryptopro-gost-tls-ca.pem")
# SHA-256 сертификата издателя TLS-серта УЦ («CryptoPro GOST TLS CA»).
# Эталон для bootstrap-докачки якоря: скачанный серт принимаем, только если хэш
# совпал — целостность гарантируется этим отпечатком, а не сетью (безопасно даже
# при загрузке без проверки TLS).
PIN_SHA256 = "ccc87ab4b386fdf1f8cc72e71a00975ed089079bef5e134a09f45600 0543da3c".replace(" ", "")

# Числовой OID -> имя поля, которое понимает openssl (gost-engine их регистрирует).
OID_TO_FIELD = {
    "2.5.4.3": "CN",
    "2.5.4.4": "surname",
    "2.5.4.42": "GN",
    "2.5.4.12": "title",
    "2.5.4.9": "street",
    "2.5.4.11": "OU",
    "2.5.4.10": "O",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.6": "C",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.2.643.3.131.1.1": "INN",       # ИНН физлица
    "1.2.643.100.1": "OGRN",          # ОГРН
    "1.2.643.100.3": "SNILS",         # СНИЛС
    "1.2.643.100.5": "OGRNIP",        # ОГРНИП
}

# Псевдонимы -> каноничное имя поля openssl.
ALIAS = {
    "SN": "surname", "SURNAME": "surname",
    "GIVENNAME": "GN", "G": "GN",
    "EMAIL": "emailAddress", "EMAILADDRESS": "emailAddress", "E": "emailAddress",
    "STREET": "street", "STREETADDRESS": "street",
    "T": "title", "TITLE": "title",
    "ORGANIZATION": "O", "ORGANIZATIONALUNIT": "OU",
    "COUNTRY": "C", "LOCALITY": "L", "STATE": "ST",
    "COMMONNAME": "CN",
}

OID_RE = re.compile(r"^\d+(\.\d+)+$")


def canonical_key(key):
    """Каноничное имя поля для сравнения ключей DN (OID и псевдонимы сводятся к одному)."""
    if OID_RE.match(key):
        return OID_TO_FIELD.get(key, key)
    return ALIAS.get(key.upper(), key)


def die(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


def field_for(key, custom_oids):
    """Возвращает имя поля openssl для ключа DN, регистрируя незнакомые OID-ы."""
    if OID_RE.match(key):
        if key in OID_TO_FIELD:
            return OID_TO_FIELD[key]
        name = f"custOID{len(custom_oids)}"
        custom_oids[name] = key
        return name
    return ALIAS.get(key.upper(), key)


def build_req_cnf(dn_items):
    """Собирает конфиг для `openssl req` (prompt=no, UTF-8, кастомные OID-ы)."""
    custom_oids = {}
    lines_dn = []
    for i, (key, value) in enumerate(dn_items):
        field = field_for(key, custom_oids)
        # префикс "i." делает ключи уникальными (openssl его отбрасывает),
        # что разрешает повторяющиеся поля (несколько OU и т.п.)
        lines_dn.append(f"{i}.{field} = {value}")

    parts = []
    if custom_oids:
        parts.append("oid_section = new_oids\n")
        parts.append("[new_oids]")
        for name, oid in custom_oids.items():
            parts.append(f"{name} = {oid}")
        parts.append("")
    parts += [
        "[req]",
        "prompt = no",
        "utf8 = yes",
        "string_mask = utf8only",
        "distinguished_name = dn",
        "",
        "[dn]",
        *lines_dn,
        "",
    ]
    return "\n".join(parts)


def load_dn(dn_path, sets):
    """DN из JSON (как в инструкции) + оверрайды --set key=value. Порядок сохраняется."""
    items = []
    if dn_path:
        with open(dn_path, encoding="utf-8") as f:
            data = json.load(f, object_pairs_hook=list)  # сохраняем порядок и дубликаты
        items = [(str(k), str(v)) for k, v in data]
    # оверрайды: заменяют существующий ключ или добавляют новый
    for s in sets or []:
        if "=" not in s:
            die(f"--set ожидает key=value, получено: {s}")
        k, v = s.split("=", 1)
        k, v = k.strip(), v.strip()
        ck = canonical_key(k)
        for idx, (ek, _) in enumerate(items):
            if canonical_key(ek) == ck:
                items[idx] = (k, v)
                break
        else:
            items.append((k, v))
    if not items:
        die("пустой DN: укажите --dn файл.json и/или --set key=value")
    return items


def gen_key_and_csr(dn_items, bits, paramset, workdir):
    key_path = os.path.join(workdir, "key.pem")
    csr_path = os.path.join(workdir, "csr.pem")
    cnf_path = os.path.join(workdir, "req.cnf")
    with open(cnf_path, "w", encoding="utf-8") as f:
        f.write(build_req_cnf(dn_items))

    algo = "gost2012_256" if bits == 256 else "gost2012_512"
    r = run(["openssl", "genpkey", "-algorithm", algo,
             "-pkeyopt", f"paramset:{paramset}", "-out", key_path])
    if r.returncode != 0:
        die(f"genpkey: {r.stderr.decode(errors='ignore')}")

    r = run(["openssl", "req", "-new", "-key", key_path,
             "-config", cnf_path, "-out", csr_path])
    if r.returncode != 0:
        die(f"req (CSR): {r.stderr.decode(errors='ignore')}")
    return key_path, csr_path


def curl(args, cacert, insecure, timeout):
    base = ["curl", "-sS", "-m", str(timeout)]
    if insecure:
        base.append("-k")
    elif cacert:
        base += ["--cacert", cacert]
    r = run(base + args)
    if r.returncode != 0:
        die(f"curl: {r.stderr.decode(errors='ignore').strip()}")
    return r.stdout


def submit_and_fetch(csr_path, ca, template, cacert, insecure, timeout):
    csr = open(csr_path, encoding="utf-8").read()
    resp = curl([
        "--data-urlencode", "Mode=newreq",
        "--data-urlencode", f"CertRequest={csr}",
        "--data-urlencode", f"CertAttrib=CertificateTemplate:{template}",
        "--data-urlencode", "SaveCert=yes",
        "--data-urlencode", "TargetStoreFlags=0",
        "--data-urlencode", "FriendlyType=testcert",
        "--data-urlencode", "ThumbPrint=",
        f"{ca}/certfnsh.asp",
    ], cacert, insecure, timeout).decode("utf-8", errors="ignore")

    m = re.search(r"certnew\.cer\?ReqID=(\d+)", resp, re.I)
    if not m:
        hint = re.search(r"(?:Причина|Reason|disposition|denied|под рассмотрением|"
                         r"pending|Ошибка|Error)[^<\r\n]{0,120}", resp, re.I)
        detail = hint.group(0).strip() if hint else "УЦ не вернул ReqID"
        die(f"заявка не выдана: {detail}")
    reqid = m.group(1)

    cert = curl([f"{ca}/certnew.cer?ReqID={reqid}&Enc=b64"], cacert, insecure, timeout)
    p7b = curl([f"{ca}/certnew.p7b?ReqID={reqid}&Enc=b64"], cacert, insecure, timeout)
    return reqid, cert, p7b


def p7b_to_chain(p7b_bytes, workdir):
    """PKCS7 -> PEM-цепочка сертификатов (без текстовых заголовков)."""
    p7 = os.path.join(workdir, "chain.p7b")
    with open(p7, "wb") as f:
        f.write(p7b_bytes)
    r = run(["openssl", "pkcs7", "-in", p7, "-print_certs", "-outform", "PEM"])
    out = r.stdout.decode(errors="ignore")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                        out, re.S)
    return ("\n".join(blocks) + "\n").encode() if blocks else p7b_bytes


def cert_summary(cert_path):
    r = run(["openssl", "x509", "-in", cert_path, "-noout",
             "-subject", "-issuer", "-dates", "-nameopt", "utf8"])
    return r.stdout.decode(errors="ignore").strip()


def _cert_sha256(pem_block):
    """SHA-256 сертификата (по DER) из PEM-блока."""
    b64 = "".join(l for l in pem_block.splitlines() if "CERTIFICATE" not in l)
    return hashlib.sha256(base64.b64decode(b64)).hexdigest()


def bootstrap_anchor(ca_url, out_path, timeout):
    """Докачивает якорь GOST-TLS, если PIN-файла нет: тянет цепочку с сервера УЦ и
    сохраняет серт, чей SHA-256 == PIN_SHA256 (иначе — отказ). Возвращает путь."""
    host = urlparse(ca_url).hostname
    port = urlparse(ca_url).port or 443
    print(f"-> якорь GOST-TLS не найден, докачиваю с {host}:{port} ...")
    r = subprocess.run(
        ["openssl", "s_client", "-connect", f"{host}:{port}",
         "-servername", host, "-showcerts"],
        input=b"", capture_output=True, timeout=timeout + 10)
    out = r.stdout.decode(errors="ignore")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                        out, re.S)
    for block in blocks:
        if _cert_sha256(block) == PIN_SHA256:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(block + "\n")
            print(f"   якорь проверен по SHA-256 и сохранён: {out_path}")
            return out_path
    die("не удалось получить доверенный якорь: в цепочке сервера нет сертификата "
        f"с ожидаемым отпечатком {PIN_SHA256}")


def resolve_cacert(cacert, insecure, workdir, ca_url, timeout):
    """Возвращает путь к доверенному корню, докачивая его при отсутствии."""
    if insecure:
        return None
    if cacert and os.path.exists(cacert):
        return cacert
    return bootstrap_anchor(ca_url, os.path.join(workdir, "anchor.pem"), timeout)


def main():
    ap = argparse.ArgumentParser(
        description="Выпуск тестового ГОСТ-сертификата в тестовом УЦ КриптоПро")
    ap.add_argument("--dn", help="JSON-файл с DN (формат как в инструкции)")
    ap.add_argument("--set", action="append", metavar="KEY=VAL", default=[],
                    help="переопределить/добавить поле DN (можно несколько раз)")
    ap.add_argument("--sets", metavar="K1=V1;K2=V2",
                    help="то же, но одной строкой через ';' (для make)")
    ap.add_argument("--bits", type=int, choices=(256, 512), required=True,
                    help="размер ключа ГОСТ Р 34.10-2012")
    ap.add_argument("--paramset", default="A", help="paramset кривой (по умолчанию A)")
    ap.add_argument("--name", default="testcert", help="префикс выходных файлов")
    ap.add_argument("--out", default=".", help="каталог для вывода")
    ap.add_argument("--ca", default=DEFAULT_CA, help="базовый URL certsrv тестового УЦ")
    ap.add_argument("--template", default="User", help="шаблон сертификата (CertAttrib)")
    ap.add_argument("--cacert", default=PIN,
                    help="доверенный корень для GOST-TLS (по умолчанию вшитый)")
    ap.add_argument("--insecure", action="store_true",
                    help="не проверять TLS-сертификат УЦ (не рекомендуется)")
    ap.add_argument("--timeout", type=int, default=45, help="таймаут HTTP, сек")
    args = ap.parse_args()

    sets = list(args.set)
    if args.sets:
        sets += [s for s in args.sets.split(";") if s.strip()]
    dn_items = load_dn(args.dn, sets)

    os.makedirs(args.out, exist_ok=True)
    with tempfile.TemporaryDirectory() as workdir:
        cacert = resolve_cacert(args.cacert, args.insecure, workdir, args.ca, args.timeout)

        print(f"-> генерация ключа ГОСТ-2012-{args.bits} и CSR ...")
        key_path, csr_path = gen_key_and_csr(dn_items, args.bits, args.paramset, workdir)

        print(f"-> отправка заявки в УЦ ({args.ca}) ...")
        reqid, cert, p7b = submit_and_fetch(
            csr_path, args.ca, args.template, cacert, args.insecure, args.timeout)
        print(f"   заявка выдана, ReqID={reqid}")

        prefix = os.path.join(args.out, args.name)
        out_key, out_cer, out_chain = prefix + ".key", prefix + ".cer", prefix + ".chain.pem"
        with open(out_key, "wb") as f:
            f.write(open(key_path, "rb").read())
        with open(out_cer, "wb") as f:
            f.write(cert)
        with open(out_chain, "wb") as f:
            f.write(p7b_to_chain(p7b, workdir))

    # владелец файлов = хост-пользователь (при запуске из docker)
    uid, gid = os.environ.get("HOST_UID"), os.environ.get("HOST_GID")
    if uid and gid:
        for p in (out_key, out_cer, out_chain):
            try:
                os.chown(p, int(uid), int(gid))
            except OSError:
                pass

    print("\n" + cert_summary(out_cer))
    print(f"\n-> {out_key}\n-> {out_cer}\n-> {out_chain}")


if __name__ == "__main__":
    main()
