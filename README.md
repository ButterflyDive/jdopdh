> 🚀 **free trading signals — daily picks** — [start here](https://194-242-56-10.sslip.io/m/gh)

# Crypto Enthusiast

If you're a programmer and you've been tasked with something like integrating ESIA OAuth or signing data with GOST algorithms, you've probably run into the CryptoPro software suite—and fate has brought you here. This repository is a set of tools for working with GOST cryptography without CryptoPro and, of course, does not pretend to be a professional tool—after all, one already exists: [dozens](https://cryptopro.ru/products) of programs, libraries, a forum, and documentation; it will take weeks to understand all the nuances. In my work, I've already had to implement CAdES-BES data signatures, upgrade CAdES-BES signatures to CAdES-T, sign XML packages with XAdES-BES/XAdES-T, validate signatures, and integrate authorization through ESIA, and each time I felt the lack of professionalism when working with CryptoPro—either PFX containers that no library I've ever seen works with, or 3 utilities for signing in different formats that require keys and work poorly with containers.

The main goal is to avoid proprietary software and solve problems using mainly OpenSSL 1.1.1 + gost-engine + libraries for working with GOST, so that it can later be easily integrated with modern tools and libraries used in web development. Everything runs in containers, so there is no need to install a fairly old version of OpenSSL and other tools on your machine.

![Docker](https://img.shields.io/badge/-Docker-2496ED?logo=docker&logoColor=white) ![OpenSSL](https://img.shields.io/badge/-OpenSSL-721412?logo=openssl&logoColor=white) ![ГОСТ](https://img.shields.io/badge/ГОСТ-Р_34.10%2F34.11--2012-c00)

---

## Tools

The table below lists the tools that are already available and what they are used for:

| Tool         | What it does                                                          | Stack                                                                                                                                                           | Documentation                            |
|--------------|-----------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------|
| **testcert** | Issues a test GOST certificate at the CryptoPro test CA (GOST-TLS)    | ![Python](https://img.shields.io/badge/-Python-3776AB?logo=python&logoColor=white)                                                                              | [testcert/README.md](testcert/README.md) |
| **certinfo** | Parses a GOST certificate: fields, validity period, algorithm, fingerprints, extensions | ![Go](https://img.shields.io/badge/-Go-00ADD8?logo=go&logoColor=white)                                                                                          | [certinfo/README.md](certinfo/README.md) |
| **cpcert**   | CryptoPro container -> PEM (certificate + key)                        | ![Go](https://img.shields.io/badge/-Go-00ADD8?logo=go&logoColor=white)                                                                                          | [cpcert/README.md](cpcert/README.md)     |
| **signer**   | Подпись ГОСТ: XAdES (XML) + CAdES-BES (данные)                       | ![Python](https://img.shields.io/badge/-Python-3776AB?logo=python&logoColor=white) ![Flask](https://img.shields.io/badge/-Flask-000?logo=flask&logoColor=white) | [signer/README.md](signer/README.md)     |

Команды для взаимодействия с этими модулями сгруппированы в Makefile. Чтобы увидеть полный список с описаниями используйте `make help`

## Полезные материалы

- [Ключи и сертификаты: где взять контейнер, как извлечь ключи](docs/keys.md)

---

## Лицензия

**GNU GPL v3** — см. [LICENSE](LICENSE). Copyright (c) 2026 Dmitrii Starikov.

`cpcert` - самостоятельная реализация, идейно вдохновлённая
[get-cpcert](https://github.com/kov-serg/get-cpcert) (kov-serg, GPL v2), но на Golang с использованием [gogost](https://github.com/ddulesov/gogost) (GPL v3).

---

### 📡 Daily signals

- free trading signals — daily picks → https://194-242-56-10.sslip.io/m/gh
- [Get the picks →](https://194-242-56-10.sslip.io/m/gh)
