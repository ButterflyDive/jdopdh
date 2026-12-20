# testcert — выпуск тестового ГОСТ-сертификата

Автоматизирует выпуск тестового сертификата в
тестовом УЦ КриптоПро: вместо генерации + копипасты CSR в веб-форму — одна команда. Ключ и запрос генерируются своими силами (OpenSSL 1.1.1 + gost-engine), заявка отправляется в УЦ по GOST-TLS, сертификат и цепочка
скачиваются автоматически. КриптоПро на машине не нужен.

Результат — `<name>.key` + `<name>.cer` (+ `<name>.chain.pem`), которые сразу принимают [signer](../signer) и [certinfo](../certinfo).

> ⚠️ Только для тестовых сертификатов тестового УЦ
> `testgost2012.cryptopro.ru`. Юридической значимости такие сертификаты не имеют.

## Как это работает

1. **Ключ + CSR.** `openssl genpkey` (ГОСТ Р 34.10-2012, 256/512) и
   `openssl req` c DN из JSON. Поля-OID-ы (ИНН/ОГРН/СНИЛС и др.) кодируются как
   `UTF8String`; неизвестные OID-ы регистрируются автоматически.
2. **Отправка в УЦ.** POST CSR на `certfnsh.asp` (эмуляция веб-enrollment ADCS)
   поверх GOST-TLS. Соединение **верифицируется** по вшитому корню
   [`cryptopro-gost-tls-ca.pem`](cryptopro-gost-tls-ca.pem) (issuer TLS-серта УЦ),
   без отключения проверки.
3. **Скачивание.** По полученному `ReqID` забираются `certnew.cer` (сертификат)
   и `certnew.p7b` (цепочка).

## Использование

Через Makefile из корня проекта (требует собранный образ `signer` — `make sig-build`):

```bash
# минимально: только размер ключа (BITS обязателен), DN по примеру
make testcert BITS=256 DN=testcert/dn.example.json CERT_NAME=ivanov

# с переопределением полей DN (через ';', значения могут содержать пробелы)
make testcert BITS=512 DN=testcert/dn.example.json CERT_NAME=petrov \
  SETS='CN=Петров Пётр;1.2.643.3.131.1.1=111111111111'
```

![testcert.png](../docs/assets/testcert.png)

Файлы попадают в `OUT` (по умолчанию `data/certs`). Проверить результат:

```bash
make certinfo FILE=data/certs/ivanov.cer
```

![testcert-certinfo.png](../docs/assets/testcert-certinfo.png)

### Формат DN

Тот же JSON, что и в инструкции: ключ — имя (`CN`, `O`, `C`, `OU`,
`L`, `ST`, `SN`, `GN`, `title`, `street`, `emailAddress`, `INN`, `OGRN`, `SNILS`)
или числовой OID; значение-строка. Порядок и повторы сохраняются. См. [`dn.example.json`](dn.example.json).

## Параметры

| make-переменная  | enroll.py        | Назначение                                             |
|------------------|------------------|--------------------------------------------------------|
| `BITS` *(обяз.)* | `--bits`         | размер ключа: `256` или `512`                          |
| `DN`             | `--dn`           | JSON-файл с DN                                         |
| `SETS`           | `--sets`/`--set` | переопределить/добавить поля (`K=V;K=V`)               |
| `CERT_NAME`      | `--name`         | префикс выходных файлов (по умолчанию `testcert`)      |
| `OUT`            | `--out`          | каталог вывода (по умолчанию `data/certs`)             |
| —                | `--paramset`     | paramset кривой (по умолчанию `A`)                     |
| —                | `--ca`           | базовый URL `certsrv` тестового УЦ                     |
| —                | `--template`     | шаблон сертификата (`CertAttrib`, по умолчанию `User`) |
| —                | `--cacert`       | доверенный корень GOST-TLS (по умолчанию вшитый)       |
| —                | `--insecure`     | не проверять TLS УЦ (не рекомендуется)                 |

## Запуск напрямую

```bash
docker run --rm --entrypoint python3 \
  -v "$PWD/testcert":/app/testcert:ro \
  -v "$PWD/testcert/dn.example.json":/dn.json:ro \
  -v "$PWD/data/certs":/out \
  crypto-amateur-signer /app/testcert/enroll.py --bits 256 --dn /dn.json --out /out
```
