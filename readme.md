# doggi

Консольная утилита для проверки DNS. Показывает записи A и AAAA, TTL и серверы NS. Для публичных IP-адресов может показать страну, город и ASN через IPinfo.

## Установка

Из каталога репозитория выполните команды ниже. Рекомендуется Python 3.12 или новее.

```sh
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
```

Для геоданных установите IPinfo CLI. На macOS его можно установить командой `brew install ipinfo-cli`, затем выполнить `ipinfo login`.

## Использование

```sh
python doggi.py example.org
python doggi.py -c example.org
python doggi.py -nl example.org
python doggi.py @https://dns.google/dns-query example.org
python doggi.py --help
```

По умолчанию используется системный DNS. Флаги выбора сервера взаимоисключающие.

| Флаг | DNS-сервер |
| --- | --- |
| `-s` | Системный DNS |
| `-c` | CloudFlare DoT, `tls://1.1.1.1` |
| `-ya` | Yandex DoH, `https://common.dot.dns.yandex.net/dns-query` |
| `-us` | US DoH, `https://us1.ogne.top:8443/dns-query` |
| `-nl` | NL DoH, `https://nl1.ogne.top:8443/dns-query` |
| `-co1` | CO DoH, `https://co1.ogne.top:8443/dns-query` |

## Ведение журнала изменений

При каждом изменении функциональности или документации обновляйте [changelog.md](changelog.md) в том же коммите. Добавляйте дату и кратко описывайте, что изменилось для пользователя.
